package nodemgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 漂移处置业务错误沿用 jobs 哨兵（HTTP 映射见 handler.go 与规格 §8）；
// 漂移已处置返回 store.ErrInvalidTransition（409 invalid_transition）。

// DriftService 提供配置漂移查询与管理员裁定（采纳实际/恢复期望，设计 §4.2）。
// 处置工作流 UI 属 F16/F18；本服务落库与 API 业务逻辑。
type DriftService struct {
	st    *store.Store
	az    *authz.Engine
	log   *slog.Logger
	audit store.AuditRecorder
}

// SetAuditRecorder 注入 F18 审计写入钩子（漂移处置落审计）；nil 关闭审计。
func (s *DriftService) SetAuditRecorder(r store.AuditRecorder) { s.audit = r }

func (s *DriftService) recordAudit(ctx context.Context, ev store.AuditEvent) {
	if s.audit != nil {
		s.audit.RecordAudit(ctx, ev)
	}
}

// NewDriftService 构建漂移处置服务。
func NewDriftService(st *store.Store, az *authz.Engine) (*DriftService, error) {
	if st == nil || az == nil {
		return nil, fmt.Errorf("nodemgr: DriftService 需要 Store 与授权引擎")
	}
	return &DriftService{st: st, az: az, log: slog.Default()}, nil
}

func driftErr(kind error, reason, format string, args ...any) *jobs.Error {
	return &jobs.Error{Kind: kind, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// maxDriftList 为漂移列表单请求限量（F09 复查 M8）：resolved 历史随节点运行
// 时长累积，无界查询令请求内存/DB 负载与逐条授权读库无界增长。取最新窗口
// （发现时间降序），可见性过滤在窗口内执行；漂移历史保留策略属部署保留期
// 口径（设计 §10 按压测/恢复演练补充），移交编排者裁定。
const maxDriftList = 500

// List 列出节点漂移（规格 §6.1）：platform_admin 全量；其余用户仅可见持有 view
// 授权的资源（instance_view/volume_view），其他资源种类仅管理员可见。
// status ∈ open/resolved（空串表示全部，由 handler 把 all 映射为空）。
// 限量返回最新 maxDriftList 条（M8），非管理员可见性过滤在该窗口内执行。
func (s *DriftService) List(ctx context.Context, actorID, nodeID uuid.UUID, status string) ([]store.DriftRecord, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, driftErr(jobs.ErrNotFound, "node_not_found", "节点不存在")
		}
		return nil, err
	}
	records, err := s.st.ListDriftByNode(ctx, nodeID, status, maxDriftList)
	if err != nil {
		return nil, err
	}
	admin, err := s.az.Authorize(ctx, actorID, authz.ActionNodeManage, authz.PlatformTarget())
	if err != nil {
		return nil, err
	}
	if admin.Allowed {
		return records, nil
	}
	out := make([]store.DriftRecord, 0, len(records))
	for _, d := range records {
		visible, err := s.canViewResource(ctx, actorID, d)
		if err != nil {
			return nil, err
		}
		if visible {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *DriftService) canViewResource(ctx context.Context, actorID uuid.UUID, d store.DriftRecord) (bool, error) {
	var action authz.Action
	var target authz.Target
	switch d.ResourceKind {
	case "instance":
		action, target = authz.ActionInstanceView, authz.InstanceTarget(d.ResourceID)
	case "volume":
		action, target = authz.ActionVolumeView, authz.VolumeTarget(d.ResourceID)
	default:
		return false, nil // 其他资源种类仅管理员可见
	}
	dec, err := s.az.Authorize(ctx, actorID, action, target)
	if err != nil {
		return false, err
	}
	return dec.Allowed, nil
}

// Resolve 裁定漂移（规格 §6.2）：采纳实际（更新期望配置+config_version）或
// 恢复期望（下发 drift_restore 任务）。返回处置后的漂移记录与恢复任务 ID（采纳为 nil）。
func (s *DriftService) Resolve(ctx context.Context, actorID, nodeID, driftID uuid.UUID, resolution string) (*store.DriftRecord, *uuid.UUID, error) {
	drift, err := s.st.DriftByID(ctx, driftID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, driftErr(jobs.ErrNotFound, "drift_not_found", "漂移记录不存在")
		}
		return nil, nil, err
	}
	if drift.NodeID != nodeID {
		return nil, nil, driftErr(jobs.ErrNotFound, "drift_not_found", "漂移记录不存在")
	}
	if drift.Status != "open" {
		return nil, nil, store.ErrInvalidTransition
	}
	if resolution != "adopt_actual" && resolution != "restore_desired" {
		return nil, nil, driftErr(jobs.ErrInvalid, "invalid_resolution", "resolution 须为 adopt_actual 或 restore_desired")
	}
	if err := s.authorizeResolve(ctx, actorID, drift); err != nil {
		return nil, nil, err
	}
	// 资源存在性与种类支持（instance/volume；其他种类仅管理员可处置但本功能不支持写入）。
	switch drift.ResourceKind {
	case "instance":
		inst, err := s.st.InstanceByID(ctx, drift.ResourceID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil, driftErr(jobs.ErrNotFound, "target_not_found", "实例不存在")
			}
			return nil, nil, err
		}
		if inst.LifecycleState == "deleted" {
			return nil, nil, driftErr(jobs.ErrPrecondition, "resource_deleted", "实例已删除")
		}
	case "volume":
		vol, err := s.st.VolumeByID(ctx, drift.ResourceID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil, driftErr(jobs.ErrNotFound, "target_not_found", "卷不存在")
			}
			return nil, nil, err
		}
		if vol.State == "deleted" {
			return nil, nil, driftErr(jobs.ErrPrecondition, "resource_deleted", "卷已删除")
		}
	default:
		return nil, nil, driftErr(jobs.ErrInvalid, "unsupported_resource_kind", "不支持的资源种类: %s", drift.ResourceKind)
	}

	if resolution == "adopt_actual" {
		if err := s.adoptActual(ctx, actorID, drift); err != nil {
			return nil, nil, err
		}
		updated, err := s.st.DriftByID(ctx, driftID)
		if err != nil {
			return nil, nil, err
		}
		s.recordDriftAudit(ctx, actorID, drift, resolution, nil)
		return updated, nil, nil
	}
	jobID, err := s.restoreDesired(ctx, actorID, drift)
	if err != nil {
		return nil, nil, err
	}
	updated, err := s.st.DriftByID(ctx, driftID)
	if err != nil {
		return nil, nil, err
	}
	s.recordDriftAudit(ctx, actorID, drift, resolution, jobID)
	return updated, jobID, nil
}

// recordDriftAudit 写入漂移处置审计（F18，设计 §4.2/§10.1）。
func (s *DriftService) recordDriftAudit(ctx context.Context, actorID uuid.UUID, drift *store.DriftRecord, resolution string, jobID *uuid.UUID) {
	s.recordAudit(ctx, store.AuditEvent{
		ActorID: &actorID, NodeID: &drift.NodeID, TargetKind: drift.ResourceKind, TargetID: &drift.ResourceID,
		Action: store.AuditDriftResolve, AuthorizationResult: store.AuditAuthAllowed, JobID: jobID,
		Details: driftAuditDetails(drift.ID, resolution),
	})
}

func driftAuditDetails(driftID uuid.UUID, resolution string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"drift_id": driftID.String(), "resolution": resolution})
	return b
}

// authorizeResolve 平台管理员（node_manage）或相应资源 resize 授权（规格 §6.1）。
func (s *DriftService) authorizeResolve(ctx context.Context, actorID uuid.UUID, drift *store.DriftRecord) error {
	dec, err := s.az.Authorize(ctx, actorID, authz.ActionNodeManage, authz.PlatformTarget())
	if err != nil {
		return err
	}
	if dec.Allowed {
		return nil
	}
	var action authz.Action
	var target authz.Target
	switch drift.ResourceKind {
	case "instance":
		action, target = authz.ActionInstanceResize, authz.InstanceTarget(drift.ResourceID)
	case "volume":
		action, target = authz.ActionVolumeResize, authz.VolumeTarget(drift.ResourceID)
	default:
		return driftErr(jobs.ErrForbidden, "no_grant", "无此操作权限")
	}
	res, err := s.az.Authorize(ctx, actorID, action, target)
	if err != nil {
		return err
	}
	if res.Allowed {
		return nil
	}
	if res.Reason == authz.DenyTargetNotFound {
		return driftErr(jobs.ErrNotFound, "target_not_found", "目标不存在")
	}
	return driftErr(jobs.ErrForbidden, "no_grant", "无此操作权限")
}

// adoptActual 采纳实际：以 actual_snapshot 更新期望配置并递增 config_version，
// 同事务置 resolved（纯中央期望写入，不要求节点在线）。
func (s *DriftService) adoptActual(ctx context.Context, actorID uuid.UUID, drift *store.DriftRecord) error {
	actual := drift.ActualSnapshot
	if len(actual) == 0 || !json.Valid(actual) || string(actual) == "null" {
		return driftErr(jobs.ErrPrecondition, "actual_snapshot_invalid", "实际快照缺失或非法")
	}
	var apply func(context.Context, pgx.Tx) error
	switch drift.ResourceKind {
	case "instance":
		apply = func(ctx context.Context, tx pgx.Tx) error {
			return store.UpdateInstanceDesiredTx(ctx, tx, drift.ResourceID, actual)
		}
	case "volume":
		var v struct {
			SizeBytes int64 `json:"size_bytes"`
		}
		if err := json.Unmarshal(actual, &v); err != nil || v.SizeBytes <= 0 {
			return driftErr(jobs.ErrPrecondition, "actual_snapshot_invalid", "实际快照须含正整数 size_bytes")
		}
		apply = func(ctx context.Context, tx pgx.Tx) error {
			return store.UpdateVolumeSizeTx(ctx, tx, drift.ResourceID, v.SizeBytes)
		}
	}
	err := s.st.ResolveDrift(ctx, store.ResolveDriftParams{
		DriftID: drift.ID, Resolution: "adopt_actual", ResolvedBy: actorID,
	}, apply)
	return mapDriftStoreError(err)
}

// restoreDesired 恢复期望：受理 drift_restore 任务（要求节点接受写入），同事务
// 置 resolved 并记录 resolution_job_id。任务失败后差异由节点再报告为新漂移。
func (s *DriftService) restoreDesired(ctx context.Context, actorID uuid.UUID, drift *store.DriftRecord) (*uuid.UUID, error) {
	node, err := s.st.NodeByID(ctx, drift.NodeID)
	if err != nil {
		return nil, mapDriftStoreError(err)
	}
	if e := WriteGate(node, KindDriftRestore, time.Now()); e != nil {
		return nil, e
	}
	var desired json.RawMessage
	var resourceKey string
	switch drift.ResourceKind {
	case "instance":
		desired, err = s.st.InstanceDesiredConfig(ctx, drift.ResourceID)
		resourceKey = "instance:" + drift.ResourceID.String()
	case "volume":
		var size int64
		size, err = s.st.VolumeSizeBytes(ctx, drift.ResourceID)
		if err == nil {
			desired, _ = json.Marshal(map[string]int64{"size_bytes": size})
		}
		resourceKey = "volume:" + drift.ResourceID.String()
	}
	if err != nil {
		return nil, mapDriftStoreError(err)
	}
	params, _ := json.Marshal(map[string]string{"drift_id": drift.ID.String()})
	nodeID := drift.NodeID
	resourceID := drift.ResourceID
	job, _, err := s.st.EnqueueJobWithApply(ctx, store.EnqueueJobParams{
		Kind:           KindDriftRestore,
		NodeID:         &nodeID,
		TargetKind:     drift.ResourceKind,
		TargetID:       &resourceID,
		ActorID:        &actorID,
		Params:         params,
		DesiredChanges: desired,
		ResourceKeys:   []string{resourceKey},
	}, func(ctx context.Context, tx pgx.Tx, job *store.Job) error {
		return store.ResolveDriftTx(ctx, tx, store.ResolveDriftParams{
			DriftID: drift.ID, Resolution: "restore_desired", ResolvedBy: actorID, JobID: &job.ID,
		})
	})
	if err != nil {
		return nil, mapDriftStoreError(err)
	}
	return &job.ID, nil
}

// mapDriftStoreError 把存储层错误映射为业务错误（冲突/不存在/已处置）。
func mapDriftStoreError(err error) error {
	if err == nil {
		return nil
	}
	var e *jobs.Error
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, store.ErrResourceConflict) {
		return &jobs.Error{Kind: jobs.ErrConflict, Reason: "resource_locked", Message: "资源被未决任务占用", Keys: store.ConflictKeys(err)}
	}
	if errors.Is(err, store.ErrInvalidTransition) {
		return err // handler 映射 409 invalid_transition（drift_resolved）
	}
	if errors.Is(err, store.ErrNotFound) {
		return driftErr(jobs.ErrNotFound, "not_found", "目标不存在")
	}
	return err
}
