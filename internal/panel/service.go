// Package panel 提供面板资源读取 API（F16-fix，设计 §2.1/§2.2）：Project /
// 实例 / 卷的列表与详情（按 F04 授权可见性过滤）、用户最小目录（授权管理选用户）。
// 只读，不改动期望配置与生命周期；认证 + CSRF 复用 internal/auth，逐项授权复用
// internal/authz（F04）。列表可见性与任务列表（internal/jobs query.go）一致：
// platform_admin 全量；实例 view 可由实例级 view 或归属 Project view 满足（E4）；
// 卷 view 由归属 Project view 满足（E7）；非管理员可见集合不含已删除资源。
//
// 实例 GPU 分配并入实例记录（gpu_assignments × gpus 联读）；观测摘要
// （observed_state/observed_at）与 SSH 地址按库内记录原样返回，实际用量写入属
// F18，本包不伪造。镜像目录见 internal/images；用户侧池目录见 internal/resources。
package panel

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Service 为面板资源读取服务。
type Service struct {
	st   *store.Store
	az   *authz.Engine
	jobs *jobs.Service
}

// NewService 构建服务；store 与授权引擎不能为空。
func NewService(st *store.Store, az *authz.Engine) (*Service, error) {
	if st == nil {
		return nil, fmt.Errorf("panel: store 不能为空")
	}
	if az == nil {
		return nil, fmt.Errorf("panel: 授权引擎不能为空")
	}
	return &Service{st: st, az: az}, nil
}

// SetJobsService 注入任务受理服务（管理员开通受管 Project 用，设计 §5.1）；
// nil 时开通端点返回内部错误（只读端点不受影响）。
func (s *Service) SetJobsService(js *jobs.Service) { s.jobs = js }

// ProvisionProject 管理员显式开通受管 Project：转任务受理（仅 platform_admin，
// 校验/建行/审计在受理层执行）；返回受理结果（任务目标即 projects 行 ID）。
func (s *Service) ProvisionProject(ctx context.Context, adminID uuid.UUID, p jobs.ProjectProvisionParams, idemKey string) (*jobs.AcceptResult, error) {
	if s.jobs == nil {
		return nil, fmt.Errorf("panel: 任务受理服务未注入")
	}
	return s.jobs.AcceptProjectProvision(ctx, adminID, p, idemKey)
}

func mapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	var e *jobs.Error
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, store.ErrNotFound) {
		return &jobs.Error{Kind: jobs.ErrNotFound, Reason: "not_found", Message: "目标不存在"}
	}
	return err
}

// authorize 把授权拒绝映射为业务错误（与 jobs 受理层一致）。
func (s *Service) authorize(ctx context.Context, userID uuid.UUID, action authz.Action, target authz.Target) error {
	dec, err := s.az.Authorize(ctx, userID, action, target)
	if err != nil {
		return fmt.Errorf("panel: 授权判定: %w", err)
	}
	if dec.Allowed {
		return nil
	}
	switch dec.Reason {
	case authz.DenyTargetNotFound:
		return &jobs.Error{Kind: jobs.ErrNotFound, Reason: "target_not_found", Message: "目标不存在"}
	case authz.DenyScopeMismatch:
		return &jobs.Error{Kind: jobs.ErrInvalid, Reason: "scope_mismatch", Message: "目标与操作不匹配"}
	default:
		return &jobs.Error{Kind: jobs.ErrForbidden, Reason: "no_grant", Message: "无此操作权限"}
	}
}

// ListProjects 列出用户可见的 Project（admin 全量；否则本人属主或持任一 Project 授权）。
func (s *Service) ListProjects(ctx context.Context, userID uuid.UUID) ([]store.ProjectRecord, error) {
	admin, err := s.st.HasPlatformAdmin(ctx, userID)
	if err != nil {
		return nil, err
	}
	return s.st.ListProjectsForUser(ctx, userID, admin)
}

// GetProject 读取 Project 详情。可见性与列表一致：admin / 本人属主 / 持任一
// Project 作用域授权；其余拒绝（不泄漏存在性之外的信息）。
func (s *Service) GetProject(ctx context.Context, userID, projectID uuid.UUID) (store.ProjectRecord, error) {
	p, err := s.st.ProjectRecordByID(ctx, projectID)
	if err != nil {
		return store.ProjectRecord{}, mapStoreErr(err)
	}
	admin, err := s.st.HasPlatformAdmin(ctx, userID)
	if err != nil {
		return store.ProjectRecord{}, err
	}
	if admin || p.UserID == userID {
		return p, nil
	}
	grants, err := s.st.ListGrants(ctx, store.GrantFilter{UserID: &userID, Scope: scopePtr(store.ScopeProject), TargetID: &projectID})
	if err != nil {
		return store.ProjectRecord{}, err
	}
	if len(grants) == 0 {
		return store.ProjectRecord{}, &jobs.Error{Kind: jobs.ErrForbidden, Reason: "no_grant", Message: "无此操作权限"}
	}
	return p, nil
}

func scopePtr(sc store.Scope) *store.Scope { return &sc }

// InstanceView 为实例面板视图（记录 + GPU 分配）。
type InstanceView struct {
	Record store.InstanceRecord
	GPUs   []store.GPUAssignmentInfo
}

// ListInstances 按授权可见性列出实例（含 GPU 分配批量联读）。
func (s *Service) ListInstances(ctx context.Context, userID uuid.UUID, f store.InstanceFilter) ([]InstanceView, error) {
	admin, err := s.st.HasPlatformAdmin(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !admin {
		f.VisibleFor = &userID
	}
	records, err := s.st.ListInstances(ctx, f)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(records))
	for _, r := range records {
		ids = append(ids, r.ID)
	}
	gpus, err := s.st.GPUAssignmentsByInstances(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]InstanceView, 0, len(records))
	for _, r := range records {
		g := gpus[r.ID]
		if g == nil {
			g = []store.GPUAssignmentInfo{}
		}
		out = append(out, InstanceView{Record: r, GPUs: g})
	}
	return out, nil
}

// GetInstance 读取实例详情（含 GPU 分配）；校验实例 view 授权（E4：实例级 view
// 或归属 Project view；admin 全通）。已删除实例仍可解析（F04 E9）。
func (s *Service) GetInstance(ctx context.Context, userID, instanceID uuid.UUID) (InstanceView, error) {
	if err := s.authorize(ctx, userID, authz.ActionInstanceView, authz.InstanceTarget(instanceID)); err != nil {
		return InstanceView{}, err
	}
	r, err := s.st.InstanceRecordByID(ctx, instanceID)
	if err != nil {
		return InstanceView{}, mapStoreErr(err)
	}
	gpus, err := s.st.GPUAssignmentsByInstance(ctx, instanceID)
	if err != nil {
		return InstanceView{}, err
	}
	if gpus == nil {
		gpus = []store.GPUAssignmentInfo{}
	}
	return InstanceView{Record: r, GPUs: gpus}, nil
}

// ListVolumes 按授权可见性列出卷。
func (s *Service) ListVolumes(ctx context.Context, userID uuid.UUID, f store.VolumeFilter) ([]store.VolumeRecord, error) {
	admin, err := s.st.HasPlatformAdmin(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !admin {
		f.VisibleFor = &userID
	}
	return s.st.ListVolumes(ctx, f)
}

// GetVolume 读取卷详情；校验卷 view 授权（归属 Project view，E7；admin 全通）。
func (s *Service) GetVolume(ctx context.Context, userID, volumeID uuid.UUID) (store.VolumeRecord, error) {
	if err := s.authorize(ctx, userID, authz.ActionVolumeView, authz.VolumeTarget(volumeID)); err != nil {
		return store.VolumeRecord{}, err
	}
	return s.st.VolumeRecordByID(ctx, volumeID)
}

// ListUsers 列出用户最小目录（仅 platform_admin，经手授权管理选用户）。
func (s *Service) ListUsers(ctx context.Context) ([]store.User, error) {
	return s.st.ListUsers(ctx)
}
