package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/executor"
	"github.com/turingkeystone/fornax/internal/store"
)

// 受理层（设计 §2.4）：校验权限（F04）、节点可用性、资源归属与操作前置条件，
// 随后在同一 PostgreSQL 事务保存任务、期望变更与资源冲突关系（F02 EnqueueJob）。
// 受理校验矩阵见 docs/specs/F05-jobs.md §2。
//
// 状态语义：instances.lifecycle_state / volumes.state 反映已确认的实际状态，
// 受理只写期望配置（desired_config / size_bytes / config_version 递增）与资源锁；
// 生命周期推进在回执确认/核对明确时执行（receipt.go）。

// enqueue 统一受理入口：幂等键校验与作用域化、同事务写入。
func (s *Service) enqueue(ctx context.Context, actorID uuid.UUID, p store.EnqueueJobParams, idemKey string, apply func(context.Context, pgx.Tx, *store.Job) error) (*AcceptResult, error) {
	if idemKey != "" && !validIdempotencyKey(idemKey) {
		return nil, errf(ErrInvalid, "invalid_idempotency_key", "Idempotency-Key 非法")
	}
	p.ActorID = &actorID
	p.IdempotencyKey = namespacedIdempotencyKey(actorID, idemKey)
	job, replayed, err := s.st.EnqueueJobWithApply(ctx, p, apply)
	if err != nil {
		return nil, mapStoreError(err)
	}
	// F18：任务受理审计（幂等重放不重复记录）。
	if !replayed {
		s.recordAudit(ctx, store.AuditEvent{
			ActorID: &actorID, NodeID: p.NodeID, TargetKind: p.TargetKind, TargetID: p.TargetID,
			Action: store.AuditJobAccept, AuthorizationResult: store.AuditAuthAllowed, JobID: &job.ID,
			Details: mustJSON(map[string]any{"kind": p.Kind}),
		})
	}
	return &AcceptResult{Job: job, Replayed: replayed}, nil
}

// replayLookup 幂等重放前置查找（F05 规格 §5，复查 B1）：同键重放返回原任务，
// 不重新执行受理校验与 apply——任务完成/状态推进/节点离线/授权撤销后重试
// 仍须命中。键已按提交者作用域化（u:<actorUUID>:<键>），原任务必属同一
// 提交者，本人任务始终可见，无跨用户泄露。未命中返回 nil 走正常受理；
// 并发同键提交由受理事务内幂等查找/唯一约束兜底（EnqueueJobWithApply）。
func (s *Service) replayLookup(ctx context.Context, actorID uuid.UUID, idemKey string) (*AcceptResult, error) {
	if idemKey == "" {
		return nil, nil
	}
	if !validIdempotencyKey(idemKey) {
		return nil, errf(ErrInvalid, "invalid_idempotency_key", "Idempotency-Key 非法")
	}
	job, err := s.st.JobByIdempotencyKey(ctx, namespacedIdempotencyKey(actorID, idemKey))
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &AcceptResult{Job: job, Replayed: true}, nil
}

// 受理事务内重读助手（复查 R1）：前置预读与资源锁获取不在同一事务，
// 预读之后、锁插入之前并发确认可能推进目标状态（如删除确认置 deleted）。
// apply 回调在锁获取之后执行，须重读目标状态复核前置，不满足即整体回滚。

// instanceStateTx 重读实例生命周期（FOR UPDATE，锁获取后复核）。
func instanceStateTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID) (string, error) {
	var state string
	err := tx.QueryRow(ctx, `SELECT lifecycle_state FROM instances WHERE id = $1 FOR UPDATE`, instanceID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errf(ErrNotFound, "target_not_found", "实例不存在")
	}
	if err != nil {
		return "", fmt.Errorf("jobs: 重读实例状态: %w", err)
	}
	return state, nil
}

// requireInstanceStateTx 复核实例生命周期属于允许集合，否则按原因码拒绝。
func requireInstanceStateTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, reason string, allowed ...string) error {
	state, err := instanceStateTx(ctx, tx, instanceID)
	if err != nil {
		return err
	}
	if !slices.Contains(allowed, state) {
		return errf(ErrPrecondition, reason, "实例当前状态不允许该操作: %s", state)
	}
	return nil
}

// volumeForAttachTx 重读卷并复核创建选用前置（归属/未关联/已创建完成），
// 返回卷记录的 Linux UID（沿用既有数字身份核验用）。
func volumeForAttachTx(ctx context.Context, tx pgx.Tx, volID, projectID, nodeID uuid.UUID) (*int32, error) {
	var volProj, volNode uuid.UUID
	var state string
	var attached *uuid.UUID
	var uid *int32
	err := tx.QueryRow(ctx, `
		SELECT project_id, node_id, state, attached_instance_id, linux_uid
		FROM volumes WHERE id = $1 FOR UPDATE`, volID).Scan(&volProj, &volNode, &state, &attached, &uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errf(ErrNotFound, "volume_not_found", "所选卷不存在")
	}
	if err != nil {
		return nil, fmt.Errorf("jobs: 重读卷状态: %w", err)
	}
	if volProj != projectID || volNode != nodeID {
		return nil, errf(ErrPrecondition, "volume_project_mismatch", "所选卷不属于目标 Project")
	}
	if attached != nil {
		return nil, errf(ErrPrecondition, "volume_attached", "所选卷已关联实例")
	}
	if state != "available" {
		return nil, errf(ErrPrecondition, "volume_not_available", "所选卷未创建完成")
	}
	return uid, nil
}

// AcceptInstanceCreate 受理实例创建（设计 §5.2/§6.3/§7.1/§7.2）。
// 校验：project instance_create 授权、节点可用、镜像来源受信任且架构适配、
// 所选卷已创建完成/同 Project 归属/未关联、根盘池归属、容器数量上限。
func (s *Service) AcceptInstanceCreate(ctx context.Context, actorID uuid.UUID, p InstanceCreateParams, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if p.ProjectID == uuid.Nil {
		return nil, errf(ErrInvalid, "invalid_project_id", "project_id 必填")
	}
	if !validName(p.Name) {
		return nil, errf(ErrInvalid, "invalid_name", "实例名称非法")
	}
	if p.Image.SourceID == uuid.Nil || p.Image.Fingerprint == "" || p.Image.Architecture == "" {
		return nil, errf(ErrInvalid, "invalid_image", "镜像来源/指纹/架构必填")
	}
	if p.RootDisk.SizeBytes <= 0 {
		return nil, errf(ErrInvalid, "invalid_root_disk", "根盘容量必须为正")
	}
	if p.CPULimit != nil && *p.CPULimit <= 0 {
		return nil, errf(ErrInvalid, "invalid_cpu_limit", "CPU 上限必须为正")
	}
	if p.MemoryLimitBytes != nil && *p.MemoryLimitBytes <= 0 {
		return nil, errf(ErrInvalid, "invalid_memory_limit", "内存上限必须为正")
	}

	if err := s.authorize(ctx, actorID, authz.ActionInstanceCreate, authz.ProjectTarget(p.ProjectID)); err != nil {
		return nil, err
	}
	proj, err := s.st.ProjectByID(ctx, p.ProjectID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	node, err := s.requireNodeAvailable(ctx, proj.NodeID, KindInstanceCreate)
	if err != nil {
		return nil, err
	}

	// 镜像来源受信任（管理员登记且启用）与架构适配标记（设计 §7.1/§5.2）。
	src, err := s.st.ImageSourceByID(ctx, p.Image.SourceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errf(ErrNotFound, "image_source_not_found", "镜像来源不存在")
		}
		return nil, err
	}
	if !src.Enabled {
		return nil, errf(ErrPrecondition, "image_not_trusted", "镜像来源未启用")
	}
	var caps struct {
		Architecture string `json:"architecture"`
	}
	if len(node.Capabilities) > 0 {
		if err := json.Unmarshal(node.Capabilities, &caps); err != nil {
			return nil, errf(ErrPrecondition, "node_capabilities_invalid", "节点能力记录非法")
		}
	}
	if caps.Architecture == "" {
		return nil, errf(ErrPrecondition, "node_architecture_unknown", "节点架构未知")
	}
	if caps.Architecture != p.Image.Architecture {
		return nil, errf(ErrPrecondition, "architecture_mismatch", "镜像架构与节点不匹配")
	}

	// 所选卷：已创建完成、同节点同 Project 归属、当前未关联（设计 §6.3）。
	// “有权使用”解释为卷归属目标 Project 且提交者持有该 Project 的 instance_create
	// （规格解释项 J1）；卷自身生命周期操作另需 volume_manage。
	if p.VolumeID != nil {
		vol, err := s.st.VolumeDetailByID(ctx, *p.VolumeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, errf(ErrNotFound, "volume_not_found", "所选卷不存在")
			}
			return nil, err
		}
		if vol.ProjectID != proj.ID || vol.NodeID != proj.NodeID {
			return nil, errf(ErrPrecondition, "volume_project_mismatch", "所选卷不属于目标 Project")
		}
		if vol.AttachedInstanceID != nil {
			return nil, errf(ErrPrecondition, "volume_attached", "所选卷已关联实例")
		}
		if vol.State != "available" {
			return nil, errf(ErrPrecondition, "volume_not_available", "所选卷未创建完成")
		}
	}

	// 根盘池：显式选择须属于目标节点；缺省用节点默认根盘池（设计 §6.1）。
	poolID := p.RootDisk.PoolID
	if poolID != nil {
		pool, err := s.st.StoragePoolByID(ctx, *poolID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, errf(ErrNotFound, "pool_not_found", "存储池不存在")
			}
			return nil, err
		}
		if pool.NodeID != node.ID {
			return nil, errf(ErrPrecondition, "pool_node_mismatch", "存储池不属于目标节点")
		}
	} else {
		def, err := s.st.DefaultRootPoolByNode(ctx, node.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, errf(ErrPrecondition, "no_default_root_pool", "节点未登记默认根盘池")
			}
			return nil, err
		}
		poolID = &def.ID
	}

	// 容器数量上限（设计 §5.2）：计数校验在 apply 回调内（project:<id>:create
	// 锁获取之后）执行，使计数与登记处于同一冲突控制下（复查 R2）。

	// 账户映射（F12-fix，设计 §7.1）：用户名取 ZITADEL 原始用户名
	//（users.username），受理层校验 POSIX 合法性与保留名；分配/复用在
	// 受理事务内执行（下方 apply），失败整体回滚不留映射。
	user, err := s.st.UserByID(ctx, proj.UserID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if e := validateUsername(user.Username); e != nil {
		return nil, e
	}

	instID := uuid.New()
	desired := InstanceDesiredConfig{
		Image:            &p.Image,
		CPULimit:         p.CPULimit,
		MemoryLimitBytes: p.MemoryLimitBytes,
		RootDisk:         &RootDiskParams{PoolID: poolID, SizeBytes: p.RootDisk.SizeBytes},
	}
	keys := []string{instanceKey(instID), projectCreateKey(proj.ID)}
	if p.VolumeID != nil {
		keys = append(keys, volumeKey(*p.VolumeID))
	}
	volID := p.VolumeID
	res, err := s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindInstanceCreate,
		NodeID:         &proj.NodeID,
		TargetKind:     "instance",
		TargetID:       &instID,
		Params:         mustJSON(p),
		DesiredChanges: mustJSON(map[string]any{"instance": desired, "volume_id": volID}),
		ResourceKeys:   keys,
	}, idemKey, func(ctx context.Context, tx pgx.Tx, job *store.Job) error {
		// 容器数量上限计数在 project:create 锁获取后执行（复查 R2：
		// 计数校验与登记同一冲突控制下，不竞态）。
		if proj.InstanceLimit != nil {
			var count int
			if err := tx.QueryRow(ctx, `
				SELECT count(*) FROM instances WHERE project_id = $1 AND lifecycle_state <> 'deleted'`,
				proj.ID).Scan(&count); err != nil {
				return fmt.Errorf("jobs: 统计 Project 实例数: %w", err)
			}
			if count >= int(*proj.InstanceLimit) {
				return errf(ErrQuota, "instance_limit", "Project 容器数量已达上限")
			}
		}
		// 分配/复用账户映射（同事务；既有映射原样复用，改名不自动迁移）。
		acct, err := store.AllocateLinuxAccountTx(ctx, tx, proj.NodeID, proj.UserID, user.Username)
		if err != nil {
			return mapAccountError(err)
		}
		desired.Account = &AccountMapping{Username: acct.Username, UID: acct.UID, GID: acct.GID}
		if err := store.InsertInstanceTx(ctx, tx, store.InsertInstanceParams{
			ID: instID, ProjectID: proj.ID, NodeID: proj.NodeID, Name: p.Name,
			DesiredConfig: mustJSON(desired), CreatedJobID: job.ID,
		}); err != nil {
			return err
		}
		// 账户映射写入任务期望变更（与期望配置同事务定稿；INSERT 时
		// 分配尚未执行，此处补全 desired_changes，返回的任务记录同步）。
		finalChanges := mustJSON(map[string]any{"instance": desired, "volume_id": volID, "account": desired.Account})
		if _, err := tx.Exec(ctx, `UPDATE jobs SET desired_changes = $2 WHERE id = $1`,
			job.ID, finalChanges); err != nil {
			return fmt.Errorf("jobs: 写入账户期望变更: %w", err)
		}
		job.DesiredChanges = finalChanges
		if volID != nil {
			// 锁获取后重读卷状态/关联/归属并复核前置（复查 R1：预读之后
			// 并发删除确认可置 deleted，不得把已删除卷写回 attaching）。
			volUID, err := volumeForAttachTx(ctx, tx, *volID, proj.ID, proj.NodeID)
			if err != nil {
				return err
			}
			// 卷已记录的数字身份与本次映射不符 → fail-closed（设计 §6.3
			// 重新选用卷沿用既有数字身份；同 Project 同用户结构上一致，
			// 此处为异常数据兜底）。
			if volUID != nil && *volUID != acct.UID {
				return errf(ErrPrecondition, "volume_account_mismatch",
					"卷已记录账户数字身份 %d 与本次映射 %d 不符", *volUID, acct.UID)
			}
			if err := store.SetVolumeAttachmentTx(ctx, tx, *volID, &instID, "attaching"); err != nil {
				return err
			}
			return store.SetVolumeAccountTx(ctx, tx, *volID, acct.Username, acct.UID, acct.GID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// F15：账户映射分配/实例登记（受理同事务）触发节点 SSH 快照刷新。
	if !res.Replayed {
		s.notifySSH(ctx, res.Job)
	}
	return res, nil
}

// AcceptInstanceDelete 受理实例删除（设计 §2.2 实例级 instance_delete、§6.3）。
// 前置：生命周期为 running/stopped/failed；关联卷同事务加锁，确认后解除关联。
func (s *Service) AcceptInstanceDelete(ctx context.Context, actorID, instanceID uuid.UUID, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if err := s.authorize(ctx, actorID, authz.ActionInstanceDelete, authz.InstanceTarget(instanceID)); err != nil {
		return nil, err
	}
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, inst.NodeID, KindInstanceDelete); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"running", "stopped", "failed"}, inst.LifecycleState) {
		return nil, errf(ErrPrecondition, "instance_state_invalid", "实例当前状态不允许删除: %s", inst.LifecycleState)
	}
	keys := []string{instanceKey(instanceID)}
	if vol, err := s.st.VolumeByAttachedInstance(ctx, instanceID); err == nil {
		keys = append(keys, volumeKey(vol.ID))
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindInstanceDelete,
		NodeID:         &inst.NodeID,
		TargetKind:     "instance",
		TargetID:       &instanceID,
		Params:         json.RawMessage(`{}`),
		DesiredChanges: json.RawMessage(`{"lifecycle_state":"deleted"}`),
		ResourceKeys:   keys,
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后复核生命周期（复查 R1：预读之后并发删除确认可置 deleted）。
		return requireInstanceStateTx(ctx, tx, instanceID, "instance_state_invalid", "running", "stopped", "failed")
	})
}

// AcceptInstancePower 受理启停/重启（设计 §2.2 power 同一权限）。
// 前置：start 需 stopped；stop/restart 需 running。start 同时锁定关联卷（挂载核验）。
func (s *Service) AcceptInstancePower(ctx context.Context, actorID, instanceID uuid.UUID, action, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	var az authz.Action
	var wantState string
	switch action {
	case PowerStart:
		az, wantState = authz.ActionInstanceStart, "stopped"
	case PowerStop:
		az, wantState = authz.ActionInstanceStop, "running"
	case PowerRestart:
		az, wantState = authz.ActionInstanceRestart, "running"
	default:
		return nil, errf(ErrInvalid, "invalid_action", "未知操作: %s", action)
	}
	if err := s.authorize(ctx, actorID, az, authz.InstanceTarget(instanceID)); err != nil {
		return nil, err
	}
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, inst.NodeID, KindInstancePower); err != nil {
		return nil, err
	}
	if inst.LifecycleState != wantState {
		return nil, errf(ErrPrecondition, "instance_state_invalid", "%s 要求实例状态 %s，当前 %s", action, wantState, inst.LifecycleState)
	}
	keys := []string{instanceKey(instanceID)}
	if action == PowerStart {
		if vol, err := s.st.VolumeByAttachedInstance(ctx, instanceID); err == nil {
			keys = append(keys, volumeKey(vol.ID))
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	after := "running"
	if action == PowerStop {
		after = "stopped"
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindInstancePower,
		NodeID:         &inst.NodeID,
		TargetKind:     "instance",
		TargetID:       &instanceID,
		Params:         mustJSON(map[string]string{"action": action}),
		DesiredChanges: mustJSON(map[string]string{"action": action, "lifecycle_after": after}),
		ResourceKeys:   keys,
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后复核生命周期（复查 R1）。
		return requireInstanceStateTx(ctx, tx, instanceID, "instance_state_invalid", wantState)
	})
}

// AcceptInstanceRebuild 受理重建（设计 §7.4：与启停共用 power，需停机，
// 沿用原镜像指纹；完成后保持停止）。
func (s *Service) AcceptInstanceRebuild(ctx context.Context, actorID, instanceID uuid.UUID, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if err := s.authorize(ctx, actorID, authz.ActionInstanceRebuild, authz.InstanceTarget(instanceID)); err != nil {
		return nil, err
	}
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, inst.NodeID, KindInstanceRebuild); err != nil {
		return nil, err
	}
	if inst.LifecycleState != "stopped" {
		return nil, errf(ErrPrecondition, "instance_not_stopped", "重建要求实例停机，当前 %s", inst.LifecycleState)
	}
	var cfg InstanceDesiredConfig
	if err := json.Unmarshal(inst.DesiredConfig, &cfg); err != nil {
		return nil, errf(ErrPrecondition, "desired_config_invalid", "实例期望配置记录非法")
	}
	if cfg.Image == nil {
		return nil, errf(ErrPrecondition, "no_image_record", "实例无原镜像记录")
	}
	keys := []string{instanceKey(instanceID)}
	if vol, err := s.st.VolumeByAttachedInstance(ctx, instanceID); err == nil {
		keys = append(keys, volumeKey(vol.ID))
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindInstanceRebuild,
		NodeID:         &inst.NodeID,
		TargetKind:     "instance",
		TargetID:       &instanceID,
		Params:         json.RawMessage(`{}`),
		DesiredChanges: mustJSON(map[string]any{"image": cfg.Image, "lifecycle_after": "stopped"}),
		ResourceKeys:   keys,
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后复核停机前置（复查 R1）。
		return requireInstanceStateTx(ctx, tx, instanceID, "instance_not_stopped", "stopped")
	})
}

// AcceptInstanceResize 受理资源调整（设计 §5.2：CPU/内存/GPU 在线；磁盘停机）。
// 期望配置与 config_version 递增同事务落库；实际结果以底层为准（漂移另行处置）。
func (s *Service) AcceptInstanceResize(ctx context.Context, actorID, instanceID uuid.UUID, p InstanceResizeParams, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if p.CPULimit == nil && p.MemoryLimitBytes == nil && p.RootDiskSizeBytes == nil {
		return nil, errf(ErrInvalid, "no_change", "至少指定一项调整")
	}
	if (p.CPULimit != nil && *p.CPULimit <= 0) ||
		(p.MemoryLimitBytes != nil && *p.MemoryLimitBytes <= 0) ||
		(p.RootDiskSizeBytes != nil && *p.RootDiskSizeBytes <= 0) {
		return nil, errf(ErrInvalid, "invalid_limit", "资源上限必须为正")
	}
	if err := s.authorize(ctx, actorID, authz.ActionInstanceResize, authz.InstanceTarget(instanceID)); err != nil {
		return nil, err
	}
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, inst.NodeID, KindInstanceResize); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"running", "stopped"}, inst.LifecycleState) {
		return nil, errf(ErrPrecondition, "instance_state_invalid", "实例当前状态不允许资源调整: %s", inst.LifecycleState)
	}
	if p.RootDiskSizeBytes != nil && inst.LifecycleState != "stopped" {
		return nil, errf(ErrPrecondition, "instance_not_stopped", "磁盘调整要求实例停机")
	}
	var cfg InstanceDesiredConfig
	if err := json.Unmarshal(inst.DesiredConfig, &cfg); err != nil {
		return nil, errf(ErrPrecondition, "desired_config_invalid", "实例期望配置记录非法")
	}
	changes := make(map[string]any)
	if p.CPULimit != nil {
		changes["cpu_limit"] = *p.CPULimit
	}
	if p.MemoryLimitBytes != nil {
		changes["memory_limit_bytes"] = *p.MemoryLimitBytes
	}
	if p.RootDiskSizeBytes != nil {
		changes["root_disk_size_bytes"] = *p.RootDiskSizeBytes
	}
	keys := []string{instanceKey(instanceID)}
	if p.RootDiskSizeBytes != nil {
		if vol, err := s.st.VolumeByAttachedInstance(ctx, instanceID); err == nil {
			keys = append(keys, volumeKey(vol.ID))
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindInstanceResize,
		NodeID:         &inst.NodeID,
		TargetKind:     "instance",
		TargetID:       &instanceID,
		Params:         mustJSON(p),
		DesiredChanges: mustJSON(changes),
		ResourceKeys:   keys,
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后重读生命周期与期望配置再合并写回（复查 R1：基于预读
		// 陈旧快照合并会丢失先前已确认的调整，lost update）。
		var state string
		var raw json.RawMessage
		if err := tx.QueryRow(ctx, `
			SELECT lifecycle_state, desired_config FROM instances WHERE id = $1 FOR UPDATE`,
			instanceID).Scan(&state, &raw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errf(ErrNotFound, "target_not_found", "实例不存在")
			}
			return fmt.Errorf("jobs: 重读实例期望配置: %w", err)
		}
		if !slices.Contains([]string{"running", "stopped"}, state) {
			return errf(ErrPrecondition, "instance_state_invalid", "实例当前状态不允许资源调整: %s", state)
		}
		if p.RootDiskSizeBytes != nil && state != "stopped" {
			return errf(ErrPrecondition, "instance_not_stopped", "磁盘调整要求实例停机")
		}
		var fresh InstanceDesiredConfig
		if err := json.Unmarshal(raw, &fresh); err != nil {
			return errf(ErrPrecondition, "desired_config_invalid", "实例期望配置记录非法")
		}
		mergeResizeParams(&fresh, p)
		return store.UpdateInstanceDesiredTx(ctx, tx, instanceID, mustJSON(fresh))
	})
}

// mergeResizeParams 把资源调整请求逐项合并进期望配置（受理事务内
// 重读最新期望后调用，复查 R1 lost update 防护）。
func mergeResizeParams(cfg *InstanceDesiredConfig, p InstanceResizeParams) {
	if p.CPULimit != nil {
		cfg.CPULimit = p.CPULimit
	}
	if p.MemoryLimitBytes != nil {
		cfg.MemoryLimitBytes = p.MemoryLimitBytes
	}
	if p.RootDiskSizeBytes != nil {
		if cfg.RootDisk == nil {
			cfg.RootDisk = &RootDiskParams{}
		}
		cfg.RootDisk.SizeBytes = *p.RootDiskSizeBytes
	}
}

// AcceptVolumeCreate 受理独立卷创建（设计 §6.3：卷管理权限单独授予）。
func (s *Service) AcceptVolumeCreate(ctx context.Context, actorID uuid.UUID, p VolumeCreateParams, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if p.ProjectID == uuid.Nil {
		return nil, errf(ErrInvalid, "invalid_project_id", "project_id 必填")
	}
	if !validName(p.Name) {
		return nil, errf(ErrInvalid, "invalid_name", "卷名称非法")
	}
	if p.PoolID == uuid.Nil {
		return nil, errf(ErrInvalid, "invalid_pool_id", "pool_id 必填")
	}
	if p.SizeBytes <= 0 {
		return nil, errf(ErrInvalid, "invalid_size", "卷容量必须为正")
	}
	if err := s.authorize(ctx, actorID, authz.ActionVolumeCreate, authz.ProjectTarget(p.ProjectID)); err != nil {
		return nil, err
	}
	proj, err := s.st.ProjectByID(ctx, p.ProjectID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	node, err := s.requireNodeAvailable(ctx, proj.NodeID, KindVolumeCreate)
	if err != nil {
		return nil, err
	}
	pool, err := s.st.StoragePoolByID(ctx, p.PoolID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errf(ErrNotFound, "pool_not_found", "存储池不存在")
		}
		return nil, err
	}
	if pool.NodeID != node.ID {
		return nil, errf(ErrPrecondition, "pool_node_mismatch", "存储池不属于目标节点")
	}
	// Project 获准池清单（设计 §6.1，F05 解释项 J3，F13 建模）：配置了
	// 获准行时所选池须在清单内；未配置任何行默认允许本节点全部已登记池。
	granted, configured, err := s.st.ProjectPoolGranted(ctx, proj.ID, p.PoolID)
	if err != nil {
		return nil, err
	}
	if configured && !granted {
		return nil, errf(ErrPrecondition, "pool_not_granted", "存储池不在 Project 获准清单内")
	}
	volID := uuid.New()
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindVolumeCreate,
		NodeID:         &proj.NodeID,
		TargetKind:     "volume",
		TargetID:       &volID,
		Params:         mustJSON(p),
		DesiredChanges: mustJSON(map[string]any{"pool_id": p.PoolID, "size_bytes": p.SizeBytes, "state_after": "available"}),
		ResourceKeys:   []string{volumeKey(volID)},
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		return store.InsertVolumeTx(ctx, tx, store.InsertVolumeParams{
			ID: volID, ProjectID: proj.ID, NodeID: proj.NodeID, PoolID: p.PoolID,
			Name: p.Name, SizeBytes: p.SizeBytes,
		})
	})
}

// AcceptVolumeDelete 受理卷删除（设计 §6.3：独立授权，仅未被使用的卷可删除）。
func (s *Service) AcceptVolumeDelete(ctx context.Context, actorID, volumeID uuid.UUID, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if err := s.authorize(ctx, actorID, authz.ActionVolumeDelete, authz.VolumeTarget(volumeID)); err != nil {
		return nil, err
	}
	vol, err := s.st.VolumeDetailByID(ctx, volumeID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, vol.NodeID, KindVolumeDelete); err != nil {
		return nil, err
	}
	if vol.AttachedInstanceID != nil {
		return nil, errf(ErrPrecondition, "volume_attached", "卷已关联实例，不可删除")
	}
	if vol.State != "available" {
		return nil, errf(ErrPrecondition, "volume_state_invalid", "卷当前状态不允许删除: %s", vol.State)
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindVolumeDelete,
		NodeID:         &vol.NodeID,
		TargetKind:     "volume",
		TargetID:       &volumeID,
		Params:         json.RawMessage(`{}`),
		DesiredChanges: json.RawMessage(`{"state_after":"deleted"}`),
		ResourceKeys:   []string{volumeKey(volumeID)},
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后复核卷状态/关联（复查 R1）。
		var state string
		var attached *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT state, attached_instance_id FROM volumes WHERE id = $1 FOR UPDATE`,
			volumeID).Scan(&state, &attached); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errf(ErrNotFound, "volume_not_found", "卷不存在")
			}
			return fmt.Errorf("jobs: 重读卷状态: %w", err)
		}
		if attached != nil {
			return errf(ErrPrecondition, "volume_attached", "卷已关联实例，不可删除")
		}
		if state != "available" {
			return errf(ErrPrecondition, "volume_state_invalid", "卷当前状态不允许删除: %s", state)
		}
		return nil
	})
}

// AcceptVolumeResize 受理卷容量调整（设计 §5.2：磁盘在相关实例停止后调整）。
func (s *Service) AcceptVolumeResize(ctx context.Context, actorID, volumeID uuid.UUID, p VolumeResizeParams, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if p.SizeBytes <= 0 {
		return nil, errf(ErrInvalid, "invalid_size", "卷容量必须为正")
	}
	if err := s.authorize(ctx, actorID, authz.ActionVolumeResize, authz.VolumeTarget(volumeID)); err != nil {
		return nil, err
	}
	vol, err := s.st.VolumeDetailByID(ctx, volumeID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if p.SizeBytes == vol.SizeBytes {
		return nil, errf(ErrInvalid, "no_change", "容量未变化")
	}
	if _, err := s.requireNodeAvailable(ctx, vol.NodeID, KindVolumeResize); err != nil {
		return nil, err
	}
	if vol.State != "available" && vol.State != "attached" {
		return nil, errf(ErrPrecondition, "volume_state_invalid", "卷当前状态不允许调整: %s", vol.State)
	}
	keys := []string{volumeKey(volumeID)}
	if vol.AttachedInstanceID != nil {
		inst, err := s.st.InstanceDetailByID(ctx, *vol.AttachedInstanceID)
		if err != nil {
			return nil, mapStoreError(err)
		}
		if inst.LifecycleState != "stopped" {
			return nil, errf(ErrPrecondition, "instance_not_stopped", "卷关联实例未停机，不可调整容量")
		}
		keys = append(keys, instanceKey(inst.ID))
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindVolumeResize,
		NodeID:         &vol.NodeID,
		TargetKind:     "volume",
		TargetID:       &volumeID,
		Params:         mustJSON(p),
		DesiredChanges: mustJSON(map[string]any{"size_bytes": p.SizeBytes}),
		ResourceKeys:   keys,
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后重读卷状态/容量/关联并复核前置（复查 R1）。
		var state string
		var size int64
		var attached *uuid.UUID
		if err := tx.QueryRow(ctx, `
			SELECT state, size_bytes, attached_instance_id FROM volumes WHERE id = $1 FOR UPDATE`,
			volumeID).Scan(&state, &size, &attached); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errf(ErrNotFound, "volume_not_found", "卷不存在")
			}
			return fmt.Errorf("jobs: 重读卷状态: %w", err)
		}
		if state != "available" && state != "attached" {
			return errf(ErrPrecondition, "volume_state_invalid", "卷当前状态不允许调整: %s", state)
		}
		if p.SizeBytes == size {
			return errf(ErrInvalid, "no_change", "容量未变化")
		}
		if attached != nil {
			if err := requireInstanceStateTx(ctx, tx, *attached, "instance_not_stopped", "stopped"); err != nil {
				return err
			}
		}
		return store.UpdateVolumeSizeTx(ctx, tx, volumeID, p.SizeBytes)
	})
}

// AcceptGPUAttach 受理 GPU 附加（设计 §5.2：按授权在线添加；校验实例 resize、
// 设备存在、同节点、独占冲突）。分配关系在回执确认成功后登记（receipt.go）。
func (s *Service) AcceptGPUAttach(ctx context.Context, actorID, instanceID, gpuID uuid.UUID, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if err := s.authorize(ctx, actorID, authz.ActionGPUAttach, authz.InstanceTarget(instanceID)); err != nil {
		return nil, err
	}
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, inst.NodeID, KindGPUAssign); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"running", "stopped"}, inst.LifecycleState) {
		return nil, errf(ErrPrecondition, "instance_state_invalid", "实例当前状态不允许 GPU 附加: %s", inst.LifecycleState)
	}
	g, err := s.st.GPUByID(ctx, gpuID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errf(ErrNotFound, "gpu_not_found", "GPU 不存在")
		}
		return nil, err
	}
	if g.NodeID != inst.NodeID {
		return nil, errf(ErrPrecondition, "gpu_node_mismatch", "GPU 不属于实例所在节点")
	}
	if _, err := s.st.ActiveGPUAssignment(ctx, gpuID, instanceID); err == nil {
		return nil, errf(ErrPrecondition, "gpu_already_assigned", "GPU 已附加到该实例")
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if g.Exclusive {
		n, err := s.st.CountActiveGPUAssignments(ctx, gpuID)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			return nil, &Error{Kind: ErrConflict, Reason: "gpu_exclusive", Message: "独占 GPU 已授予其他实例", Keys: []string{gpuKey(gpuID)}}
		}
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindGPUAssign,
		NodeID:         &inst.NodeID,
		TargetKind:     "instance",
		TargetID:       &instanceID,
		Params:         mustJSON(map[string]string{"gpu_id": gpuID.String()}),
		DesiredChanges: mustJSON(map[string]string{"gpu_id": gpuID.String(), "device_id": g.DeviceID, "action": "attach"}),
		ResourceKeys:   []string{instanceKey(instanceID), gpuKey(gpuID)},
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后复核生命周期（复查 R1；独占校验在确认事务内 FOR UPDATE 复核）。
		return requireInstanceStateTx(ctx, tx, instanceID, "instance_state_invalid", "running", "stopped")
	})
}

// AcceptGPUDetach 受理 GPU 移除（设计 §5.2：按授权在线移除；须存在有效分配）。
func (s *Service) AcceptGPUDetach(ctx context.Context, actorID, instanceID, gpuID uuid.UUID, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, actorID, idemKey); err != nil || res != nil {
		return res, err
	}
	if err := s.authorize(ctx, actorID, authz.ActionGPUDetach, authz.InstanceTarget(instanceID)); err != nil {
		return nil, err
	}
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if _, err := s.requireNodeAvailable(ctx, inst.NodeID, KindGPUUnassign); err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"running", "stopped"}, inst.LifecycleState) {
		return nil, errf(ErrPrecondition, "instance_state_invalid", "实例当前状态不允许 GPU 移除: %s", inst.LifecycleState)
	}
	g, err := s.st.GPUByID(ctx, gpuID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errf(ErrNotFound, "gpu_not_found", "GPU 不存在")
		}
		return nil, err
	}
	if g.NodeID != inst.NodeID {
		return nil, errf(ErrPrecondition, "gpu_node_mismatch", "GPU 不属于实例所在节点")
	}
	if _, err := s.st.ActiveGPUAssignment(ctx, gpuID, instanceID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errf(ErrPrecondition, "gpu_not_assigned", "GPU 未附加到该实例")
		}
		return nil, err
	}
	return s.enqueue(ctx, actorID, store.EnqueueJobParams{
		Kind:           KindGPUUnassign,
		NodeID:         &inst.NodeID,
		TargetKind:     "instance",
		TargetID:       &instanceID,
		Params:         mustJSON(map[string]string{"gpu_id": gpuID.String()}),
		DesiredChanges: mustJSON(map[string]string{"gpu_id": gpuID.String(), "device_id": g.DeviceID, "action": "detach"}),
		ResourceKeys:   []string{instanceKey(instanceID), gpuKey(gpuID)},
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		// 锁获取后复核生命周期（复查 R1）。
		return requireInstanceStateTx(ctx, tx, instanceID, "instance_state_invalid", "running", "stopped")
	})
}

// AcceptProjectProvision 受理管理员显式开通受管 Project（设计 §5.1）。
// 仅 platform_admin；校验节点可用与用户存在；IncusName 经 executor.ProjectName
// 由用户 UUID 派生（与 Executor 一致，不开放自定义命名/隔离配置）。
// 幂等：同 node+user 重复开通复用既有 projects 行（ON CONFLICT(node_id,user_id)），
// EnsureProject 节点侧自身幂等。projects 行与获准池清单同任务行同事务落库；
// 开通状态由任务体现（projects 无状态列）。未指定池清单时沿用既有获准清单
// （重复开通不得解除 Incus 侧池限制，fail-closed）。
func (s *Service) AcceptProjectProvision(ctx context.Context, adminID uuid.UUID, p ProjectProvisionParams, idemKey string) (*AcceptResult, error) {
	if res, err := s.replayLookup(ctx, adminID, idemKey); err != nil || res != nil {
		return res, err
	}
	if p.NodeID == uuid.Nil {
		return nil, errf(ErrInvalid, "invalid_node_id", "node_id 必填")
	}
	if p.UserID == uuid.Nil {
		return nil, errf(ErrInvalid, "invalid_user_id", "user_id 必填")
	}
	if p.InstanceLimit != nil && *p.InstanceLimit <= 0 {
		return nil, errf(ErrInvalid, "invalid_instance_limit", "容器数量上限必须为正")
	}
	for _, n := range p.AllowedNetworks {
		if !validName(n) {
			return nil, errf(ErrInvalid, "invalid_network", "受管网络名非法: %s", n)
		}
	}
	// 仅平台管理员（与 authz.requireAdmin 同口径：platform_admin 授权）。
	admin, err := s.st.HasPlatformAdmin(ctx, adminID)
	if err != nil {
		return nil, err
	}
	if !admin {
		return nil, errf(ErrForbidden, "no_grant", "无此操作权限")
	}
	node, err := s.requireNodeAvailable(ctx, p.NodeID, KindProjectProvision)
	if err != nil {
		return nil, err
	}
	if _, err := s.st.UserByID(ctx, p.UserID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errf(ErrNotFound, "user_not_found", "用户不存在")
		}
		return nil, err
	}
	incusName, err := executor.ProjectName(p.UserID.String())
	if err != nil {
		return nil, errf(ErrInvalid, "invalid_user_id", "用户标识非法")
	}

	// 池允许清单：UUID/存在性/节点归属核验，解析为节点本地池名（下发 Executor）。
	poolIDs := make([]uuid.UUID, 0, len(p.AllowedStoragePools))
	poolNames := make([]string, 0, len(p.AllowedStoragePools))
	seen := make(map[uuid.UUID]bool, len(p.AllowedStoragePools))
	for _, raw := range p.AllowedStoragePools {
		pid, err := uuid.Parse(raw)
		if err != nil || pid == uuid.Nil {
			return nil, errf(ErrInvalid, "invalid_pool_id", "存储池标识非法: %s", raw)
		}
		if seen[pid] {
			continue
		}
		seen[pid] = true
		pool, err := s.st.StoragePoolByID(ctx, pid)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, errf(ErrNotFound, "pool_not_found", "存储池不存在")
			}
			return nil, err
		}
		if pool.NodeID != node.ID {
			return nil, errf(ErrPrecondition, "pool_node_mismatch", "存储池不属于目标节点")
		}
		poolIDs = append(poolIDs, pid)
		poolNames = append(poolNames, pool.Name)
	}

	// 既有行预读：锁键/任务目标须指向实际行 ID（首次开通预生成，upsert
	// 冲突复用时在 apply 内复核返回 ID）。
	projID := uuid.New()
	existing, err := s.st.ProjectByNodeUser(ctx, p.NodeID, p.UserID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err == nil {
		projID = existing.ID
		if existing.IncusName != incusName {
			return nil, errf(ErrPrecondition, "project_name_mismatch", "既有 Project 名称与派生名不符")
		}
		// 未指定池清单时沿用既有获准清单（解析为池名下发，Incus 侧限制不解除）。
		if len(poolIDs) == 0 {
			granted, err := s.st.ListProjectPoolGrants(ctx, projID)
			if err != nil {
				return nil, err
			}
			for _, pid := range granted {
				pool, err := s.st.StoragePoolByID(ctx, pid)
				if err != nil {
					if errors.Is(err, store.ErrNotFound) {
						return nil, errf(ErrPrecondition, "granted_pool_missing", "获准清单中的存储池已不存在: %s", pid)
					}
					return nil, err
				}
				if pool.NodeID != node.ID {
					return nil, errf(ErrPrecondition, "pool_node_mismatch", "获准清单中的存储池不属于目标节点")
				}
				poolNames = append(poolNames, pool.Name)
			}
		}
	}

	// 节点执行参数（分发漏斗原样透传：字段均为节点本地标识，无需富化；
	// 与 Executor ProjectProvisionParams schema 一致）。
	execParams := map[string]any{"internal_id": p.UserID.String()}
	if p.InstanceLimit != nil {
		execParams["limits_containers"] = *p.InstanceLimit
	}
	if len(poolNames) > 0 {
		execParams["allowed_storage_pools"] = poolNames
	}
	if len(p.AllowedNetworks) > 0 {
		execParams["allowed_networks"] = p.AllowedNetworks
	}
	res, err := s.enqueue(ctx, adminID, store.EnqueueJobParams{
		Kind:       KindProjectProvision,
		NodeID:     &node.ID,
		TargetKind: "project",
		TargetID:   &projID,
		Params:     mustJSON(execParams),
		DesiredChanges: mustJSON(map[string]any{
			"incus_name": incusName, "instance_limit": p.InstanceLimit,
			"allowed_storage_pools": poolNames, "allowed_networks": p.AllowedNetworks,
		}),
		ResourceKeys: []string{projectProvisionKey(projID)},
	}, idemKey, func(ctx context.Context, tx pgx.Tx, _ *store.Job) error {
		proj, err := store.EnsureProjectRowTx(ctx, tx, projID, p.NodeID, p.UserID, incusName, p.InstanceLimit)
		if err != nil {
			return err
		}
		if proj.ID != projID {
			// 并发首次开通竞态：行由并发受理创建并复用，锁键须指向实际行；
			// 按资源冲突拒绝本次受理（重试走既有行复用路径）。
			return &Error{Kind: ErrConflict, Reason: "resource_locked",
				Message: "Project 正被并发开通", Keys: []string{projectProvisionKey(proj.ID)}}
		}
		if len(poolIDs) > 0 {
			return store.SetProjectPoolGrantsTx(ctx, tx, proj.ID, poolIDs)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// F18：管理员开通动作审计（与授权/节点管理同口径；任务受理/结果审计
	// 由通用路径另行记录）。幂等重放不重复记录。
	if !res.Replayed {
		s.recordAudit(ctx, store.AuditEvent{
			ActorID: &adminID, NodeID: &node.ID, TargetKind: "project", TargetID: &projID,
			Action: store.AuditProjectProvision, AuthorizationResult: store.AuditAuthAllowed, JobID: &res.Job.ID,
			Details: mustJSON(map[string]any{
				"user_id": p.UserID.String(), "incus_name": incusName,
				"instance_limit": p.InstanceLimit, "pool_count": len(poolIDs),
			}),
		})
	}
	return res, nil
}
