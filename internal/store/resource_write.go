package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供任务受理/确认事务内的资源写入（F05，设计 §2.4：任务、期望变更与
// 资源冲突关系同一 PostgreSQL 事务）。全部函数要求调用方已开启事务并持有
// 相应 job 资源锁；由 EnqueueJobWithApply / ConfirmReceiptWithApply 等回调使用。
// lifecycle_state/state 反映已确认的实际状态：受理只写期望配置，确认时推进状态。

// InsertInstanceParams 为受理创建任务时登记实例的输入。
type InsertInstanceParams struct {
	ID            uuid.UUID // 调用方预生成，供资源锁与卷关联引用
	ProjectID     uuid.UUID
	NodeID        uuid.UUID
	Name          string
	DesiredConfig json.RawMessage
	CreatedJobID  uuid.UUID
}

// InsertInstanceTx 在事务内登记实例（lifecycle_state='pending'，config_version=1）。
// 名称重复（部分唯一索引 uq_instances_project_name，仅约束未删除状态，迁移 00009）
// 返回 ErrResourceConflict，事务由调用方回滚；已删除记录不占用名称。
func InsertInstanceTx(ctx context.Context, tx pgx.Tx, p InsertInstanceParams) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO instances (id, project_id, node_id, name, desired_config, lifecycle_state, created_job_id)
		VALUES ($1, $2, $3, $4, $5, 'pending', $6)`,
		p.ID, p.ProjectID, p.NodeID, p.Name, rawJSONOrEmpty(p.DesiredConfig), p.CreatedJobID)
	if err != nil {
		if isUniqueViolation(err, "uq_instances_project_name") {
			return &conflictError{keys: []string{"instance-name:" + p.ProjectID.String() + ":" + p.Name}}
		}
		return fmt.Errorf("store: 登记实例: %w", err)
	}
	return nil
}

// UpdateInstanceDesiredTx 在事务内写入实例期望配置并递增 config_version。
// 状态谓词守卫（F05 复查 R1）：已删除实例不接受期望写入，防止陈旧快照
// 合并写回污染已删除记录；行不存在或已删除返回 ErrNotFound。
func UpdateInstanceDesiredTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, desiredConfig json.RawMessage) error {
	tag, err := tx.Exec(ctx, `
		UPDATE instances SET desired_config = $2, config_version = config_version + 1, updated_at = now()
		WHERE id = $1 AND lifecycle_state <> 'deleted'`, instanceID, rawJSONOrEmpty(desiredConfig))
	if err != nil {
		return fmt.Errorf("store: 写入实例期望配置: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetInstanceLifecycleTx 在事务内推进实例生命周期状态（结果确认后）。
func SetInstanceLifecycleTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, state string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE instances SET lifecycle_state = $2, updated_at = now() WHERE id = $1`, instanceID, state)
	if err != nil {
		return fmt.Errorf("store: 推进实例生命周期: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteInstanceTx 在事务内删除实例登记行（仅用于未确认提交即取消的创建任务：
// 底层从未创建，登记行随之撤销；关联卷由调用方同事务恢复）。
func DeleteInstanceTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID) error {
	_, err := tx.Exec(ctx, `DELETE FROM instances WHERE id = $1`, instanceID)
	if err != nil {
		return fmt.Errorf("store: 撤销实例登记: %w", err)
	}
	return nil
}

// InsertVolumeParams 为受理创建任务时登记独立卷的输入。
type InsertVolumeParams struct {
	ID        uuid.UUID // 调用方预生成，供资源锁引用
	ProjectID uuid.UUID
	NodeID    uuid.UUID
	PoolID    uuid.UUID
	Name      string
	SizeBytes int64
}

// InsertVolumeTx 在事务内登记独立卷（state='pending'，config_version=1）。
// 名称重复（部分唯一索引 uq_volumes_project_name，仅约束未删除状态，迁移 00009）
// 返回 ErrResourceConflict；已删除记录不占用名称。
func InsertVolumeTx(ctx context.Context, tx pgx.Tx, p InsertVolumeParams) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO volumes (id, project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, $4, $5, $6, 'pending')`,
		p.ID, p.ProjectID, p.NodeID, p.PoolID, p.Name, p.SizeBytes)
	if err != nil {
		if isUniqueViolation(err, "uq_volumes_project_name") {
			return &conflictError{keys: []string{"volume-name:" + p.ProjectID.String() + ":" + p.Name}}
		}
		return fmt.Errorf("store: 登记独立卷: %w", err)
	}
	return nil
}

// DeleteVolumeTx 在事务内删除卷登记行（仅用于未确认提交即取消的创建任务：
// 底层从未创建，登记行随之撤销）。
func DeleteVolumeTx(ctx context.Context, tx pgx.Tx, volumeID uuid.UUID) error {
	_, err := tx.Exec(ctx, `DELETE FROM volumes WHERE id = $1`, volumeID)
	if err != nil {
		return fmt.Errorf("store: 撤销卷登记: %w", err)
	}
	return nil
}

// UpdateVolumeSizeTx 在事务内写入卷期望容量并递增 config_version。
func UpdateVolumeSizeTx(ctx context.Context, tx pgx.Tx, volumeID uuid.UUID, sizeBytes int64) error {
	tag, err := tx.Exec(ctx, `
		UPDATE volumes SET size_bytes = $2, config_version = config_version + 1, updated_at = now()
		WHERE id = $1`, volumeID, sizeBytes)
	if err != nil {
		return fmt.Errorf("store: 写入卷期望容量: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetVolumeStateTx 在事务内推进卷状态（结果确认后）。
func SetVolumeStateTx(ctx context.Context, tx pgx.Tx, volumeID uuid.UUID, state string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE volumes SET state = $2, updated_at = now() WHERE id = $1`, volumeID, state)
	if err != nil {
		return fmt.Errorf("store: 推进卷状态: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetVolumeAttachmentTx 在事务内写入/解除卷与实例的关联并推进卷状态，
// 递增 config_version（关联属期望配置的一部分，设计 §6.3）。
// instanceID 为 nil 表示解除关联。
// 状态谓词守卫（F05 复查 R1）：已删除卷不接受关联写入，防止删除确认与
// 受理竞态窗口内已删除卷被复活；行不存在或已删除返回 ErrNotFound。
func SetVolumeAttachmentTx(ctx context.Context, tx pgx.Tx, volumeID uuid.UUID, instanceID *uuid.UUID, state string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE volumes SET attached_instance_id = $2, state = $3, config_version = config_version + 1, updated_at = now()
		WHERE id = $1 AND state <> 'deleted'`, volumeID, instanceID, state)
	if err != nil {
		if isUniqueViolation(err, "uq_volumes_attached_instance") {
			return &conflictError{keys: []string{"volume:" + volumeID.String()}}
		}
		return fmt.Errorf("store: 写入卷关联: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetVolumeAccountTx 在事务内登记卷的 Linux 账户记录（设计 §6.3：卷记录
// 已关联的用户、Linux 账户和容器内 UID/GID；重新选用卷时沿用既有数字身份）。
// 账户记录为归属留档，不递增 config_version（关联/容量变更才递增）。
// 解除关联时不清除（卷保留账户记录供再次选用核验）。
func SetVolumeAccountTx(ctx context.Context, tx pgx.Tx, volumeID uuid.UUID, username string, uid, gid int32) error {
	tag, err := tx.Exec(ctx, `
		UPDATE volumes SET linux_account = $2, linux_uid = $3, linux_gid = $4, updated_at = now()
		WHERE id = $1`, volumeID, username, uid, gid)
	if err != nil {
		return fmt.Errorf("store: 登记卷账户记录: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateGPUAssignmentTx 在事务内登记 GPU 有效分配（独占校验与 CreateGPUAssignment 一致）。
// 调用方须已持有 gpu:<id>、instance:<id> 资源锁。
func CreateGPUAssignmentTx(ctx context.Context, tx pgx.Tx, gpuID, instanceID uuid.UUID) error {
	var exclusive bool
	err := tx.QueryRow(ctx, `SELECT exclusive FROM gpus WHERE id = $1 FOR UPDATE`, gpuID).Scan(&exclusive)
	if err != nil {
		return fmt.Errorf("store: 锁定 GPU: %w", err)
	}
	if exclusive {
		var active int
		err := tx.QueryRow(ctx, `
			SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&active)
		if err != nil {
			return fmt.Errorf("store: 统计独占 GPU 有效分配: %w", err)
		}
		if active > 0 {
			return &conflictError{keys: []string{"gpu:" + gpuID.String()}}
		}
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO gpu_assignments (gpu_id, instance_id) VALUES ($1, $2)`, gpuID, instanceID)
	if err != nil {
		if isUniqueViolation(err, "uq_gpu_assignments_active") {
			return &conflictError{keys: []string{"gpu:" + gpuID.String(), "instance:" + instanceID.String()}}
		}
		return fmt.Errorf("store: 写入 GPU 分配: %w", err)
	}
	return nil
}

// ReleaseGPUAssignmentTx 在事务内把 (GPU, 实例) 的有效分配置为 released。
// 无有效分配返回 ErrNotFound。
func ReleaseGPUAssignmentTx(ctx context.Context, tx pgx.Tx, gpuID, instanceID uuid.UUID) error {
	tag, err := tx.Exec(ctx, `
		UPDATE gpu_assignments SET state = 'released', released_at = now()
		WHERE gpu_id = $1 AND instance_id = $2 AND state = 'active'`, gpuID, instanceID)
	if err != nil {
		return fmt.Errorf("store: 释放 GPU 分配: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ReleaseInstanceGPUAssignmentsTx 在事务内释放实例的全部有效 GPU 分配
// （实例删除确认后，设备授权随实例撤销，设计 §5.2/§4.3）。
func ReleaseInstanceGPUAssignmentsTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		UPDATE gpu_assignments SET state = 'released', released_at = now()
		WHERE instance_id = $1 AND state = 'active'`, instanceID)
	if err != nil {
		return fmt.Errorf("store: 释放实例 GPU 分配: %w", err)
	}
	return nil
}
