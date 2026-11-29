package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GPUAssignment 对应 gpu_assignments 表一行（设计 §5.2）。
type GPUAssignment struct {
	ID         uuid.UUID
	GPUID      uuid.UUID
	InstanceID uuid.UUID
	State      string
	AssignedAt time.Time
	ReleasedAt *time.Time
}

// CreateGPUAssignment 登记实例与物理 GPU 的有效分配。
// 独占 GPU（gpus.exclusive=true）在事务内锁定 GPU 行后校验有效分配数，
// 已有有效分配时返回 ErrResourceConflict（部分唯一索引无法引用 gpus.exclusive，
// 故独占约束以事务校验落实；(gpu_id, instance_id) 的重复有效分配由部分唯一索引兜底）。
// 调用方（后续功能）须先持有相应 job 资源锁（gpu:<id>、instance:<id>）。
func (s *Store) CreateGPUAssignment(ctx context.Context, gpuID, instanceID uuid.UUID) (*GPUAssignment, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启 GPU 分配事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exclusive bool
	err = tx.QueryRow(ctx, `SELECT exclusive FROM gpus WHERE id = $1 FOR UPDATE`, gpuID).Scan(&exclusive)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 锁定 GPU: %w", err)
	}

	if exclusive {
		var active int
		err := tx.QueryRow(ctx, `
			SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&active)
		if err != nil {
			return nil, fmt.Errorf("store: 统计独占 GPU 有效分配: %w", err)
		}
		if active > 0 {
			return nil, &conflictError{keys: []string{"gpu:" + gpuID.String()}}
		}
	}

	var a GPUAssignment
	err = tx.QueryRow(ctx, `
		INSERT INTO gpu_assignments (gpu_id, instance_id)
		VALUES ($1, $2)
		RETURNING id, gpu_id, instance_id, state, assigned_at, released_at`,
		gpuID, instanceID).
		Scan(&a.ID, &a.GPUID, &a.InstanceID, &a.State, &a.AssignedAt, &a.ReleasedAt)
	if err != nil {
		if isUniqueViolation(err, "uq_gpu_assignments_active") {
			return nil, &conflictError{keys: []string{"gpu:" + gpuID.String(), "instance:" + instanceID.String()}}
		}
		// 实例不存在时映射为统一哨兵，与 GPU 不存在的 ErrNotFound 语义对称。
		if isForeignKeyViolation(err, "gpu_assignments_instance_id_fkey") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: 写入 GPU 分配: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交 GPU 分配事务: %w", err)
	}
	return &a, nil
}

// ReleaseGPUAssignment 把有效分配置为 released。
func (s *Store) ReleaseGPUAssignment(ctx context.Context, assignmentID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE gpu_assignments SET state = 'released', released_at = now()
		WHERE id = $1 AND state = 'active'`, assignmentID)
	if err != nil {
		return fmt.Errorf("store: 释放 GPU 分配: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
