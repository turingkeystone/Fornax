package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// 本文件提供 F05 Worker 与任务查询所需的存储操作：释放领取（占位分发器退回）、
// 租约到期回收、回执读取、节点未决任务列表与按授权可见性过滤的任务列表。

// ReleaseJobClaim 把 claimed 任务退回 queued（分发未实际发生，如占位分发器退回）：
// 清除 claimed_by/lease_expires_at，并回退本次领取计入的 attempts
// （attempts 语义为分发尝试次数，未分发的领取不计入）。
// 仅限领取者本人操作；非 claimed 状态返回 ErrInvalidTransition。
func (s *Store) ReleaseJobClaim(ctx context.Context, jobID uuid.UUID, workerID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs SET
			status = 'queued', claimed_by = NULL, lease_expires_at = NULL,
			attempts = GREATEST(attempts - 1, 0), updated_at = now()
		WHERE id = $1 AND status = 'claimed' AND claimed_by = $2`, jobID, workerID)
	if err != nil {
		return fmt.Errorf("store: 退回任务领取: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return s.diagnoseTransition(ctx, jobID, &workerID, []JobStatus{JobClaimed})
	}
	return nil
}

// ReclaimExpiredLeases 回收租约到期的未决任务（设计 §2.4，F02 预留索引 idx_jobs_lease）：
//   - claimed（未确认分发）→ 退回 queued 供重试（重试辨别由 F05 服务层按回执执行）；
//   - dispatched/running（已分发，结果不明）→ pending_verification，保留资源锁。
//
// 使用 FOR UPDATE SKIP LOCKED，并发回收不阻塞、不重复。返回退回与转核对的数量。
func (s *Store) ReclaimExpiredLeases(ctx context.Context) (requeued, pending int, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("store: 开启租约回收事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT id, status FROM jobs
		WHERE status IN ('claimed', 'dispatched', 'running')
			AND lease_expires_at IS NOT NULL AND lease_expires_at < now()
		FOR UPDATE SKIP LOCKED`)
	if err != nil {
		return 0, 0, fmt.Errorf("store: 选取租约到期任务: %w", err)
	}
	var requeueIDs, verifyIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		var status JobStatus
		if err := rows.Scan(&id, &status); err != nil {
			rows.Close()
			return 0, 0, fmt.Errorf("store: 扫描租约到期任务: %w", err)
		}
		if status == JobClaimed {
			requeueIDs = append(requeueIDs, id)
		} else {
			verifyIDs = append(verifyIDs, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, fmt.Errorf("store: 遍历租约到期任务: %w", err)
	}

	if len(requeueIDs) > 0 {
		tag, err := tx.Exec(ctx, `
			UPDATE jobs SET status = 'queued', claimed_by = NULL, lease_expires_at = NULL, updated_at = now()
			WHERE id = ANY($1)`, requeueIDs)
		if err != nil {
			return 0, 0, fmt.Errorf("store: 退回租约到期任务: %w", err)
		}
		requeued = int(tag.RowsAffected())
	}
	if len(verifyIDs) > 0 {
		tag, err := tx.Exec(ctx, `
			UPDATE jobs SET status = 'pending_verification',
				error = '租约到期，执行结果待核对', updated_at = now()
			WHERE id = ANY($1)`, verifyIDs)
		if err != nil {
			return 0, 0, fmt.Errorf("store: 租约到期转待核对: %w", err)
		}
		pending = int(tag.RowsAffected())
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, fmt.Errorf("store: 提交租约回收事务: %w", err)
	}
	return requeued, pending, nil
}

// ListJobReceipts 返回任务的全部回执（实际执行记录，重试辨别与核对用），
// 按 (received_at, id) 排序。
func (s *Store) ListJobReceipts(ctx context.Context, jobID uuid.UUID) ([]Receipt, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, job_id, node_id, connection_generation, payload, received_at, persisted_at
		FROM job_receipts WHERE job_id = $1 ORDER BY received_at, id`, jobID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询任务回执: %w", err)
	}
	defer rows.Close()
	var out []Receipt
	for rows.Next() {
		var r Receipt
		if err := rows.Scan(&r.ID, &r.JobID, &r.NodeID, &r.ConnectionGeneration, &r.Payload, &r.ReceivedAt, &r.PersistedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描任务回执: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历任务回执: %w", err)
	}
	return out, nil
}

// ListActiveJobsByNode 返回节点的全部未决任务（queued/claimed/dispatched/running），
// 按 (created_at, id) 排序。节点离线处置用（设计 §3.4）。
func (s *Store) ListActiveJobsByNode(ctx context.Context, nodeID uuid.UUID) ([]*Job, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+jobColumns+` FROM jobs
		WHERE node_id = $1 AND status IN ('queued', 'claimed', 'dispatched', 'running')
		ORDER BY created_at, id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点未决任务: %w", err)
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描节点未决任务: %w", err)
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历节点未决任务: %w", err)
	}
	return out, nil
}

// JobFilter 为任务列表过滤条件。
type JobFilter struct {
	ActorID    *uuid.UUID // 按提交者过滤
	NodeID     *uuid.UUID
	Status     *JobStatus
	TargetKind string
	TargetID   *uuid.UUID
	// VisibleFor 非 nil 时按该用户的可见性过滤：本人提交的任务，或目标为其
	// 可见资源（实例 view / 归属 Project view；卷归属 Project view；Project view）。
	// nil 表示不受限（platform_admin）。
	VisibleFor *uuid.UUID
	Limit      int // 默认 50，上限 200
	Offset     int
}

// ListJobs 按过滤条件列出任务，按 (created_at DESC, id DESC) 排序。
// 可见性语义与 F04 授权一致：实例查看可由实例级 view 或归属 Project view 满足；
// 卷查看由归属 Project view 满足；已删除实例/卷不出现在他人可见集合中
// （本人提交的任务始终可见）。
func (s *Store) ListJobs(ctx context.Context, f JobFilter) ([]*Job, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.ActorID != nil {
		conds = append(conds, "actor_id = "+arg(*f.ActorID))
	}
	if f.NodeID != nil {
		conds = append(conds, "node_id = "+arg(*f.NodeID))
	}
	if f.Status != nil {
		conds = append(conds, "status = "+arg(string(*f.Status)))
	}
	if f.TargetKind != "" {
		conds = append(conds, "target_kind = "+arg(f.TargetKind))
	}
	if f.TargetID != nil {
		conds = append(conds, "target_id = "+arg(*f.TargetID))
	}
	if f.VisibleFor != nil {
		v := arg(*f.VisibleFor)
		conds = append(conds, `(actor_id = `+v+`
			OR (target_kind = 'instance' AND target_id IN (
				SELECT i.id FROM instances i WHERE i.lifecycle_state <> 'deleted' AND (
					EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'instance' AND g.target_id = i.id AND g.permission = 'view')
					OR EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'project' AND g.target_id = i.project_id AND g.permission = 'view'))))
			OR (target_kind = 'volume' AND target_id IN (
				SELECT vol.id FROM volumes vol WHERE vol.state <> 'deleted' AND
					EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'project' AND g.target_id = vol.project_id AND g.permission = 'view')))
			OR (target_kind = 'project' AND target_id IN (
				SELECT g.target_id FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'project' AND g.permission = 'view')))`)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+jobColumns+` FROM jobs`+where+`
		ORDER BY created_at DESC, id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询任务列表: %w", err)
	}
	defer rows.Close()
	out := make([]*Job, 0)
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描任务列表: %w", err)
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历任务列表: %w", err)
	}
	return out, nil
}

// HasPlatformAdmin 报告用户是否持有 platform_admin（任务可见性判定用）。
func (s *Store) HasPlatformAdmin(ctx context.Context, userID uuid.UUID) (bool, error) {
	return s.HasGrant(ctx, userID, ScopePlatform, nil, PermissionPlatformAdmin)
}
