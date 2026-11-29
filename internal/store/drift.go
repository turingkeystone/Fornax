package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供配置漂移（F09，设计 §4.2）的读取与处置存储层。漂移登记（open）由
// F08 InsertResourceEvent 写入；本文件补充查询与管理员裁定（采纳实际/恢复期望）。
// drift_records 由 F02 迁移 00006 建立，resolution_job_id 由 F09 迁移 00012 追加。

// DriftRecord 为 drift_records 表一行（漂移登记与处置记录）。
type DriftRecord struct {
	ID              uuid.UUID
	NodeID          uuid.UUID
	ResourceKind    string
	ResourceID      uuid.UUID
	DesiredSnapshot json.RawMessage
	ActualSnapshot  json.RawMessage
	DetectedAt      time.Time
	Status          string  // open / resolved
	Resolution      *string // adopt_actual / restore_desired
	ResolvedBy      *uuid.UUID
	ResolvedAt      *time.Time
	ResolutionJobID *uuid.UUID
}

const driftColumns = `id, node_id, resource_kind, resource_id, desired_snapshot, actual_snapshot,
	detected_at, status, resolution, resolved_by, resolved_at, resolution_job_id`

func scanDrift(row pgx.Row) (*DriftRecord, error) {
	var d DriftRecord
	var resolution *string
	var resolvedBy, jobID *uuid.UUID
	var resolvedAt *time.Time
	err := row.Scan(&d.ID, &d.NodeID, &d.ResourceKind, &d.ResourceID,
		&d.DesiredSnapshot, &d.ActualSnapshot, &d.DetectedAt, &d.Status,
		&resolution, &resolvedBy, &resolvedAt, &jobID)
	if err != nil {
		return nil, err
	}
	d.Resolution, d.ResolvedBy, d.ResolvedAt, d.ResolutionJobID = resolution, resolvedBy, resolvedAt, jobID
	return &d, nil
}

// DriftByID 按标识读取漂移记录；不存在返回 ErrNotFound。
func (s *Store) DriftByID(ctx context.Context, id uuid.UUID) (*DriftRecord, error) {
	d, err := scanDrift(s.pool.QueryRow(ctx, `SELECT `+driftColumns+` FROM drift_records WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询漂移: %w", err)
	}
	return d, nil
}

// ListDriftByNode 列出节点漂移记录（按发现时间降序，限量返回最新 limit 条，
// F09 复查 M8：resolved 历史随运行时长累积，无界查询令单请求内存/DB 负载
// 无界增长）。limit 非正时取缺省 500。status 为空表示全部，否则按
// open/resolved 过滤（取值由调用方校验）。调用方可见性过滤在该最新窗口内执行。
func (s *Store) ListDriftByNode(ctx context.Context, nodeID uuid.UUID, status string, limit int) ([]DriftRecord, error) {
	if limit <= 0 {
		limit = 500
	}
	q := `SELECT ` + driftColumns + ` FROM drift_records WHERE node_id = $1`
	args := []any{nodeID}
	if status != "" {
		q += ` AND status = $2`
		args = append(args, status)
	}
	q += fmt.Sprintf(` ORDER BY detected_at DESC, id LIMIT $%d`, len(args)+1)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列出漂移: %w", err)
	}
	defer rows.Close()
	out := make([]DriftRecord, 0)
	for rows.Next() {
		d, err := scanDrift(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描漂移: %w", err)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历漂移: %w", err)
	}
	return out, nil
}

// ResolveDriftParams 为漂移处置输入（F09 管理员裁定）。Resolution 取值
// adopt_actual/restore_desired；JobID 仅恢复期望分支携带（resolution_job_id）。
type ResolveDriftParams struct {
	DriftID    uuid.UUID
	Resolution string
	ResolvedBy uuid.UUID
	JobID      *uuid.UUID
}

// ResolveDriftTx 在调用方事务内把 open 漂移置 resolved（resolution/resolved_by/
// resolved_at/resolution_job_id）。非 open 返回 ErrInvalidTransition；不存在返回
// ErrNotFound。供采纳实际（同事务更新期望配置）与恢复期望（EnqueueJobWithApply
// 回调，任务+锁+处置单事务）使用。
func ResolveDriftTx(ctx context.Context, tx pgx.Tx, p ResolveDriftParams) error {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM drift_records WHERE id = $1 FOR UPDATE`, p.DriftID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: 锁定漂移: %w", err)
	}
	if status != "open" {
		return ErrInvalidTransition
	}
	_, err = tx.Exec(ctx, `
		UPDATE drift_records SET
			status = 'resolved', resolution = $2, resolved_by = $3, resolved_at = now(), resolution_job_id = $4
		WHERE id = $1`, p.DriftID, p.Resolution, p.ResolvedBy, p.JobID)
	if err != nil {
		return fmt.Errorf("store: 处置漂移: %w", err)
	}
	return nil
}

// ResolveDrift 在独立事务内处置漂移并执行资源写入回调（采纳实际分支：
// apply 更新期望配置并递增 config_version）。apply 返回错误时整体回滚。
func (s *Store) ResolveDrift(ctx context.Context, p ResolveDriftParams, apply func(ctx context.Context, tx pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启漂移处置事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := ResolveDriftTx(ctx, tx, p); err != nil {
		return err
	}
	if apply != nil {
		if err := apply(ctx, tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交漂移处置事务: %w", err)
	}
	return nil
}
