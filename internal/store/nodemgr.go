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

// 本文件提供节点管理服务（F09，设计 §3.3/§3.4/§4.2）的存储层：
// connecting 状态落库与回退、对账编排阶段推进（代次守卫）、离线兜底巡检与
// 未决任务核对查询、漂移记录读取与处置。nodes/drift_records 由 F02 迁移建立，
// reconcile_status/resolution_job_id 由 F09 迁移 00012 追加；不改既有迁移。

// NodeConnecting 把节点连接状态置 connecting（门控核验通过后、Hello 前，F09）。
// 仅当当前为 offline 时生效，避免覆盖在线新代次或并发 connecting。节点不存在
// 返回 ErrNotFound。
func (s *Store) NodeConnecting(ctx context.Context, nodeID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes SET connection_status = 'connecting', updated_at = now()
		WHERE id = $1 AND connection_status = 'offline'`, nodeID)
	if err != nil {
		return fmt.Errorf("store: 登记节点连接中: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// 节点不存在或已非 offline：核验存在性以区分。
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1)`, nodeID).Scan(&exists); err != nil {
			return fmt.Errorf("store: 核验节点存在: %w", err)
		}
		if !exists {
			return ErrNotFound
		}
	}
	return nil
}

// NodeConnectingRevert 把 connecting 回退为 offline（Hello 前失败/超时，F09）。
// 仅当当前仍为 connecting 时生效，避免覆盖已建立的新连接（代次守卫兜底）。
func (s *Store) NodeConnectingRevert(ctx context.Context, nodeID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE nodes SET connection_status = 'offline', updated_at = now()
		WHERE id = $1 AND connection_status = 'connecting'`, nodeID)
	if err != nil {
		return fmt.Errorf("store: 回退节点连接中: %w", err)
	}
	return nil
}

// SetNodeReconcilePhase 推进对账编排阶段（F09，每步落库）。仅当库内代次仍等于
// 本连接代次时生效，旧连接编排不覆盖新连接；代次不符返回 false。phase 取值须为
// idle/receipts/verify/ssh_apply/ready/failed（nodes 表 CHECK 约束）。
func (s *Store) SetNodeReconcilePhase(ctx context.Context, nodeID uuid.UUID, generation int64, phase string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes SET reconcile_status = $3, updated_at = now()
		WHERE id = $1 AND connection_generation = $2`, nodeID, generation, phase)
	if err != nil {
		return false, fmt.Errorf("store: 推进对账阶段: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// StaleOnlineNode 为兜底巡检命中的残留在线节点（F09）：库内连接状态非 offline
// 但最近观测超过心跳阈值（或为空），且 Hub 无存活连接（由调用方核验）。
type StaleOnlineNode struct {
	ID                   uuid.UUID
	ConnectionGeneration int64
}

// ListStaleOnlineNodes 列出最近观测早于 cutoff 的非 offline 节点（F09 兜底巡检，
// 覆盖 Controller 重启残留 online 与事件丢失）。cutoff 由调用方按心跳阈值计算。
func (s *Store) ListStaleOnlineNodes(ctx context.Context, cutoff time.Time) ([]StaleOnlineNode, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, connection_generation FROM nodes
		WHERE connection_status <> 'offline' AND (last_seen_at IS NULL OR last_seen_at < $1)
		ORDER BY id`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("store: 查询残留在线节点: %w", err)
	}
	defer rows.Close()
	out := make([]StaleOnlineNode, 0)
	for rows.Next() {
		var n StaleOnlineNode
		if err := rows.Scan(&n.ID, &n.ConnectionGeneration); err != nil {
			return nil, fmt.Errorf("store: 扫描残留在线节点: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历残留在线节点: %w", err)
	}
	return out, nil
}

// ListOnlineReadyNodeIDs 列出在线且对账完成（ready）的启用节点（F09 周期对账）。
func (s *Store) ListOnlineReadyNodeIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id FROM nodes
		WHERE state = 'enabled' AND connection_status = 'online' AND reconcile_status = 'ready'
		ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询在线就绪节点: %w", err)
	}
	defer rows.Close()
	out := make([]uuid.UUID, 0)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: 扫描在线就绪节点: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历在线就绪节点: %w", err)
	}
	return out, nil
}

// ListReconcileJobsByNode 列出节点已提交待核对的任务（dispatched/running/
// pending_verification，F09 未决任务核对）。queued/claimed 未确认提交，不在核对范围。
func (s *Store) ListReconcileJobsByNode(ctx context.Context, nodeID uuid.UUID) ([]*Job, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+jobColumns+` FROM jobs
		WHERE node_id = $1 AND status IN ('dispatched', 'running', 'pending_verification')
		ORDER BY created_at, id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点核对任务: %w", err)
	}
	defer rows.Close()
	out := make([]*Job, 0)
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描核对任务: %w", err)
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历核对任务: %w", err)
	}
	return out, nil
}

// InstanceDesiredConfig 读取实例期望配置（F09 漂移恢复期望下发 desired_changes）。
// 不存在返回 ErrNotFound。
func (s *Store) InstanceDesiredConfig(ctx context.Context, id uuid.UUID) (json.RawMessage, error) {
	var desired json.RawMessage
	err := s.pool.QueryRow(ctx, `SELECT desired_config FROM instances WHERE id = $1`, id).Scan(&desired)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 读取实例期望配置: %w", err)
	}
	return desired, nil
}

// VolumeSizeBytes 读取卷期望容量（F09 漂移恢复期望下发 desired_changes）。
// 不存在返回 ErrNotFound。
func (s *Store) VolumeSizeBytes(ctx context.Context, id uuid.UUID) (int64, error) {
	var size int64
	err := s.pool.QueryRow(ctx, `SELECT size_bytes FROM volumes WHERE id = $1`, id).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: 读取卷期望容量: %w", err)
	}
	return size, nil
}
