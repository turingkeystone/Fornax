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

// 本文件提供节点登记管理（F07，设计 §3.2：管理员登记节点、启用/禁用）
// 与节点证书查询的存储层。节点受理摘要读取见 catalog.go（NodeByID，F05）；
// 本文件补充管理视图完整记录与写入。nodes 表由 F02 迁移 00001 建立，不改既有迁移。

// NodeDetail 为 nodes 表的管理视图完整记录（管理员 API，F07；
// HealthSummary/ReconcileStatus 供 F09 状态视图）。
type NodeDetail struct {
	ID                   uuid.UUID
	Name                 string
	State                string // enabled / disabled
	ConnectionStatus     string // offline / connecting / online
	SyncStatus           string // unknown / syncing / synced / failed
	Capabilities         json.RawMessage
	ConnectionGeneration int64
	HealthSummary        json.RawMessage
	ReconcileStatus      string // idle/receipts/verify/ssh_apply/ready/failed（F09）
	LastSeenAt           *time.Time
	LastObservedAt       *time.Time
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

const nodeDetailColumns = `id, name, state, connection_status, sync_status, capabilities,
	connection_generation, health_summary, reconcile_status, last_seen_at, last_observed_at, created_at, updated_at`

func scanNodeDetail(row pgx.Row) (*NodeDetail, error) {
	var n NodeDetail
	err := row.Scan(&n.ID, &n.Name, &n.State, &n.ConnectionStatus, &n.SyncStatus,
		&n.Capabilities, &n.ConnectionGeneration, &n.HealthSummary, &n.ReconcileStatus,
		&n.LastSeenAt, &n.LastObservedAt, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// InsertNodeTx 在调用方事务内登记节点（state 默认 enabled，连接/同步状态默认初始值）。
// 名称重复（uq_nodes_name）返回 ErrResourceConflict（冲突键 node-name:<name>），
// 事务由调用方回滚。供 F07 把节点登记与 JWT Key 生成合并为单事务。
func InsertNodeTx(ctx context.Context, tx pgx.Tx, name string) (*NodeDetail, error) {
	n, err := scanNodeDetail(tx.QueryRow(ctx, `
		INSERT INTO nodes (name) VALUES ($1)
		RETURNING `+nodeDetailColumns, name))
	if err != nil {
		if isUniqueViolation(err, "uq_nodes_name") {
			return nil, &conflictError{keys: []string{"node-name:" + name}}
		}
		return nil, fmt.Errorf("store: 登记节点: %w", err)
	}
	return n, nil
}

// InsertNode 登记节点（独立事务）。
func (s *Store) InsertNode(ctx context.Context, name string) (*NodeDetail, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启节点登记事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := InsertNodeTx(ctx, tx, name)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交节点登记事务: %w", err)
	}
	return n, nil
}

// NodeDetailByID 按稳定标识读取节点管理记录；不存在返回 ErrNotFound。
func (s *Store) NodeDetailByID(ctx context.Context, id uuid.UUID) (*NodeDetail, error) {
	n, err := scanNodeDetail(s.pool.QueryRow(ctx,
		`SELECT `+nodeDetailColumns+` FROM nodes WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点: %w", err)
	}
	return n, nil
}

// ListNodes 列出全部节点（按登记时间升序，管理员视图）。
func (s *Store) ListNodes(ctx context.Context) ([]NodeDetail, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+nodeDetailColumns+` FROM nodes ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("store: 列出节点: %w", err)
	}
	defer rows.Close()
	out := make([]NodeDetail, 0)
	for rows.Next() {
		n, err := scanNodeDetail(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描节点: %w", err)
		}
		out = append(out, *n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历节点: %w", err)
	}
	return out, nil
}

// SetNodeState 更新节点启用/禁用状态（enabled/disabled，取值由调用方校验）。
// 不存在返回 ErrNotFound。禁用关闭现存管理连接的执行在 F08/F09（事件钩子由 enroll 触发）。
func (s *Store) SetNodeState(ctx context.Context, id uuid.UUID, state string) (*NodeDetail, error) {
	n, err := scanNodeDetail(s.pool.QueryRow(ctx, `
		UPDATE nodes SET state = $2, updated_at = now() WHERE id = $1
		RETURNING `+nodeDetailColumns, id, state))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 更新节点状态: %w", err)
	}
	return n, nil
}

// CertificatesByNode 列出节点登记的证书（按签发时间降序，管理员视图）。
// 仅 gateway_client 证书登记 node_id（迁移 00002 约束）。
func (s *Store) CertificatesByNode(ctx context.Context, nodeID uuid.UUID) ([]*Certificate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+certificateColumns+` FROM certificates
		WHERE node_id = $1 ORDER BY issued_at DESC, id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 列出节点证书: %w", err)
	}
	defer rows.Close()
	out := make([]*Certificate, 0)
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描节点证书: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历节点证书: %w", err)
	}
	return out, nil
}
