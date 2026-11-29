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

// 本文件提供存储与资源目录（F13，设计 §5.2/§6.1）的登记与管理员配置：
// 节点存储池/物理 GPU 由对账报告库存发现登记（UpsertDiscovered*，保留
// is_default_root/exclusive 等管理员设置）；默认根盘池、GPU 独占、Project
// 获准池清单为管理员即时配置写入（不经任务）。只读摘要见 catalog.go。

// DiscoveredPool 为节点发现的一个存储池（驱动/容量/使用，供登记）。
type DiscoveredPool struct {
	Name           string
	Driver         string
	TotalBytes     uint64
	UsedBytes      uint64
	AvailableBytes uint64
}

// UpsertDiscoveredPools 登记/更新节点已发现存储池（按 node_id+name 幂等）。
// 更新驱动/容量/使用与观测时间；保留既有 id 与 is_default_root（管理员设置）。
// 不删除报告中缺失的池（池消失属运维处置；卷外键 ON DELETE RESTRICT 保护）。
func (s *Store) UpsertDiscoveredPools(ctx context.Context, nodeID uuid.UUID, pools []DiscoveredPool) error {
	if len(pools) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启池登记事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, p := range pools {
		if p.Name == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO storage_pools (node_id, name, driver, total_bytes, used_bytes, available_bytes, observed_at)
			VALUES ($1, $2, $3, $4, $5, $6, now())
			ON CONFLICT (node_id, name) DO UPDATE SET
				driver = EXCLUDED.driver, total_bytes = EXCLUDED.total_bytes,
				used_bytes = EXCLUDED.used_bytes, available_bytes = EXCLUDED.available_bytes,
				observed_at = now(), updated_at = now()`,
			nodeID, p.Name, p.Driver, int64(p.TotalBytes), int64(p.UsedBytes), int64(p.AvailableBytes)); err != nil {
			return fmt.Errorf("store: 登记存储池 %s: %w", p.Name, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交池登记事务: %w", err)
	}
	return nil
}

// StoragePoolDetail 为存储池完整登记记录（管理员库存视图）。
type StoragePoolDetail struct {
	ID             uuid.UUID
	NodeID         uuid.UUID
	Name           string
	Driver         string
	TotalBytes     *int64
	UsedBytes      *int64
	AvailableBytes *int64
	IsDefaultRoot  bool
	ObservedAt     *time.Time
}

// ListPoolsByNode 列出节点已登记存储池（按名称升序）。
func (s *Store) ListPoolsByNode(ctx context.Context, nodeID uuid.UUID) ([]StoragePoolDetail, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, node_id, name, driver, total_bytes, used_bytes, available_bytes, is_default_root, observed_at
		FROM storage_pools WHERE node_id = $1 ORDER BY name`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点存储池: %w", err)
	}
	defer rows.Close()
	out := make([]StoragePoolDetail, 0)
	for rows.Next() {
		var p StoragePoolDetail
		if err := rows.Scan(&p.ID, &p.NodeID, &p.Name, &p.Driver, &p.TotalBytes, &p.UsedBytes,
			&p.AvailableBytes, &p.IsDefaultRoot, &p.ObservedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描存储池: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历存储池: %w", err)
	}
	return out, nil
}

// SetDefaultRootPool 选定节点默认根盘池（设计 §6.1，每节点至多一个）。
// 同事务清除节点其余默认标记再置目标（部分唯一索引 uq_storage_pools_default_root
// 兜底）。池不存在或不属于节点返回 ErrNotFound。
func (s *Store) SetDefaultRootPool(ctx context.Context, nodeID, poolID uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启默认根盘池事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var owner uuid.UUID
	err = tx.QueryRow(ctx, `SELECT node_id FROM storage_pools WHERE id = $1 FOR UPDATE`, poolID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: 锁定存储池: %w", err)
	}
	if owner != nodeID {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `
		UPDATE storage_pools SET is_default_root = false, updated_at = now()
		WHERE node_id = $1 AND is_default_root`, nodeID); err != nil {
		return fmt.Errorf("store: 清除原默认根盘池: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE storage_pools SET is_default_root = true, updated_at = now() WHERE id = $1`, poolID); err != nil {
		return fmt.Errorf("store: 设置默认根盘池: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交默认根盘池事务: %w", err)
	}
	return nil
}

// DiscoveredGPU 为节点发现的一块物理 GPU（稳定标识 + 当前 PCI 映射）。
type DiscoveredGPU struct {
	DeviceID   string // 稳定标识（NVIDIA GPU UUID；其余为 PCI 地址）
	PCIAddress string // 当前 PCI 映射
	Driver     string
	Vendor     string
	Product    string
	Nvidia     bool
}

// UpsertDiscoveredGPUs 登记/更新节点已发现物理 GPU（按 node_id+device_id 幂等）。
// 更新当前 PCI 映射与观测状态；保留 exclusive（管理员设置）。不删除报告中
// 缺失的 GPU（设备消失属运维处置；分配关系外键保护）。
func (s *Store) UpsertDiscoveredGPUs(ctx context.Context, nodeID uuid.UUID, gpus []DiscoveredGPU) error {
	if len(gpus) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启 GPU 登记事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, g := range gpus {
		if g.DeviceID == "" {
			continue
		}
		observed, _ := json.Marshal(map[string]any{
			"driver": g.Driver, "vendor": g.Vendor, "product": g.Product, "nvidia": g.Nvidia,
		})
		var pci *string
		if g.PCIAddress != "" {
			pci = &g.PCIAddress
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO gpus (node_id, device_id, pci_address, observed_state, observed_at)
			VALUES ($1, $2, $3, $4::jsonb, now())
			ON CONFLICT (node_id, device_id) DO UPDATE SET
				pci_address = EXCLUDED.pci_address, observed_state = EXCLUDED.observed_state,
				observed_at = now(), updated_at = now()`,
			nodeID, g.DeviceID, pci, observed); err != nil {
			return fmt.Errorf("store: 登记 GPU %s: %w", g.DeviceID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交 GPU 登记事务: %w", err)
	}
	return nil
}

// GPUDetail 为物理 GPU 完整登记记录（管理员库存视图）。
type GPUDetail struct {
	ID            uuid.UUID
	NodeID        uuid.UUID
	DeviceID      string
	PCIAddress    *string
	Exclusive     bool
	ObservedState json.RawMessage
	ObservedAt    *time.Time
}

// ListGPUsByNode 列出节点已登记物理 GPU（按 device_id 升序）。
func (s *Store) ListGPUsByNode(ctx context.Context, nodeID uuid.UUID) ([]GPUDetail, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, node_id, device_id, pci_address, exclusive, observed_state, observed_at
		FROM gpus WHERE node_id = $1 ORDER BY device_id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点 GPU: %w", err)
	}
	defer rows.Close()
	out := make([]GPUDetail, 0)
	for rows.Next() {
		var g GPUDetail
		if err := rows.Scan(&g.ID, &g.NodeID, &g.DeviceID, &g.PCIAddress, &g.Exclusive,
			&g.ObservedState, &g.ObservedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描 GPU: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历 GPU: %w", err)
	}
	return out, nil
}

// SetGPUExclusive 设置 GPU 平台侧独占（设计 §5.2）。置独占时若有效分配数
// 超过一个实例（>1）返回 ErrResourceConflict（须先处理分配）；0/1 个分配
// 且无在途 GPU 任务时允许置独占（既有唯一持有者保留）。在途任务计入：
// 持有 gpu:<id> 未决锁的 gpu_assign 确认时复核 exclusive（active>0 → 冲突），
// 放行将致既受理任务确认永久冲突、回执重试循环关断节点管理流，故未决锁
// 存在一并拒绝。锁定 GPU 行后校验（本函数为管理员即时配置，独立事务）。
func (s *Store) SetGPUExclusive(ctx context.Context, gpuID uuid.UUID, exclusive bool) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启 GPU 独占事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM gpus WHERE id = $1 FOR UPDATE)`, gpuID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("store: 锁定 GPU: %w", err)
	}
	if !exists {
		return ErrNotFound
	}
	if exclusive {
		var active int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&active); err != nil {
			return fmt.Errorf("store: 统计 GPU 有效分配: %w", err)
		}
		if active > 1 {
			return &conflictError{keys: []string{"gpu:" + gpuID.String()}}
		}
		var pending int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM job_resource_locks
			WHERE resource_key = $1 AND released_at IS NULL`, "gpu:"+gpuID.String()).Scan(&pending); err != nil {
			return fmt.Errorf("store: 统计 GPU 在途任务: %w", err)
		}
		if pending > 0 {
			return &conflictError{keys: []string{"gpu:" + gpuID.String()}}
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE gpus SET exclusive = $2, updated_at = now() WHERE id = $1`, gpuID, exclusive); err != nil {
		return fmt.Errorf("store: 设置 GPU 独占: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交 GPU 独占事务: %w", err)
	}
	return nil
}

// --- Project 获准池清单（设计 §6.1，F05 解释项 J3）---

// ListProjectPoolGrants 返回 Project 获准池 ID 清单（按 pool_id 升序）。
// 空清单表示未配置（默认允许本节点全部已登记池）。
func (s *Store) ListProjectPoolGrants(ctx context.Context, projectID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT pool_id FROM project_pool_grants WHERE project_id = $1 ORDER BY pool_id`, projectID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询 Project 获准池: %w", err)
	}
	defer rows.Close()
	out := make([]uuid.UUID, 0)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: 扫描获准池: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历获准池: %w", err)
	}
	return out, nil
}

// SetProjectPoolGrants 以给定清单整体替换 Project 获准池（同事务删旧增新）。
// 空清单清空配置（回到默认允许本节点全部已登记池）。调用方须先核验池归属
// 节点与 Project 一致；(project_id, pool_id) 唯一约束兜底重复。
func (s *Store) SetProjectPoolGrants(ctx context.Context, projectID uuid.UUID, poolIDs []uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启获准池事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := SetProjectPoolGrantsTx(ctx, tx, projectID, poolIDs); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交获准池事务: %w", err)
	}
	return nil
}

// SetProjectPoolGrantsTx 在调用方事务内整体替换 Project 获准池清单
// （开通受理 apply 回调用：与任务行/Project 行同事务原子落库）。
// 语义与 SetProjectPoolGrants 一致（空清单清空配置，重复 ID 去重）。
func SetProjectPoolGrantsTx(ctx context.Context, tx pgx.Tx, projectID uuid.UUID, poolIDs []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `DELETE FROM project_pool_grants WHERE project_id = $1`, projectID); err != nil {
		return fmt.Errorf("store: 清除原获准池: %w", err)
	}
	seen := make(map[uuid.UUID]bool, len(poolIDs))
	for _, pid := range poolIDs {
		if seen[pid] {
			continue
		}
		seen[pid] = true
		if _, err := tx.Exec(ctx, `
			INSERT INTO project_pool_grants (project_id, pool_id) VALUES ($1, $2)`, projectID, pid); err != nil {
			return fmt.Errorf("store: 写入获准池: %w", err)
		}
	}
	return nil
}

// ProjectPoolGranted 判定池是否在 Project 获准清单内。granted 为是否存在
// 授权行；configured 为 Project 是否配置了任何获准行（false 表示默认允许
// 本节点全部已登记池，调用方据此放行）。
func (s *Store) ProjectPoolGranted(ctx context.Context, projectID, poolID uuid.UUID) (granted, configured bool, err error) {
	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM project_pool_grants WHERE project_id = $1`, projectID).Scan(&total); err != nil {
		return false, false, fmt.Errorf("store: 统计 Project 获准池: %w", err)
	}
	if total == 0 {
		return false, false, nil
	}
	var n int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM project_pool_grants WHERE project_id = $1 AND pool_id = $2`,
		projectID, poolID).Scan(&n); err != nil {
		return false, true, fmt.Errorf("store: 查询获准池: %w", err)
	}
	return n > 0, true, nil
}
