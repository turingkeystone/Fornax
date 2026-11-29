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

// 本文件提供任务受理（F05）所需的资源目录读取：节点登记/连接/同步状态、
// 镜像来源、存储池、GPU、实例/卷完整记录与计数。只读；写入见 resource_write.go。
// 节点可用性按库内状态字段判定（实时连接维护属 F09，设计 §3.3/§3.4）。

// Node 为 nodes 表的受理相关摘要。
// HealthSummary/LastSeenAt/ReconcileStatus 供 F09 写入接受判定（设计 §3.3：
// 连接、应用心跳、依赖组件健康及同步状态共同判断）；F05 三字段判定不变。
type Node struct {
	ID                   uuid.UUID
	Name                 string
	State                string // enabled / disabled
	ConnectionStatus     string // offline / connecting / online
	SyncStatus           string // unknown / syncing / synced / failed
	Capabilities         json.RawMessage
	ConnectionGeneration int64
	HealthSummary        json.RawMessage // 最近心跳 protojson（appHealthy/components）
	LastSeenAt           *time.Time      // 最近心跳/连接观测时间
	ReconcileStatus      string          // idle/receipts/verify/ssh_apply/ready/failed（F09）
}

// NodeByID 按稳定节点标识读取节点；不存在返回 ErrNotFound。
func (s *Store) NodeByID(ctx context.Context, id uuid.UUID) (Node, error) {
	var n Node
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, state, connection_status, sync_status, capabilities, connection_generation,
			health_summary, last_seen_at, reconcile_status
		FROM nodes WHERE id = $1`, id).
		Scan(&n.ID, &n.Name, &n.State, &n.ConnectionStatus, &n.SyncStatus, &n.Capabilities, &n.ConnectionGeneration,
			&n.HealthSummary, &n.LastSeenAt, &n.ReconcileStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: 查询节点: %w", err)
	}
	return n, nil
}

// ImageSource 为 image_sources 表一行（受信任镜像来源，设计 §7.1）。
type ImageSource struct {
	ID        uuid.UUID
	Name      string
	RemoteURL string
	Protocol  string
	Enabled   bool
}

// ImageSourceByID 读取镜像来源；不存在返回 ErrNotFound。
func (s *Store) ImageSourceByID(ctx context.Context, id uuid.UUID) (ImageSource, error) {
	var src ImageSource
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, remote_url, protocol, enabled FROM image_sources WHERE id = $1`, id).
		Scan(&src.ID, &src.Name, &src.RemoteURL, &src.Protocol, &src.Enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return ImageSource{}, ErrNotFound
	}
	if err != nil {
		return ImageSource{}, fmt.Errorf("store: 查询镜像来源: %w", err)
	}
	return src, nil
}

// StoragePool 为 storage_pools 表的受理相关摘要。
type StoragePool struct {
	ID            uuid.UUID
	NodeID        uuid.UUID
	Name          string
	Driver        string
	IsDefaultRoot bool
}

const storagePoolColumns = `id, node_id, name, driver, is_default_root`

func scanStoragePool(row pgx.Row) (StoragePool, error) {
	var p StoragePool
	err := row.Scan(&p.ID, &p.NodeID, &p.Name, &p.Driver, &p.IsDefaultRoot)
	return p, err
}

// StoragePoolByID 读取存储池；不存在返回 ErrNotFound。
func (s *Store) StoragePoolByID(ctx context.Context, id uuid.UUID) (StoragePool, error) {
	p, err := scanStoragePool(s.pool.QueryRow(ctx,
		`SELECT `+storagePoolColumns+` FROM storage_pools WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return StoragePool{}, ErrNotFound
	}
	if err != nil {
		return StoragePool{}, fmt.Errorf("store: 查询存储池: %w", err)
	}
	return p, nil
}

// DefaultRootPoolByNode 读取节点默认根盘池（设计 §6.1，每节点至多一个）；
// 未登记返回 ErrNotFound。
func (s *Store) DefaultRootPoolByNode(ctx context.Context, nodeID uuid.UUID) (StoragePool, error) {
	p, err := scanStoragePool(s.pool.QueryRow(ctx,
		`SELECT `+storagePoolColumns+` FROM storage_pools WHERE node_id = $1 AND is_default_root`, nodeID))
	if errors.Is(err, pgx.ErrNoRows) {
		return StoragePool{}, ErrNotFound
	}
	if err != nil {
		return StoragePool{}, fmt.Errorf("store: 查询默认根盘池: %w", err)
	}
	return p, nil
}

// GPU 为 gpus 表一行（物理 GPU 登记，设计 §5.2）。
type GPU struct {
	ID         uuid.UUID
	NodeID     uuid.UUID
	DeviceID   string
	PCIAddress *string
	Exclusive  bool
}

// GPUByID 读取物理 GPU；不存在返回 ErrNotFound。
func (s *Store) GPUByID(ctx context.Context, id uuid.UUID) (GPU, error) {
	var g GPU
	err := s.pool.QueryRow(ctx, `
		SELECT id, node_id, device_id, pci_address, exclusive FROM gpus WHERE id = $1`, id).
		Scan(&g.ID, &g.NodeID, &g.DeviceID, &g.PCIAddress, &g.Exclusive)
	if errors.Is(err, pgx.ErrNoRows) {
		return GPU{}, ErrNotFound
	}
	if err != nil {
		return GPU{}, fmt.Errorf("store: 查询 GPU: %w", err)
	}
	return g, nil
}

// CountActiveGPUAssignments 统计 GPU 的有效分配数（独占冲突校验用）。
func (s *Store) CountActiveGPUAssignments(ctx context.Context, gpuID uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: 统计 GPU 有效分配: %w", err)
	}
	return n, nil
}

// ActiveGPUAssignment 读取 (GPU, 实例) 的有效分配；不存在返回 ErrNotFound。
func (s *Store) ActiveGPUAssignment(ctx context.Context, gpuID, instanceID uuid.UUID) (*GPUAssignment, error) {
	var a GPUAssignment
	err := s.pool.QueryRow(ctx, `
		SELECT id, gpu_id, instance_id, state, assigned_at, released_at
		FROM gpu_assignments WHERE gpu_id = $1 AND instance_id = $2 AND state = 'active'`,
		gpuID, instanceID).
		Scan(&a.ID, &a.GPUID, &a.InstanceID, &a.State, &a.AssignedAt, &a.ReleasedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询 GPU 有效分配: %w", err)
	}
	return &a, nil
}

// InstanceDetail 为 instances 表的完整受理记录（归属 + 期望配置 + 版本）。
type InstanceDetail struct {
	ID             uuid.UUID
	ProjectID      uuid.UUID
	NodeID         uuid.UUID
	Name           string
	DesiredConfig  json.RawMessage
	ConfigVersion  int64
	LifecycleState string
	CreatedJobID   *uuid.UUID
}

// InstanceDetailByID 读取实例完整记录；不存在返回 ErrNotFound。
// 含已删除记录：存在性与操作前置条件分别校验（沿用 F04 解释项 E9）。
func (s *Store) InstanceDetailByID(ctx context.Context, id uuid.UUID) (InstanceDetail, error) {
	var i InstanceDetail
	err := s.pool.QueryRow(ctx, `
		SELECT id, project_id, node_id, name, desired_config, config_version, lifecycle_state, created_job_id
		FROM instances WHERE id = $1`, id).
		Scan(&i.ID, &i.ProjectID, &i.NodeID, &i.Name, &i.DesiredConfig, &i.ConfigVersion, &i.LifecycleState, &i.CreatedJobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return InstanceDetail{}, ErrNotFound
	}
	if err != nil {
		return InstanceDetail{}, fmt.Errorf("store: 查询实例详情: %w", err)
	}
	return i, nil
}

// CountProjectInstances 统计 Project 下未删除的实例数（容器数量上限校验，设计 §5.2）。
// 已删除（lifecycle_state='deleted'）不计入；pending/creating 等在册状态计入。
func (s *Store) CountProjectInstances(ctx context.Context, projectID uuid.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM instances WHERE project_id = $1 AND lifecycle_state <> 'deleted'`, projectID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: 统计 Project 实例数: %w", err)
	}
	return n, nil
}

// VolumeDetail 为 volumes 表的完整受理记录。LinuxAccount/LinuxUID/LinuxGID
// 为卷记录的已关联 Linux 账户数字身份（设计 §6.3：重新选用卷时沿用）。
type VolumeDetail struct {
	ID                 uuid.UUID
	ProjectID          uuid.UUID
	NodeID             uuid.UUID
	PoolID             uuid.UUID
	Name               string
	SizeBytes          int64
	State              string
	AttachedInstanceID *uuid.UUID
	ConfigVersion      int64
	LinuxAccount       *string
	LinuxUID           *int32
	LinuxGID           *int32
}

const volumeDetailColumns = `id, project_id, node_id, pool_id, name, size_bytes, state,
	attached_instance_id, config_version, linux_account, linux_uid, linux_gid`

func scanVolumeDetail(row pgx.Row) (VolumeDetail, error) {
	var v VolumeDetail
	err := row.Scan(&v.ID, &v.ProjectID, &v.NodeID, &v.PoolID, &v.Name, &v.SizeBytes, &v.State,
		&v.AttachedInstanceID, &v.ConfigVersion, &v.LinuxAccount, &v.LinuxUID, &v.LinuxGID)
	return v, err
}

// VolumeDetailByID 读取卷完整记录；不存在返回 ErrNotFound。
func (s *Store) VolumeDetailByID(ctx context.Context, id uuid.UUID) (VolumeDetail, error) {
	v, err := scanVolumeDetail(s.pool.QueryRow(ctx,
		`SELECT `+volumeDetailColumns+` FROM volumes WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return VolumeDetail{}, ErrNotFound
	}
	if err != nil {
		return VolumeDetail{}, fmt.Errorf("store: 查询卷详情: %w", err)
	}
	return v, nil
}

// VolumeByAttachedInstance 读取当前关联到实例的独立卷；无关联返回 ErrNotFound。
func (s *Store) VolumeByAttachedInstance(ctx context.Context, instanceID uuid.UUID) (VolumeDetail, error) {
	v, err := scanVolumeDetail(s.pool.QueryRow(ctx,
		`SELECT `+volumeDetailColumns+` FROM volumes WHERE attached_instance_id = $1`, instanceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return VolumeDetail{}, ErrNotFound
	}
	if err != nil {
		return VolumeDetail{}, fmt.Errorf("store: 查询实例关联卷: %w", err)
	}
	return v, nil
}

// NodeSSHClientKey 读取节点 SSH Client 公钥（node_ssh_material，设计 §9.1：
// 私钥仅由节点保管，平台只登记公钥）。未登记或为空返回 ErrNotFound
// （分发富化 fail-closed 依据；公钥生成登记属 F20）。
func (s *Store) NodeSSHClientKey(ctx context.Context, nodeID uuid.UUID) (string, error) {
	var key string
	err := s.pool.QueryRow(ctx,
		`SELECT client_public_key FROM node_ssh_material WHERE node_id = $1`, nodeID).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: 查询节点 SSH Client 公钥: %w", err)
	}
	if key == "" {
		return "", ErrNotFound
	}
	return key, nil
}
