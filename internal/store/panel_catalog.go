package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供面板资源读取（F16-fix，设计 §2.1/§2.2）所需的完整记录与按授权
// 可见性过滤的列表查询：Project / 实例 / 卷 / 用户 / 镜像来源 / 实例 GPU 分配。
// 只读；可见性语义与 F04 授权及任务列表（jobs_ops.go ListJobs）一致：
//   - platform_admin 全量；
//   - 实例查看可由实例级 view 或归属 Project view 满足（E4）；
//   - 卷查看由归属 Project view 满足（E7）；
//   - 非管理员的可见集合不含已删除（deleted）实例/卷（与任务列表一致）。
//
// Project 列表可见性：本人属主（projects.user_id）或持有该 Project 任一作用域
// 授权（view/instance_create/volume_manage，供向导选择）；admin 全量。

// ProjectRecord 为 projects 表面板读取记录（归属摘要 + 创建时间）。
type ProjectRecord struct {
	ID            uuid.UUID
	NodeID        uuid.UUID
	UserID        uuid.UUID
	IncusName     string
	InstanceLimit *int32
	CreatedAt     time.Time
}

const projectRecordColumns = `id, node_id, user_id, incus_name, instance_limit, created_at`

func scanProjectRecord(row pgx.Row) (ProjectRecord, error) {
	var p ProjectRecord
	err := row.Scan(&p.ID, &p.NodeID, &p.UserID, &p.IncusName, &p.InstanceLimit, &p.CreatedAt)
	return p, err
}

// ProjectRecordByID 读取 Project 面板记录；不存在返回 ErrNotFound。
func (s *Store) ProjectRecordByID(ctx context.Context, id uuid.UUID) (ProjectRecord, error) {
	p, err := scanProjectRecord(s.pool.QueryRow(ctx,
		`SELECT `+projectRecordColumns+` FROM projects WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ProjectRecord{}, ErrNotFound
	}
	if err != nil {
		return ProjectRecord{}, fmt.Errorf("store: 查询 Project 记录: %w", err)
	}
	return p, nil
}

// ListProjectsForUser 列出用户可见的 Project（按 created_at, id 排序）。
// admin=true 全量；否则本人属主或持有任一 Project 作用域授权。
func (s *Store) ListProjectsForUser(ctx context.Context, userID uuid.UUID, admin bool) ([]ProjectRecord, error) {
	query := `SELECT ` + projectRecordColumns + ` FROM projects p`
	var args []any
	if !admin {
		args = append(args, userID)
		query += ` WHERE p.user_id = $1 OR EXISTS (
			SELECT 1 FROM grants g WHERE g.user_id = $1 AND g.scope = 'project' AND g.target_id = p.id)`
	}
	query += ` ORDER BY p.created_at, p.id`
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询可见 Project: %w", err)
	}
	defer rows.Close()
	out := make([]ProjectRecord, 0)
	for rows.Next() {
		p, err := scanProjectRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描 Project 记录: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历 Project 记录: %w", err)
	}
	return out, nil
}

// InstanceRecord 为 instances 表面板读取完整记录（期望配置 + 观测摘要 + SSH 地址）。
type InstanceRecord struct {
	ID             uuid.UUID
	ProjectID      uuid.UUID
	NodeID         uuid.UUID
	Name           string
	DesiredConfig  json.RawMessage
	ObservedState  json.RawMessage
	ObservedAt     *time.Time
	ConfigVersion  int64
	LifecycleState string
	SSHAddress     *string
	CreatedJobID   *uuid.UUID
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

const instanceRecordColumns = `id, project_id, node_id, name, desired_config, observed_state, observed_at,
	config_version, lifecycle_state, ssh_address, created_job_id, created_at, updated_at`

func scanInstanceRecord(row pgx.Row) (InstanceRecord, error) {
	var i InstanceRecord
	err := row.Scan(&i.ID, &i.ProjectID, &i.NodeID, &i.Name, &i.DesiredConfig, &i.ObservedState, &i.ObservedAt,
		&i.ConfigVersion, &i.LifecycleState, &i.SSHAddress, &i.CreatedJobID, &i.CreatedAt, &i.UpdatedAt)
	return i, err
}

// InstanceRecordByID 读取实例面板记录；不存在返回 ErrNotFound（含已删除记录，
// 存在性与可见性分别校验，沿用 F04 E9）。
func (s *Store) InstanceRecordByID(ctx context.Context, id uuid.UUID) (InstanceRecord, error) {
	i, err := scanInstanceRecord(s.pool.QueryRow(ctx,
		`SELECT `+instanceRecordColumns+` FROM instances WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return InstanceRecord{}, ErrNotFound
	}
	if err != nil {
		return InstanceRecord{}, fmt.Errorf("store: 查询实例记录: %w", err)
	}
	return i, nil
}

// InstanceFilter 为实例列表过滤条件。VisibleFor 非 nil 时按该用户可见性过滤
// （实例级 view 或归属 Project view，不含已删除）；nil 表示不受限（admin）。
type InstanceFilter struct {
	ProjectID  *uuid.UUID
	NodeID     *uuid.UUID
	VisibleFor *uuid.UUID
	Limit      int // 默认 50，上限 200
	Offset     int
}

// ListInstances 按过滤条件列出实例面板记录，按 (created_at DESC, id DESC) 排序。
func (s *Store) ListInstances(ctx context.Context, f InstanceFilter) ([]InstanceRecord, error) {
	limit, offset := normalizePage(f.Limit, f.Offset)
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.ProjectID != nil {
		conds = append(conds, "project_id = "+arg(*f.ProjectID))
	}
	if f.NodeID != nil {
		conds = append(conds, "node_id = "+arg(*f.NodeID))
	}
	if f.VisibleFor != nil {
		v := arg(*f.VisibleFor)
		conds = append(conds, `(lifecycle_state <> 'deleted' AND (
			EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'instance' AND g.target_id = instances.id AND g.permission = 'view')
			OR EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'project' AND g.target_id = instances.project_id AND g.permission = 'view')))`)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+instanceRecordColumns+` FROM instances`+where+`
		ORDER BY created_at DESC, id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询实例列表: %w", err)
	}
	defer rows.Close()
	out := make([]InstanceRecord, 0)
	for rows.Next() {
		i, err := scanInstanceRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描实例记录: %w", err)
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历实例记录: %w", err)
	}
	return out, nil
}

// VolumeRecord 为 volumes 表面板读取完整记录（含 Linux 账户数字身份与观测摘要）。
type VolumeRecord struct {
	ID                 uuid.UUID
	ProjectID          uuid.UUID
	NodeID             uuid.UUID
	PoolID             uuid.UUID
	Name               string
	SizeBytes          int64
	State              string
	AttachedInstanceID *uuid.UUID
	LinuxAccount       *string
	LinuxUID           *int32
	LinuxGID           *int32
	ConfigVersion      int64
	ObservedState      json.RawMessage
	ObservedAt         *time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

const volumeRecordColumns = `id, project_id, node_id, pool_id, name, size_bytes, state,
	attached_instance_id, linux_account, linux_uid, linux_gid, config_version, observed_state, observed_at, created_at, updated_at`

func scanVolumeRecord(row pgx.Row) (VolumeRecord, error) {
	var v VolumeRecord
	err := row.Scan(&v.ID, &v.ProjectID, &v.NodeID, &v.PoolID, &v.Name, &v.SizeBytes, &v.State,
		&v.AttachedInstanceID, &v.LinuxAccount, &v.LinuxUID, &v.LinuxGID, &v.ConfigVersion,
		&v.ObservedState, &v.ObservedAt, &v.CreatedAt, &v.UpdatedAt)
	return v, err
}

// VolumeRecordByID 读取卷面板记录；不存在返回 ErrNotFound（含已删除记录）。
func (s *Store) VolumeRecordByID(ctx context.Context, id uuid.UUID) (VolumeRecord, error) {
	v, err := scanVolumeRecord(s.pool.QueryRow(ctx,
		`SELECT `+volumeRecordColumns+` FROM volumes WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return VolumeRecord{}, ErrNotFound
	}
	if err != nil {
		return VolumeRecord{}, fmt.Errorf("store: 查询卷记录: %w", err)
	}
	return v, nil
}

// VolumeFilter 为卷列表过滤条件。VisibleFor 非 nil 时按归属 Project view 过滤
// （不含已删除）；nil 表示不受限（admin）。
type VolumeFilter struct {
	ProjectID  *uuid.UUID
	NodeID     *uuid.UUID
	State      string
	VisibleFor *uuid.UUID
	Limit      int
	Offset     int
}

// ListVolumes 按过滤条件列出卷面板记录，按 (created_at DESC, id DESC) 排序。
func (s *Store) ListVolumes(ctx context.Context, f VolumeFilter) ([]VolumeRecord, error) {
	limit, offset := normalizePage(f.Limit, f.Offset)
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.ProjectID != nil {
		conds = append(conds, "project_id = "+arg(*f.ProjectID))
	}
	if f.NodeID != nil {
		conds = append(conds, "node_id = "+arg(*f.NodeID))
	}
	if f.State != "" {
		conds = append(conds, "state = "+arg(f.State))
	}
	if f.VisibleFor != nil {
		v := arg(*f.VisibleFor)
		conds = append(conds, `(state <> 'deleted' AND
			EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+v+` AND g.scope = 'project' AND g.target_id = volumes.project_id AND g.permission = 'view'))`)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+volumeRecordColumns+` FROM volumes`+where+`
		ORDER BY created_at DESC, id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询卷列表: %w", err)
	}
	defer rows.Close()
	out := make([]VolumeRecord, 0)
	for rows.Next() {
		v, err := scanVolumeRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描卷记录: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历卷记录: %w", err)
	}
	return out, nil
}

// GPUAssignmentInfo 为实例 GPU 分配的面板读取记录（分配关系 × 物理 GPU 联读）。
type GPUAssignmentInfo struct {
	GPUID      uuid.UUID
	DeviceID   string
	PCIAddress *string
	State      string
	AssignedAt time.Time
}

// GPUAssignmentsByInstance 读取实例的 GPU 分配（含已释放，按 assigned_at, gpu_id
// 排序），联读物理 GPU 的稳定标识与当前 PCI 映射。
func (s *Store) GPUAssignmentsByInstance(ctx context.Context, instanceID uuid.UUID) ([]GPUAssignmentInfo, error) {
	return s.gpuAssignmentsByInstances(ctx, `WHERE ga.instance_id = $1`, instanceID)
}

// GPUAssignmentsByInstances 批量读取多个实例的 GPU 分配（列表用，按实例分组由
// 调用方完成；按 instance_id, assigned_at, gpu_id 排序）。
func (s *Store) GPUAssignmentsByInstances(ctx context.Context, instanceIDs []uuid.UUID) (map[uuid.UUID][]GPUAssignmentInfo, error) {
	out := make(map[uuid.UUID][]GPUAssignmentInfo)
	if len(instanceIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT ga.instance_id, ga.gpu_id, g.device_id, g.pci_address, ga.state, ga.assigned_at
		FROM gpu_assignments ga JOIN gpus g ON g.id = ga.gpu_id
		WHERE ga.instance_id = ANY($1)
		ORDER BY ga.instance_id, ga.assigned_at, ga.gpu_id`, instanceIDs)
	if err != nil {
		return nil, fmt.Errorf("store: 批量查询实例 GPU 分配: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var instID uuid.UUID
		var a GPUAssignmentInfo
		if err := rows.Scan(&instID, &a.GPUID, &a.DeviceID, &a.PCIAddress, &a.State, &a.AssignedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描实例 GPU 分配: %w", err)
		}
		out[instID] = append(out[instID], a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历实例 GPU 分配: %w", err)
	}
	return out, nil
}

func (s *Store) gpuAssignmentsByInstances(ctx context.Context, where string, args ...any) ([]GPUAssignmentInfo, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ga.gpu_id, g.device_id, g.pci_address, ga.state, ga.assigned_at
		FROM gpu_assignments ga JOIN gpus g ON g.id = ga.gpu_id
		`+where+`
		ORDER BY ga.assigned_at, ga.gpu_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询实例 GPU 分配: %w", err)
	}
	defer rows.Close()
	out := make([]GPUAssignmentInfo, 0)
	for rows.Next() {
		var a GPUAssignmentInfo
		if err := rows.Scan(&a.GPUID, &a.DeviceID, &a.PCIAddress, &a.State, &a.AssignedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描实例 GPU 分配: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历实例 GPU 分配: %w", err)
	}
	return out, nil
}

// ListImageSources 列出全部受信任镜像来源（按 name 排序，含启用标记）。
func (s *Store) ListImageSources(ctx context.Context) ([]ImageSource, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, remote_url, protocol, enabled FROM image_sources ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询镜像来源: %w", err)
	}
	defer rows.Close()
	out := make([]ImageSource, 0)
	for rows.Next() {
		var src ImageSource
		if err := rows.Scan(&src.ID, &src.Name, &src.RemoteURL, &src.Protocol, &src.Enabled); err != nil {
			return nil, fmt.Errorf("store: 扫描镜像来源: %w", err)
		}
		out = append(out, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历镜像来源: %w", err)
	}
	return out, nil
}

// ListUsers 列出全部用户的最小面板字段（id/username，按 username 排序；
// 授权管理选用户用，仅 platform_admin 经手）。
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+` FROM users ORDER BY username, id`)
	if err != nil {
		return nil, fmt.Errorf("store: 查询用户列表: %w", err)
	}
	defer rows.Close()
	out := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描用户: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历用户: %w", err)
	}
	return out, nil
}

// normalizePage 规整分页参数（默认 50，上限 200；offset 下限 0），与任务列表一致。
func normalizePage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}
