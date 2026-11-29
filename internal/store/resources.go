package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供授权判定（F04）所需的资源归属读取：project→node/user、
// instance/volume→project。只读必要字段；完整资源 CRUD 属后续功能。
// 归属以库内记录为准，不信任调用方传入的归属声明（设计 §2.2）。

// Project 为 projects 表的归属摘要。
type Project struct {
	ID            uuid.UUID
	NodeID        uuid.UUID
	UserID        uuid.UUID
	IncusName     string
	InstanceLimit *int32
}

const projectColumns = `id, node_id, user_id, incus_name, instance_limit`

func scanProject(row pgx.Row) (Project, error) {
	var p Project
	err := row.Scan(&p.ID, &p.NodeID, &p.UserID, &p.IncusName, &p.InstanceLimit)
	return p, err
}

// ProjectByID 按内部 ID 读取 Project；不存在返回 ErrNotFound。
func (s *Store) ProjectByID(ctx context.Context, id uuid.UUID) (Project, error) {
	p, err := scanProject(s.pool.QueryRow(ctx,
		`SELECT `+projectColumns+` FROM projects WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, fmt.Errorf("store: 查询 Project: %w", err)
	}
	return p, nil
}

// ProjectByNodeUser 按 (节点, 用户) 读取受管 Project（每用户每节点一个，
// 设计 §5.1）；不存在返回 ErrNotFound。开通受理预读用（锁键/目标 ID 确定性）。
func (s *Store) ProjectByNodeUser(ctx context.Context, nodeID, userID uuid.UUID) (Project, error) {
	p, err := scanProject(s.pool.QueryRow(ctx,
		`SELECT `+projectColumns+` FROM projects WHERE node_id = $1 AND user_id = $2`, nodeID, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, fmt.Errorf("store: 查询节点用户 Project: %w", err)
	}
	return p, nil
}

// projectRowQuerier 为单行查询抽象（*pgxpool.Pool 与 pgx.Tx 均满足），
// 供 EnsureProjectRow / EnsureProjectRowTx 共用 upsert 实现。
type projectRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// EnsureProjectRow 幂等登记受管 Project 行（独立连接，ID 由库生成）：
// 不存在则插入；(node_id,user_id) 冲突复用既有行并更新容器数量上限
// （instance_limit 传 nil 清除上限）。返回实际行（复用时为既有行）。
// 受理事务内写入用 EnsureProjectRowTx（调用方预生成 ID 供资源锁引用）。
func (s *Store) EnsureProjectRow(ctx context.Context, nodeID, userID uuid.UUID, incusName string, instanceLimit *int32) (Project, error) {
	return ensureProjectRow(ctx, s.pool, uuid.New(), nodeID, userID, incusName, instanceLimit)
}

// EnsureProjectRowTx 在受理事务内幂等登记受管 Project 行（F05 受理层 apply
// 回调用）。id 为调用方预生成（供资源锁与任务目标引用，沿用 InsertInstanceTx
// 口径）；(node_id,user_id) 冲突时复用既有行（返回既有行 ID，预生成 ID 作废，
// 调用方须复核返回 ID 与预期一致）。名称确定后不可变（复用行保留原名）。
func EnsureProjectRowTx(ctx context.Context, tx pgx.Tx, id, nodeID, userID uuid.UUID, incusName string, instanceLimit *int32) (Project, error) {
	return ensureProjectRow(ctx, tx, id, nodeID, userID, incusName, instanceLimit)
}

func ensureProjectRow(ctx context.Context, q projectRowQuerier, id, nodeID, userID uuid.UUID, incusName string, instanceLimit *int32) (Project, error) {
	p, err := scanProject(q.QueryRow(ctx, `
		INSERT INTO projects (id, node_id, user_id, incus_name, instance_limit)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (node_id, user_id) DO UPDATE SET
			instance_limit = EXCLUDED.instance_limit, updated_at = now()
		RETURNING `+projectColumns,
		id, nodeID, userID, incusName, instanceLimit))
	if err != nil {
		if isUniqueViolation(err, "uq_projects_node_incus_name") {
			return Project{}, &conflictError{keys: []string{"project-name:" + nodeID.String() + ":" + incusName}}
		}
		return Project{}, fmt.Errorf("store: 登记受管 Project: %w", err)
	}
	return p, nil
}

// ProjectsByIDs 按内部 ID 批量读取 Project 归属摘要（忽略不存在的 ID），按 id 排序。
// 供有效权限摘要以目标存在性兜底过滤残留授权（grants.target_id 无外键）。
func (s *Store) ProjectsByIDs(ctx context.Context, ids []uuid.UUID) ([]Project, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+projectColumns+` FROM projects WHERE id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return nil, fmt.Errorf("store: 批量查询 Project: %w", err)
	}
	defer rows.Close()
	projects := make([]Project, 0)
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 读取 Project: %w", err)
		}
		projects = append(projects, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历 Project: %w", err)
	}
	return projects, nil
}

// InstanceRef 为 instances 表的归属摘要（含生命周期状态，供有效权限摘要过滤）。
type InstanceRef struct {
	ID             uuid.UUID
	ProjectID      uuid.UUID
	NodeID         uuid.UUID
	Name           string
	LifecycleState string
}

const instanceRefColumns = `id, project_id, node_id, name, lifecycle_state`

func scanInstanceRef(row pgx.Row) (InstanceRef, error) {
	var i InstanceRef
	err := row.Scan(&i.ID, &i.ProjectID, &i.NodeID, &i.Name, &i.LifecycleState)
	return i, err
}

// InstanceByID 按内部 ID 读取实例归属摘要；不存在返回 ErrNotFound。
// 含已删除（lifecycle_state='deleted'）记录：存在性与操作前置条件分别校验。
func (s *Store) InstanceByID(ctx context.Context, id uuid.UUID) (InstanceRef, error) {
	i, err := scanInstanceRef(s.pool.QueryRow(ctx,
		`SELECT `+instanceRefColumns+` FROM instances WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return InstanceRef{}, ErrNotFound
	}
	if err != nil {
		return InstanceRef{}, fmt.Errorf("store: 查询实例: %w", err)
	}
	return i, nil
}

// VolumeRef 为 volumes 表的归属摘要。
type VolumeRef struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	NodeID    uuid.UUID
	Name      string
	State     string
}

// VolumeByID 按内部 ID 读取卷归属摘要；不存在返回 ErrNotFound。
func (s *Store) VolumeByID(ctx context.Context, id uuid.UUID) (VolumeRef, error) {
	var v VolumeRef
	err := s.pool.QueryRow(ctx, `
		SELECT id, project_id, node_id, name, state FROM volumes WHERE id = $1`, id).
		Scan(&v.ID, &v.ProjectID, &v.NodeID, &v.Name, &v.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return VolumeRef{}, ErrNotFound
	}
	if err != nil {
		return VolumeRef{}, fmt.Errorf("store: 查询卷: %w", err)
	}
	return v, nil
}

// InstancesByIDs 按内部 ID 批量读取实例归属摘要（忽略不存在的 ID），按 id 排序。
func (s *Store) InstancesByIDs(ctx context.Context, ids []uuid.UUID) ([]InstanceRef, error) {
	return s.queryInstanceRefs(ctx, `SELECT `+instanceRefColumns+` FROM instances WHERE id = ANY($1) ORDER BY id`, ids)
}

// InstancesByProjects 批量读取 Project 下实例归属摘要，按 id 排序。
func (s *Store) InstancesByProjects(ctx context.Context, projectIDs []uuid.UUID) ([]InstanceRef, error) {
	return s.queryInstanceRefs(ctx, `SELECT `+instanceRefColumns+` FROM instances WHERE project_id = ANY($1) ORDER BY id`, projectIDs)
}

func (s *Store) queryInstanceRefs(ctx context.Context, query string, ids []uuid.UUID) ([]InstanceRef, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, query, ids)
	if err != nil {
		return nil, fmt.Errorf("store: 批量查询实例: %w", err)
	}
	defer rows.Close()
	refs := make([]InstanceRef, 0)
	for rows.Next() {
		i, err := scanInstanceRef(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 读取实例: %w", err)
		}
		refs = append(refs, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历实例: %w", err)
	}
	return refs, nil
}
