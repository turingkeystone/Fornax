package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Grant 对应 grants 表一行（设计 §2.2，F02 迁移 00005）。
// 平台作用域 TargetID 为 nil；project/instance 作用域必填。
type Grant struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	Scope      Scope
	TargetID   *uuid.UUID
	Permission Permission
	GrantedBy  *uuid.UUID
	CreatedAt  time.Time
}

const grantColumns = `id, user_id, scope, target_id, permission, granted_by, created_at`

func scanGrant(row pgx.Row) (Grant, error) {
	var g Grant
	err := row.Scan(&g.ID, &g.UserID, &g.Scope, &g.TargetID, &g.Permission, &g.GrantedBy, &g.CreatedAt)
	return g, err
}

// CreateGrantParams 为单条授予参数。平台作用域 TargetID 必须为 nil，其余必填。
type CreateGrantParams struct {
	UserID     uuid.UUID
	Scope      Scope
	TargetID   *uuid.UUID
	Permission Permission
	GrantedBy  uuid.UUID
}

// Validate 校验作用域×权限组合与目标形态（与 grants 表 CHECK 一致）。
func (p CreateGrantParams) Validate() error {
	allowed := ScopePermissions(p.Scope)
	if allowed == nil {
		return fmt.Errorf("store: 未知作用域 %q", p.Scope)
	}
	ok := false
	for _, perm := range allowed {
		if perm == p.Permission {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("store: 作用域 %q 不允许权限 %q", p.Scope, p.Permission)
	}
	if p.Scope == ScopePlatform && p.TargetID != nil {
		return fmt.Errorf("store: 平台作用域不得携带目标")
	}
	if p.Scope != ScopePlatform && p.TargetID == nil {
		return fmt.Errorf("store: %s 作用域必须指定目标", p.Scope)
	}
	if p.UserID == uuid.Nil || p.GrantedBy == uuid.Nil {
		return fmt.Errorf("store: 授予对象与授予者不能为空")
	}
	return nil
}

// CreateGrants 在单事务内批量写入授权（角色模板展开用）。
// 幂等：已存在的 (user_id, scope, target_id, permission) 组合不重复写入，
// 返回既有记录；任一行失败整体回滚。用户不存在（外键 23503）返回 ErrNotFound。
// target_id 为多态引用（project/instance），无外键；目标存在性由调用方
// （authz 授予前经存储层核验）保证。
func (s *Store) CreateGrants(ctx context.Context, params []CreateGrantParams) ([]Grant, error) {
	if len(params) == 0 {
		return nil, fmt.Errorf("store: 授予参数不能为空")
	}
	for _, p := range params {
		if err := p.Validate(); err != nil {
			return nil, err
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启授予事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	grants := make([]Grant, 0, len(params))
	for _, p := range params {
		g, err := scanGrant(tx.QueryRow(ctx, `
			INSERT INTO grants (user_id, scope, target_id, permission, granted_by)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT ON CONSTRAINT uq_grants DO NOTHING
			RETURNING `+grantColumns,
			p.UserID, p.Scope, p.TargetID, p.Permission, p.GrantedBy))
		if errors.Is(err, pgx.ErrNoRows) {
			// 幂等命中：回查既有记录（唯一约束保证存在）。
			g, err = scanGrant(tx.QueryRow(ctx, `
				SELECT `+grantColumns+` FROM grants
				WHERE user_id = $1 AND scope = $2 AND target_id IS NOT DISTINCT FROM $3 AND permission = $4`,
				p.UserID, p.Scope, p.TargetID, p.Permission))
		}
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return nil, ErrNotFound
			}
			return nil, fmt.Errorf("store: 写入授权: %w", err)
		}
		grants = append(grants, g)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交授予事务: %w", err)
	}
	return grants, nil
}

// CreateGrant 写入单条授权（幂等），语义见 CreateGrants。
func (s *Store) CreateGrant(ctx context.Context, p CreateGrantParams) (Grant, error) {
	grants, err := s.CreateGrants(ctx, []CreateGrantParams{p})
	if err != nil {
		return Grant{}, err
	}
	return grants[0], nil
}

// DeleteGrant 撤销单条授权；不存在返回 ErrNotFound。撤销即时生效
// （授权判定每次读库，无缓存，设计 §2.2）。
func (s *Store) DeleteGrant(ctx context.Context, userID uuid.UUID, scope Scope, targetID *uuid.UUID, permission Permission) error {
	if ScopePermissions(scope) == nil {
		return fmt.Errorf("store: 未知作用域 %q", scope)
	}
	if (scope == ScopePlatform) != (targetID == nil) {
		return fmt.Errorf("store: 作用域与目标形态不符")
	}
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM grants
		WHERE user_id = $1 AND scope = $2 AND target_id IS NOT DISTINCT FROM $3 AND permission = $4`,
		userID, scope, targetID, permission)
	if err != nil {
		return fmt.Errorf("store: 撤销授权: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// GrantFilter 为授权列表过滤条件，nil 字段不参与过滤。
// Scope 为 platform 时隐含 target_id IS NULL。
type GrantFilter struct {
	UserID   *uuid.UUID
	Scope    *Scope
	TargetID *uuid.UUID
}

// ListGrants 按过滤条件列出授权，按 (created_at, id) 排序。
func (s *Store) ListGrants(ctx context.Context, filter GrantFilter) ([]Grant, error) {
	query := `SELECT ` + grantColumns + ` FROM grants WHERE TRUE`
	var args []any
	if filter.UserID != nil {
		args = append(args, *filter.UserID)
		query += fmt.Sprintf(" AND user_id = $%d", len(args))
	}
	if filter.Scope != nil {
		if ScopePermissions(*filter.Scope) == nil {
			return nil, fmt.Errorf("store: 未知作用域 %q", *filter.Scope)
		}
		args = append(args, *filter.Scope)
		query += fmt.Sprintf(" AND scope = $%d", len(args))
		if *filter.Scope == ScopePlatform {
			query += " AND target_id IS NULL"
		}
	}
	if filter.TargetID != nil {
		args = append(args, *filter.TargetID)
		query += fmt.Sprintf(" AND target_id = $%d", len(args))
	}
	query += ` ORDER BY created_at, id`
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列出授权: %w", err)
	}
	defer rows.Close()
	grants := make([]Grant, 0)
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 读取授权: %w", err)
		}
		grants = append(grants, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历授权: %w", err)
	}
	return grants, nil
}

// HasGrant 判定用户是否持有指定作用域×目标×权限的授权。
// 平台作用域 targetID 传 nil。
func (s *Store) HasGrant(ctx context.Context, userID uuid.UUID, scope Scope, targetID *uuid.UUID, permission Permission) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM grants
			WHERE user_id = $1 AND scope = $2 AND target_id IS NOT DISTINCT FROM $3 AND permission = $4
		)`, userID, scope, targetID, permission).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("store: 查询授权: %w", err)
	}
	return exists, nil
}
