package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 本文件提供首任平台管理员自举的存储层（F19-fix，设计 §2.2）。
// 是否允许自举由调用方（auth 登录回调）按部署配置清单判定；本方法只负责
// 原子落库：授予 platform_admin（平台作用域）与 bootstrap_admin 审计事件
// 在同一事务提交，任一失败整体回滚。
//
// 安全语义（部署期信任根）：清单配置仅部署管理员可设置；授予后从配置移除
// 不影响已授予授权，撤销走正常授权管理 API（DeleteGrant）。granted_by 为
// NULL 表示系统自举（无人工授予者）；审计操作者为空、授权结果 not_applicable
// （配置信任而非用户授权判定，与节点侧自动事件同语义）。

// BootstrapPlatformAdmin 幂等授予用户 platform_admin（平台作用域）并在同事务
// 写入 bootstrap_admin 审计事件。返回是否发生新授予：已有授权时不重复授予、
// 不写审计，返回 false（唯一约束保证并发登录下也只授予一次）。
// 用户不存在（外键 23503）返回 ErrNotFound。
func (s *Store) BootstrapPlatformAdmin(ctx context.Context, userID uuid.UUID) (bool, error) {
	if userID == uuid.Nil {
		return false, fmt.Errorf("store: 自举授予对象不能为空")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("store: 开启自举事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var grantID uuid.UUID
	err = tx.QueryRow(ctx, `
		INSERT INTO grants (user_id, scope, target_id, permission, granted_by)
		VALUES ($1, 'platform', NULL, 'platform_admin', NULL)
		ON CONFLICT ON CONSTRAINT uq_grants DO NOTHING
		RETURNING id`, userID).Scan(&grantID)
	if errors.Is(err, pgx.ErrNoRows) {
		// 幂等命中：已有 platform_admin 授权，不重复授予、不写审计。
		return false, nil
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return false, ErrNotFound
		}
		return false, fmt.Errorf("store: 自举写入授权: %w", err)
	}

	details, err := json.Marshal(map[string]any{
		"user_id":    userID.String(),
		"scope":      string(ScopePlatform),
		"permission": string(PermissionPlatformAdmin),
	})
	if err != nil {
		return false, fmt.Errorf("store: 构造自举审计摘要: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (actor_id, node_id, target_kind, target_id, action,
			authorization_result, job_id, job_result, details)
		VALUES (NULL, NULL, 'platform', NULL, $1, 'not_applicable', NULL, NULL, $2)`,
		AuditBootstrapAdmin, details); err != nil {
		return false, fmt.Errorf("store: 写入自举审计事件: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("store: 提交自举事务: %w", err)
	}
	return true, nil
}
