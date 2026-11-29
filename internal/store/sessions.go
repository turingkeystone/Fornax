package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Session 是 Controller 自管的面板会话（设计 §2.1，任务 F03）。
// TokenHash 为会话令牌的 SHA-256 哈希（32 字节）；明文令牌不落库。
// 会话有效性（未撤销且未过期）由调用方按 RevokedAt/ExpiresAt 判定。
type Session struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	TokenHash  []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt time.Time
	RevokedAt  *time.Time
}

const sessionColumns = `id, user_id, token_hash, created_at, expires_at, last_used_at, revoked_at`

func scanSession(row pgx.Row) (Session, error) {
	var s Session
	var revoked *time.Time
	err := row.Scan(&s.ID, &s.UserID, &s.TokenHash, &s.CreatedAt, &s.ExpiresAt, &s.LastUsedAt, &revoked)
	s.RevokedAt = revoked
	return s, err
}

// CreateSession 为用户创建会话，过期时间为数据库当前时间加 ttl。
// tokenHash 必须是 32 字节 SHA-256 哈希；ttl 必须为正。
func (s *Store) CreateSession(ctx context.Context, userID uuid.UUID, tokenHash []byte, ttl time.Duration) (Session, error) {
	if len(tokenHash) != 32 {
		return Session{}, fmt.Errorf("store: 会话令牌哈希必须为 32 字节 SHA-256")
	}
	if ttl <= 0 {
		return Session{}, fmt.Errorf("store: 会话 TTL 必须为正")
	}
	sess, err := scanSession(s.pool.QueryRow(ctx, `
		INSERT INTO sessions (user_id, token_hash, expires_at)
		VALUES ($1, $2, now() + make_interval(secs => $3))
		RETURNING `+sessionColumns, userID, tokenHash, ttl.Seconds()))
	if err != nil {
		return Session{}, fmt.Errorf("store: 创建会话: %w", err)
	}
	return sess, nil
}

// SessionByTokenHash 按令牌哈希查询会话（含已过期/已撤销记录，有效性由调用方判定）。
// 不存在返回 ErrNotFound。
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash []byte) (Session, error) {
	sess, err := scanSession(s.pool.QueryRow(ctx,
		`SELECT `+sessionColumns+` FROM sessions WHERE token_hash = $1`, tokenHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("store: 按令牌哈希查询会话: %w", err)
	}
	return sess, nil
}

// TouchSession 更新会话最近使用时间为数据库当前时间。
// 会话不存在或已撤销返回 ErrNotFound。
func (s *Store) TouchSession(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE sessions SET last_used_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("store: 更新会话最近使用时间: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeSession 撤销会话（设置 revoked_at）。
// 会话不存在或已撤销返回 ErrNotFound；调用方可据此实现幂等登出。
func (s *Store) RevokeSession(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("store: 撤销会话: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteSessionsBefore 清理过期或撤销时刻早于 cutoff 的会话行，返回删除行数。
// F03 规格 §10 遗留的过期/撤销行无界增长缺口（F03 复查 R5，F22 承接）：
// 由运维保留清理循环周期调用（internal/auth.SessionCleaner），cutoff 取
// now - 宽限期，宽限期内过期/撤销的行保留供排查追溯。有效会话不受影响
// （expires_at 在未来）；idx_sessions_expires_at 支撑过期分支扫描。
func (s *Store) DeleteSessionsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM sessions WHERE expires_at < $1 OR revoked_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("store: 清理过期/撤销会话: %w", err)
	}
	return tag.RowsAffected(), nil
}
