package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// User 是平台用户记录。稳定身份为 (Issuer, Subject) 组合（设计 §2.1/§2.3），
// 内部 ID 一经分配不再变化；Username 为 ZITADEL 原始用户名（设计 §7.1）。
type User struct {
	ID        uuid.UUID
	Issuer    string
	Subject   string
	Username  string
	CreatedAt time.Time
	UpdatedAt time.Time
}

const userColumns = `id, zitadel_issuer, zitadel_subject, username, created_at, updated_at`

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Issuer, &u.Subject, &u.Username, &u.CreatedAt, &u.UpdatedAt)
	return u, err
}

// UpsertUser 按 (issuer, subject) 登记或更新用户：
// 已存在时复用内部 ID 并更新 username 与 updated_at；不存在时新建。
func (s *Store) UpsertUser(ctx context.Context, issuer, subject, username string) (User, error) {
	if issuer == "" || subject == "" || username == "" {
		return User{}, fmt.Errorf("store: issuer/subject/username 不能为空")
	}
	u, err := scanUser(s.pool.QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ($1, $2, $3)
		ON CONFLICT ON CONSTRAINT uq_users_identity
		DO UPDATE SET username = EXCLUDED.username, updated_at = now()
		RETURNING `+userColumns, issuer, subject, username))
	if err != nil {
		return User{}, fmt.Errorf("store: upsert 用户: %w", err)
	}
	return u, nil
}

// UserByIdentity 按稳定身份 (issuer, subject) 查询用户；不存在返回 ErrNotFound。
func (s *Store) UserByIdentity(ctx context.Context, issuer, subject string) (User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx,
		`SELECT `+userColumns+` FROM users WHERE zitadel_issuer = $1 AND zitadel_subject = $2`,
		issuer, subject))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: 按身份查询用户: %w", err)
	}
	return u, nil
}

// UserByID 按内部 ID 查询用户；不存在返回 ErrNotFound。
func (s *Store) UserByID(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx,
		`SELECT `+userColumns+` FROM users WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: 按 ID 查询用户: %w", err)
	}
	return u, nil
}
