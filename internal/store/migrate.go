package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/turingkeystone/fornax/internal/store/migrations"
)

// MigrationResult 与 MigrationStatus 复用 goose 官方类型（v3.30.1 provider_types.go）。
type (
	MigrationResult = goose.MigrationResult
	MigrationStatus = goose.MigrationStatus
)

// Migrator 运行 embed 进二进制的 goose 迁移，版本表为 goose_db_version（goose 默认）。
// 并发安全由 goose Provider 内部互斥与 PostgreSQL 会话级 advisory lock 保证。
type Migrator struct {
	pool *pgxpool.Pool
}

// NewMigrator 基于已有连接池创建迁移运行器。
func NewMigrator(pool *pgxpool.Pool) *Migrator {
	return &Migrator{pool: pool}
}

func (m *Migrator) provider() (*goose.Provider, func(), error) {
	// stdlib.OpenDBFromPool 复用 pgxpool；关闭返回的 *sql.DB 不会关闭底层池
	//（pgx v5.13.0 stdlib/sql.go OpenDBFromPool 文档）。
	db := stdlib.OpenDBFromPool(m.pool)
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("store: 创建迁移会话锁: %w", err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithSessionLocker(locker),
	)
	if err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("store: 创建迁移 provider: %w", err)
	}
	cleanup := func() {
		_ = p.Close()
		db.Close()
	}
	return p, cleanup, nil
}

// Up 应用全部未决迁移。
func (m *Migrator) Up(ctx context.Context) ([]*MigrationResult, error) {
	p, cleanup, err := m.provider()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return p.Up(ctx)
}

// UpTo 应用迁移至指定版本（含）。
func (m *Migrator) UpTo(ctx context.Context, version int64) ([]*MigrationResult, error) {
	p, cleanup, err := m.provider()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return p.UpTo(ctx, version)
}

// Down 回滚最近一个已应用迁移。
func (m *Migrator) Down(ctx context.Context) (*MigrationResult, error) {
	p, cleanup, err := m.provider()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return p.Down(ctx)
}

// DownTo 回滚至指定版本；version=0 回滚全部迁移。
func (m *Migrator) DownTo(ctx context.Context, version int64) ([]*MigrationResult, error) {
	p, cleanup, err := m.provider()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return p.DownTo(ctx, version)
}

// Status 返回全部迁移的应用状态（按版本升序）。
func (m *Migrator) Status(ctx context.Context) ([]*MigrationStatus, error) {
	p, cleanup, err := m.provider()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return p.Status(ctx)
}
