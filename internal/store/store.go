// Package store 提供中央控制面的 PostgreSQL 存储层：连接池、goose 迁移运行器
// 与异步任务队列事务（设计 §2.3/§2.4，任务 F02）。
//
// 本包只做存储层；HTTP API、OIDC、gRPC 由后续功能实现。
package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Config 定义连接池参数。零值字段使用 DefaultConfig 中的默认值。
type Config struct {
	// DSN 为 pgx 连接串（URL 或 keyword/value 形式），见 pgxpool.ParseConfig 文档。
	DSN string

	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	// ConnectTimeout 限制单次建连耗时（pgx.ConnConfig.ConnectTimeout）。
	ConnectTimeout time.Duration
	// PingTimeout 限制空闲连接探活耗时（pgxpool.Config.PingTimeout）。
	PingTimeout time.Duration
}

// DefaultConfig 返回带默认超时与健康检查参数的配置。
// 默认值依据 pgx v5.13.0 pgxpool 文档（ParseConfig/Config 注释）选取。
func DefaultConfig(dsn string) Config {
	return Config{
		DSN:               dsn,
		MaxConns:          10,
		MinConns:          0,
		MaxConnLifetime:   time.Hour,
		MaxConnIdleTime:   30 * time.Minute,
		HealthCheckPeriod: time.Minute,
		ConnectTimeout:    5 * time.Second,
		PingTimeout:       5 * time.Second,
	}
}

// Store 持有 pgxpool 连接池，提供任务队列与资源登记的持久化函数。
type Store struct {
	pool *pgxpool.Pool
}

// New 解析 DSN、应用连接池参数并建立连接池，随后以带超时的 Ping 验证连通性。
func New(ctx context.Context, cfg Config) (*Store, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("store: DSN 不能为空")
	}
	poolCfg, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		// R6：pgx 对解析错误的口令遮蔽为 best-effort（官方源码 pgconn/errors.go
		// redactPW；ParseConfig 文档明示畸形连接串可能遮蔽不完全，解析错误
		// 不可假定安全）。原始错误文本与 ConnString 字段均可能携带凭据，
		// 只返回配置项名，不包装原始错误（MUST-6 凭据不入日志）。
		return nil, fmt.Errorf("store: 解析 DSN 失败（连接串格式非法，原始错误已省略）")
	}
	if cfg.MaxConns > 0 {
		poolCfg.MaxConns = cfg.MaxConns
	}
	if cfg.MinConns > 0 {
		poolCfg.MinConns = cfg.MinConns
	}
	if cfg.MaxConnLifetime > 0 {
		poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	if cfg.HealthCheckPeriod > 0 {
		poolCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	}
	if cfg.ConnectTimeout > 0 {
		poolCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	}
	if cfg.PingTimeout > 0 {
		poolCfg.PingTimeout = cfg.PingTimeout
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("store: 建立连接池: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, cfg.connectTimeout())
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: 连通性检查: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (c Config) connectTimeout() time.Duration {
	if c.ConnectTimeout > 0 {
		return c.ConnectTimeout
	}
	return 5 * time.Second
}

// Pool 暴露底层连接池，供迁移运行器与后续功能复用。
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Ping 验证数据库连通性。
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Close 关闭连接池。
func (s *Store) Close() { s.pool.Close() }
