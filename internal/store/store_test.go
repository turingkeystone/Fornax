package store

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 测试使用 embedded-postgres 真实进程（非 root 用户态，无 Docker）。
// v1.34.0 支持的最高 PostgreSQL 大版本为 18（V18 = 18.3.0，官方源码 config.go），
// 生产 PG19 的实机验证在目标部署环境补做；迁移 SQL 不使用 PG19 独有语法。
var (
	testPGDSN string // 根库 DSN，用于为每个测试创建独立数据库
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f02-store-pg")
	if err != nil {
		fmt.Fprintln(os.Stderr, "创建临时目录失败:", err)
		os.Exit(1)
	}
	port, err := freePort()
	if err != nil {
		fmt.Fprintln(os.Stderr, "获取空闲端口失败:", err)
		os.Exit(1)
	}
	cfg := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V18).
		Port(port).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(dir + "/runtime").
		StartTimeout(90 * time.Second).
		Logger(io.Discard)
	ep := embeddedpostgres.NewDatabase(cfg)
	if err := ep.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "启动 embedded-postgres 失败:", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	testPGDSN = fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)

	code := m.Run()

	if err := ep.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "停止 embedded-postgres 失败:", err)
	}
	os.RemoveAll(dir)
	os.Exit(code)
}

func freePort() (uint32, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return uint32(l.Addr().(*net.TCPAddr).Port), nil
}

// newTestDB 为测试创建独立数据库，返回其 DSN；测试结束自动删除。
func newTestDB(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	root, err := pgx.Connect(ctx, testPGDSN)
	if err != nil {
		t.Fatalf("连接根库: %v", err)
	}
	dbName := "t_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := root.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		root.Close(ctx)
		t.Fatalf("创建测试数据库: %v", err)
	}
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable",
		portFromDSN(t, testPGDSN), dbName)
	t.Cleanup(func() {
		defer root.Close(context.Background())
		if _, err := root.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)"); err != nil {
			t.Errorf("删除测试数据库 %s: %v", dbName, err)
		}
	})
	return dsn
}

func portFromDSN(t *testing.T, dsn string) uint32 {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("解析 DSN: %v", err)
	}
	return uint32(cfg.Port)
}

// newTestStore 创建独立数据库、运行全部迁移并返回 Store。
func newTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := newTestDB(t)
	ctx := context.Background()
	s, err := New(ctx, DefaultConfig(dsn))
	if err != nil {
		t.Fatalf("初始化 Store: %v", err)
	}
	t.Cleanup(s.Close)
	if _, err := NewMigrator(s.Pool()).Up(ctx); err != nil {
		t.Fatalf("运行迁移: %v", err)
	}
	return s
}

// newRawStore 创建独立数据库但不运行迁移（供迁移测试使用）。
func newRawStore(t *testing.T) *Store {
	t.Helper()
	dsn := newTestDB(t)
	s, err := New(context.Background(), DefaultConfig(dsn))
	if err != nil {
		t.Fatalf("初始化 Store: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestNewPingClose(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if s.Pool() == nil {
		t.Fatal("Pool 为空")
	}
}

func TestNewInvalidDSN(t *testing.T) {
	if _, err := New(context.Background(), DefaultConfig("")); err == nil {
		t.Fatal("空 DSN 应报错")
	}
	if _, err := New(context.Background(), DefaultConfig("://bad-dsn")); err == nil {
		t.Fatal("非法 DSN 应报错")
	}
}

// TestNewMalformedDSNErrorNoCredentialLeak 验证复查应修项 R6：畸形连接串
// 解析失败时错误文本不得携带口令。pgx 的口令遮蔽为 best-effort（官方源码
// pgconn/errors.go redactPW 与 ParseConfig 文档注释）：keyword/value 形式中
// 转义引号可使遮蔽正则提前终止，残留以空格开头的口令片段无法再被遮蔽。
func TestNewMalformedDSNErrorNoCredentialLeak(t *testing.T) {
	canary := "leak-canary-9f3b7c"
	cases := []struct{ name, dsn string }{
		// password='\' <口令>' host：quotedKV 正则匹配到转义引号即止，
		// 残留 " <口令>'" 以空格开头，plainKV 不再覆盖；尾部 host 缺 = 触发解析失败。
		{"keyword/value 转义引号", `password='\' ` + canary + `' host`},
		{"URL 非法端口", "postgres://u:" + canary + "@h:notaport/db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(context.Background(), DefaultConfig(tc.dsn))
			if err == nil {
				t.Fatal("畸形 DSN 应报错")
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("解析错误文本泄露口令: %v", err)
			}
		})
	}
}

func TestNewUnreachable(t *testing.T) {
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig(fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port))
	cfg.ConnectTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := New(ctx, cfg); err == nil {
		t.Fatal("不可达地址应报错")
	}
}

// TestPoolConfigApplied 断言连接池参数实际生效（复查应修项 5）：
// DefaultConfig 与自定义值均落实到 pgxpool.Config。
func TestPoolConfigApplied(t *testing.T) {
	ctx := context.Background()
	dsn := newTestDB(t)

	s, err := New(ctx, DefaultConfig(dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	pc := s.Pool().Config()
	if pc.MaxConns != 10 {
		t.Errorf("MaxConns 期望 10，得到 %d", pc.MaxConns)
	}
	if pc.MaxConnLifetime != time.Hour {
		t.Errorf("MaxConnLifetime 期望 1h，得到 %v", pc.MaxConnLifetime)
	}
	if pc.MaxConnIdleTime != 30*time.Minute {
		t.Errorf("MaxConnIdleTime 期望 30m，得到 %v", pc.MaxConnIdleTime)
	}
	if pc.HealthCheckPeriod != time.Minute {
		t.Errorf("HealthCheckPeriod 期望 1m，得到 %v", pc.HealthCheckPeriod)
	}
	if pc.ConnConfig.ConnectTimeout != 5*time.Second {
		t.Errorf("ConnectTimeout 期望 5s，得到 %v", pc.ConnConfig.ConnectTimeout)
	}
	if pc.PingTimeout != 5*time.Second {
		t.Errorf("PingTimeout 期望 5s，得到 %v", pc.PingTimeout)
	}

	cfg := DefaultConfig(dsn)
	cfg.MaxConns = 3
	cfg.MinConns = 1
	cfg.ConnectTimeout = 2 * time.Second
	cfg.PingTimeout = 2 * time.Second
	s2, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Close)
	pc2 := s2.Pool().Config()
	if pc2.MaxConns != 3 || pc2.MinConns != 1 {
		t.Errorf("自定义 MaxConns/MinConns 未生效: %d/%d", pc2.MaxConns, pc2.MinConns)
	}
	if pc2.ConnConfig.ConnectTimeout != 2*time.Second || pc2.PingTimeout != 2*time.Second {
		t.Errorf("自定义超时未生效: %v/%v", pc2.ConnConfig.ConnectTimeout, pc2.PingTimeout)
	}
}

// TestZeroConfigUsesPgxDefaults 记录零值 Config 的当前行为（复查应修项 5）：
// 零值字段回落 pgx ParseConfig 官方默认（pgx v5.13.0 pgxpool/pool.go:18-26/396-400），
// 而非 DefaultConfig 值；注释失实的修正属复查建议项 13，不在本次修复范围。
func TestZeroConfigUsesPgxDefaults(t *testing.T) {
	dsn := newTestDB(t)
	s, err := New(context.Background(), Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	pc := s.Pool().Config()
	wantMax := int32(4)
	if n := int32(runtime.NumCPU()); n > wantMax {
		wantMax = n
	}
	if pc.MaxConns != wantMax {
		t.Errorf("零值 MaxConns 应为 pgx 默认 max(4,NumCPU)=%d，得到 %d", wantMax, pc.MaxConns)
	}
	if pc.MinConns != 0 {
		t.Errorf("零值 MinConns 应为 pgx 默认 0，得到 %d", pc.MinConns)
	}
	if pc.MaxConnLifetime != time.Hour || pc.MaxConnIdleTime != 30*time.Minute || pc.HealthCheckPeriod != time.Minute {
		t.Errorf("零值生命周期/健康检查应为 pgx 默认 1h/30m/1m，得到 %v/%v/%v",
			pc.MaxConnLifetime, pc.MaxConnIdleTime, pc.HealthCheckPeriod)
	}
	if pc.PingTimeout != 0 {
		t.Errorf("零值 PingTimeout 应为 pgx 默认 0，得到 %v", pc.PingTimeout)
	}
}

// --- 测试夹具（仅测试内使用随机值，不写入明文密钥） ---

func mustUser(t *testing.T, s *Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ($1, $2, $3) RETURNING id`,
		"https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	return id
}

func mustNode(t *testing.T, s *Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO nodes (name) VALUES ($1) RETURNING id`,
		"node-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	return id
}

func mustProject(t *testing.T, s *Store, nodeID, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO projects (node_id, user_id, incus_name)
		VALUES ($1, $2, $3) RETURNING id`,
		nodeID, userID, "p-"+uuid.NewString()[:12]).Scan(&id)
	if err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	return id
}

func mustPool(t *testing.T, s *Store, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver)
		VALUES ($1, $2, 'zfs') RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建存储池: %v", err)
	}
	return id
}

func mustInstance(t *testing.T, s *Store, projectID, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config)
		VALUES ($1, $2, $3, '{}'::jsonb) RETURNING id`,
		projectID, nodeID, "inst-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return id
}

func mustGPU(t *testing.T, s *Store, nodeID uuid.UUID, exclusive bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO gpus (node_id, device_id, exclusive)
		VALUES ($1, $2, $3) RETURNING id`,
		nodeID, "GPU-"+uuid.NewString(), exclusive).Scan(&id)
	if err != nil {
		t.Fatalf("创建 GPU: %v", err)
	}
	return id
}

func enqueueParams(kind string, nodeID uuid.UUID, keys ...string) EnqueueJobParams {
	return EnqueueJobParams{
		Kind:         kind,
		NodeID:       &nodeID,
		ResourceKeys: keys,
	}
}
