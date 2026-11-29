package authz

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/store"
)

// 与 internal/store、internal/auth 测试一致：embedded-postgres 真实进程
// （非 root 用户态，无 Docker），V18 = PostgreSQL 18.3；生产 PG19 实机验证
// 在目标部署环境补做（沿用 F02 测试基建）。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f04-authz-pg")
	if err != nil {
		fmt.Fprintln(os.Stderr, "创建临时目录失败:", err)
		os.Exit(1)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "获取空闲端口失败:", err)
		os.Exit(1)
	}
	port := uint32(l.Addr().(*net.TCPAddr).Port)
	l.Close()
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

// newTestStore 为测试创建独立数据库、运行全部迁移并返回 Store。
func newTestStore(t *testing.T) *store.Store {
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
	cfg, err := pgx.ParseConfig(testPGDSN)
	if err != nil {
		t.Fatalf("解析 DSN: %v", err)
	}
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable", cfg.Port, dbName)
	t.Cleanup(func() {
		defer root.Close(context.Background())
		if _, err := root.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)"); err != nil {
			t.Errorf("删除测试数据库 %s: %v", dbName, err)
		}
	})
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatalf("初始化 Store: %v", err)
	}
	t.Cleanup(st.Close)
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		t.Fatalf("运行迁移: %v", err)
	}
	return st
}

func newTestEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	st := newTestStore(t)
	e, err := NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e, st
}

// --- 测试夹具 ---

func mustUser(t *testing.T, s *store.Store) uuid.UUID {
	t.Helper()
	u, err := s.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	return u.ID
}

func mustNode(t *testing.T, s *store.Store) uuid.UUID {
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

func mustProject(t *testing.T, s *store.Store, nodeID, userID uuid.UUID) uuid.UUID {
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

func mustInstance(t *testing.T, s *store.Store, projectID, nodeID uuid.UUID) uuid.UUID {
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

func mustVolume(t *testing.T, s *store.Store, projectID, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var poolID uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver)
		VALUES ($1, $2, 'zfs') RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&poolID)
	if err != nil {
		t.Fatalf("创建存储池: %v", err)
	}
	var id uuid.UUID
	err = s.Pool().QueryRow(context.Background(), `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824) RETURNING id`,
		projectID, nodeID, poolID, "vol-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	return id
}

// mustGrant 直接经存储层写入授权（绕过管理接口的管理员校验，供判定测试布置前置）。
func mustGrant(t *testing.T, s *store.Store, userID uuid.UUID, scope store.Scope, targetID *uuid.UUID, perm store.Permission) {
	t.Helper()
	admin := mustUser(t, s)
	_, err := s.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: scope, TargetID: targetID, Permission: perm, GrantedBy: admin,
	})
	if err != nil {
		t.Fatalf("写入授权: %v", err)
	}
}

// assertDecision 断言判定结果。
func assertDecision(t *testing.T, e *Engine, userID uuid.UUID, action Action, target Target, wantAllow bool, wantReason DenyReason) {
	t.Helper()
	dec, err := e.Authorize(context.Background(), userID, action, target)
	if err != nil {
		t.Fatalf("Authorize(%s, %s): %v", userID, action, err)
	}
	if dec.Allowed != wantAllow {
		t.Fatalf("Authorize(%s, %s, %s): 期望 allowed=%v，得到 %+v", userID, action, target.Kind, wantAllow, dec)
	}
	if !wantAllow && dec.Reason != wantReason {
		t.Fatalf("Authorize(%s, %s): 期望拒绝原因 %s，得到 %s", userID, action, wantReason, dec.Reason)
	}
}
