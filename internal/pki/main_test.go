package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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

// 与 internal/store、internal/jobs 测试一致：embedded-postgres 真实进程
// （非 root 用户态、无 Docker），V18 = PostgreSQL 18.3；生产 PG19 实机验证
// 在目标部署环境补做（沿用 F02 测试基建）。
// 测试主密钥/密钥一律随机生成于测试内，真实凭据不入仓库、不入日志。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f06-pki-pg")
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

// --- 测试夹具（密钥全部随机生成于测试内） ---

func randomMasterKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, MasterKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("生成主密钥: %v", err)
	}
	return key
}

func randomMasterKeyB64(t *testing.T) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(randomMasterKey(t))
}

func newEncryptor(t *testing.T) *Encryptor {
	t.Helper()
	enc, err := NewEncryptor(randomMasterKey(t))
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	return enc
}

// newTestCA 首装引导一个测试 CA。
func newTestCA(t *testing.T, st *store.Store, enc *Encryptor) *CA {
	t.Helper()
	ca, err := Bootstrap(context.Background(), st, enc)
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	return ca
}

// mustNode 创建启用节点。
func mustNode(t *testing.T, st *store.Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO nodes (name, state) VALUES ($1, 'enabled') RETURNING id`,
		"node-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	return id
}

func setNodeState(t *testing.T, st *store.Store, nodeID uuid.UUID, state string) {
	t.Helper()
	if _, err := st.Pool().Exec(context.Background(),
		"UPDATE nodes SET state = $2 WHERE id = $1", nodeID, state); err != nil {
		t.Fatalf("更新节点状态: %v", err)
	}
}

// newGatewayKey 生成测试用 Gateway ECDSA P-256 密钥。
func newGatewayKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成网关密钥: %v", err)
	}
	return key
}

func countRows(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("统计 %s: %v", table, err)
	}
	return n
}
