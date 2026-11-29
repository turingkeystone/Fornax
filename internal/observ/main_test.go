package observ

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// F18 可观测性与审计测试基建：embedded-postgres 真实进程（非 root 用户态、无 Docker），
// V18 = PostgreSQL 18.3；生产 PG19 实机验证待部署环境。测试凭据随机生成于测试内，不入仓库。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f18-observ-pg")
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
	rootCfg, _ := pgx.ParseConfig(testPGDSN)
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable", rootCfg.Port, dbName)
	t.Cleanup(func() {
		defer root.Close(context.Background())
		_, _ = root.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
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

type fixture struct {
	st     *store.Store
	engine *authz.Engine
	alerts *AlertService
	metric *MetricsService
	admin  uuid.UUID
	user   uuid.UUID
	node   uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st := newTestStore(t)
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	alerts, err := NewAlertService(st)
	if err != nil {
		t.Fatalf("NewAlertService: %v", err)
	}
	metric, err := NewMetricsService(st, engine)
	if err != nil {
		t.Fatalf("NewMetricsService: %v", err)
	}
	f := &fixture{st: st, engine: engine, alerts: alerts, metric: metric}
	f.admin = f.mustUser(t)
	f.user = f.mustUser(t)
	grant(t, st, f.admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	f.node = f.mustNode(t)
	return f
}

func (f *fixture) mustUser(t *testing.T) uuid.UUID {
	t.Helper()
	u, err := f.st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	return u.ID
}

func (f *fixture) mustNode(t *testing.T) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO nodes (name) VALUES ($1) RETURNING id`, "node-"+uuid.NewString()[:8]).Scan(&id); err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	return id
}

func (f *fixture) mustProject(t *testing.T, owner uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		f.node, owner, "p-"+uuid.NewString()[:12]).Scan(&id); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	return id
}

func (f *fixture) mustInstance(t *testing.T, proj uuid.UUID, desired string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, $4::jsonb, 'running') RETURNING id`,
		proj, f.node, "inst-"+uuid.NewString()[:8], desired).Scan(&id); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return id
}

func (f *fixture) mustPool(t *testing.T, total, used int64) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver, total_bytes, used_bytes, available_bytes, observed_at)
		VALUES ($1, $2, 'zfs', $3, $4, $5, now()) RETURNING id`,
		f.node, "pool-"+uuid.NewString()[:8], total, used, total-used).Scan(&id); err != nil {
		t.Fatalf("创建池: %v", err)
	}
	return id
}

func (f *fixture) mustGPU(t *testing.T) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO gpus (node_id, device_id, pci_address) VALUES ($1, $2, '0000:00:02.0') RETURNING id`,
		f.node, "GPU-"+uuid.NewString()).Scan(&id); err != nil {
		t.Fatalf("创建 GPU: %v", err)
	}
	return id
}

func grant(t *testing.T, st *store.Store, userID uuid.UUID, scope store.Scope, targetID *uuid.UUID, perm store.Permission) {
	t.Helper()
	admin := uuid.New()
	_, _ = st.Pool().Exec(context.Background(), `
		INSERT INTO users (id, zitadel_issuer, zitadel_subject, username) VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO NOTHING`, admin, "https://id.example.test", uuid.NewString(), "grantor-"+uuid.NewString()[:8])
	if _, err := st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: scope, TargetID: targetID, Permission: perm, GrantedBy: admin,
	}); err != nil {
		t.Fatalf("写入授权: %v", err)
	}
}

// insertSample 写入一条指标采样（payload 为 protojson 口径：uint64 字符串、double 数字）。
func (f *fixture) insertSample(t *testing.T, nodeID uuid.UUID, metricType string, payload string, sampledAt time.Time) {
	t.Helper()
	if err := f.st.InsertMetricsSamples(context.Background(), nodeID, []store.MetricsSample{
		{MetricType: metricType, Payload: json.RawMessage(payload), SampledAt: sampledAt},
	}); err != nil {
		t.Fatalf("写入采样: %v", err)
	}
}

func (f *fixture) observServer(t *testing.T) *httptest.Server {
	t.Helper()
	var discovery *httptest.Server
	dmux := http.NewServeMux()
	dmux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                discovery.URL,
			"authorization_endpoint":                discovery.URL + "/authorize",
			"token_endpoint":                        discovery.URL + "/token",
			"jwks_uri":                              discovery.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	discovery = httptest.NewServer(dmux)
	t.Cleanup(discovery.Close)
	pat := make([]byte, 16)
	_, _ = rand.Read(pat)
	ah, err := auth.NewHandler(context.Background(), auth.Config{
		Issuer: discovery.URL, ClientID: "test-client",
		RedirectURL: "https://panel.example.test/api/auth/callback",
		ServicePAT:  "pat-" + base64.RawURLEncoding.EncodeToString(pat),
	}, f.st)
	if err != nil {
		t.Fatalf("auth.NewHandler: %v", err)
	}
	zh, err := authz.NewHandler(f.engine)
	if err != nil {
		t.Fatalf("authz.NewHandler: %v", err)
	}
	h, err := NewHandler(f.st, f.metric, f.alerts)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.Register(mux, ah, zh)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) sessionFor(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := f.st.CreateSession(context.Background(), userID, sum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}

func observDo(t *testing.T, srv *httptest.Server, method, path, token string, body any) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://panel.example.test")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func countTable(t *testing.T, st *store.Store, table, where string, args ...any) int {
	t.Helper()
	var n int
	q := "SELECT count(*) FROM " + table
	if where != "" {
		q += " WHERE " + where
	}
	if err := st.Pool().QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("统计 %s: %v", table, err)
	}
	return n
}
