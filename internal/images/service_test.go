package images

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 镜像目录服务缓存/错误语义与端点测试（embedded-postgres 真实进程，非 root、
// 无 Docker；假 simplestreams 源经 httptest，不依赖真实外部镜像源）。

var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f16fix-images-pg")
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

// countingSource 为带请求计数的假 simplestreams 源。
func countingSource(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /streams/v1/index.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeIndex("streams/v1/images.json")))
	})
	mux.HandleFunc("GET /streams/v1/images.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeProducts()))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func insertSource(t *testing.T, st *store.Store, name, remoteURL, protocol string, enabled bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO image_sources (name, remote_url, protocol, enabled) VALUES ($1,$2,$3,$4) RETURNING id`,
		name, remoteURL, protocol, enabled).Scan(&id); err != nil {
		t.Fatalf("登记镜像来源: %v", err)
	}
	return id
}

// TestCatalogCache 验证缓存命中（TTL 内不重复拉取）与过期刷新。
func TestCatalogCache(t *testing.T) {
	st := newTestStore(t)
	var hits atomic.Int64
	srv := countingSource(t, &hits)
	srcID := insertSource(t, st, "images-test", srv.URL, "simplestreams", true)

	s, err := NewService(Config{Store: st, TTL: time.Minute, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	if _, err := s.Catalog(ctx, srcID, ""); err != nil {
		t.Fatalf("首次 Catalog: %v", err)
	}
	first := hits.Load()
	if first == 0 {
		t.Fatal("首次应拉取来源")
	}
	if _, err := s.Catalog(ctx, srcID, "x86_64"); err != nil {
		t.Fatalf("二次 Catalog: %v", err)
	}
	if hits.Load() != first {
		t.Fatalf("TTL 内缓存命中不应重复拉取: %d → %d", first, hits.Load())
	}
	// 过期后刷新（TTL 极短）。
	s2, err := NewService(Config{Store: st, TTL: time.Millisecond, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := s2.Catalog(ctx, srcID, ""); err != nil {
		t.Fatalf("过期 Catalog: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	before := hits.Load()
	if _, err := s2.Catalog(ctx, srcID, ""); err != nil {
		t.Fatalf("过期后 Catalog: %v", err)
	}
	if hits.Load() <= before {
		t.Fatal("缓存过期应重新拉取")
	}
}

// TestCatalogErrors 验证来源不存在/未启用/协议不支持/拉取失败的错误语义。
func TestCatalogErrors(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	var hits atomic.Int64
	srv := countingSource(t, &hits)
	s, err := NewService(Config{Store: st, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	// 不存在。
	if _, err := s.Catalog(ctx, uuid.New(), ""); err == nil || jobs.Reason(err) != "image_source_not_found" {
		t.Fatalf("不存在来源应 image_source_not_found: %v", err)
	}
	// 未启用。
	disabled := insertSource(t, st, "disabled", srv.URL, "simplestreams", false)
	if _, err := s.Catalog(ctx, disabled, ""); err == nil || jobs.Reason(err) != "image_not_trusted" {
		t.Fatalf("未启用应 image_not_trusted: %v", err)
	}
	// 协议不支持。
	incusProto := insertSource(t, st, "incus-proto", srv.URL, "incus", true)
	if _, err := s.Catalog(ctx, incusProto, ""); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("incus 协议应 ErrUnsupportedProtocol: %v", err)
	}
	// 拉取失败（来源指向关闭的服务器）。
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(bad.Close)
	badSrc := insertSource(t, st, "bad", bad.URL, "simplestreams", true)
	if _, err := s.Catalog(ctx, badSrc, ""); !errors.Is(err, ErrUpstream) {
		t.Fatalf("拉取失败应 ErrUpstream: %v", err)
	}
}

// TestCatalogArchFilter 验证架构过滤。
func TestCatalogArchFilter(t *testing.T) {
	st := newTestStore(t)
	var hits atomic.Int64
	srv := countingSource(t, &hits)
	srcID := insertSource(t, st, "images-arch", srv.URL, "simplestreams", true)
	s, err := NewService(Config{Store: st, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	entries, err := s.Catalog(context.Background(), srcID, "aarch64")
	if err != nil {
		t.Fatalf("Catalog: %v", err)
	}
	if len(entries) != 1 || entries[0].Architecture != "aarch64" {
		t.Fatalf("架构过滤不符: %+v", entries)
	}
}

// TestImageEndpoints 验证端点认证与响应（来源列表 + 目录）。
func TestImageEndpoints(t *testing.T) {
	st := newTestStore(t)
	var hits atomic.Int64
	srv := countingSource(t, &hits)
	srcID := insertSource(t, st, "images-ep", srv.URL, "simplestreams", true)

	ah := newAuthHandler(t, st)
	s, err := NewService(Config{Store: st, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h, err := NewHandler(s)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.Register(mux, ah)
	panel := httptest.NewServer(mux)
	t.Cleanup(panel.Close)

	user, err := st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "img-user")
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	token := newSession(t, st, user.ID)

	do := func(path, tok string) *http.Response {
		req, _ := http.NewRequest("GET", panel.URL+path, nil)
		req.Header.Set("Origin", "https://panel.example.test")
		if tok != "" {
			req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: tok})
		}
		resp, err := panel.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	// 未认证 401。
	if resp := do("/api/image-sources", ""); resp.StatusCode != 401 {
		t.Fatalf("来源列表未认证应 401: %d", resp.StatusCode)
	}
	if resp := do("/api/images?source_id="+srcID.String(), ""); resp.StatusCode != 401 {
		t.Fatalf("目录未认证应 401: %d", resp.StatusCode)
	}
	// 来源列表（含默认 images: 与登记源）。
	resp := do("/api/image-sources", token)
	if resp.StatusCode != 200 {
		t.Fatalf("来源列表应 200: %d", resp.StatusCode)
	}
	var sources struct {
		Sources []imageSourceJSON `json:"sources"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sources)
	if len(sources.Sources) < 2 {
		t.Fatalf("应含默认来源与登记源: %d", len(sources.Sources))
	}
	// 目录 200。
	resp = do("/api/images?source_id="+srcID.String()+"&arch=x86_64", token)
	if resp.StatusCode != 200 {
		t.Fatalf("目录应 200: %d", resp.StatusCode)
	}
	var catalog struct {
		Images []Entry `json:"images"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&catalog)
	if len(catalog.Images) != 1 || catalog.Images[0].Architecture != "x86_64" {
		t.Fatalf("目录响应不符: %+v", catalog.Images)
	}
	// 缺 source_id 400；不存在来源 404。
	if resp := do("/api/images", token); resp.StatusCode != 400 {
		t.Fatalf("缺 source_id 应 400: %d", resp.StatusCode)
	}
	if resp := do("/api/images?source_id="+uuid.NewString(), token); resp.StatusCode != 404 {
		t.Fatalf("不存在来源应 404: %d", resp.StatusCode)
	}
}

// --- 测试助手 ---

func newAuthHandler(t *testing.T, st *store.Store) *auth.Handler {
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
	}, st)
	if err != nil {
		t.Fatalf("auth.NewHandler: %v", err)
	}
	return ah
}

func newSession(t *testing.T, st *store.Store, userID uuid.UUID) string {
	t.Helper()
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := st.CreateSession(context.Background(), userID, sum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}
