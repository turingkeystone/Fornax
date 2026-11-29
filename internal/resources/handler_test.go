package resources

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

// F13 存储与资源目录管理员配置 API（embedded-postgres 真实进程，非 root、
// 无 Docker，沿用 F02 测试基建；生产 PG19 实机验证待部署环境）。

var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f13-resources-pg")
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
	f := &fixture{st: st, engine: engine}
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

func (f *fixture) mustPool(t *testing.T, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver) VALUES ($1, $2, 'zfs') RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&id); err != nil {
		t.Fatalf("创建池: %v", err)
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

func (f *fixture) panelServer(t *testing.T) *httptest.Server {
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
	svc, err := NewService(f.st, f.engine)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h, err := NewHandler(svc)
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

func panelDo(t *testing.T, srv *httptest.Server, method, path, token, body string) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://panel.example.test")
	if body != "" {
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

func TestPoolEndpoints(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	adminToken := f.sessionFor(t, f.admin)
	pool := f.mustPool(t, f.node)

	// 非管理员拒绝。
	userToken := f.sessionFor(t, f.user)
	if resp := panelDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/pools", userToken, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员应 403: %d", resp.StatusCode)
	}
	// 未认证拒绝。
	if resp := panelDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/pools", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	// 管理员列出池。
	resp := panelDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/pools", adminToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("列出池应 200: %d", resp.StatusCode)
	}
	var list struct {
		Pools []poolJSON `json:"pools"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if len(list.Pools) != 1 || list.Pools[0].ID != pool.String() {
		t.Fatalf("池库存不符: %+v", list.Pools)
	}
	// 设默认根盘池。
	resp = panelDo(t, srv, "POST", "/api/nodes/"+f.node.String()+"/pools/"+pool.String()+"/default-root", adminToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("设默认根盘池应 200: %d", resp.StatusCode)
	}
	def, err := f.st.DefaultRootPoolByNode(context.Background(), f.node)
	if err != nil || def.ID != pool {
		t.Fatalf("默认根盘池应生效: %+v %v", def, err)
	}
	// 不存在节点 404。
	resp = panelDo(t, srv, "GET", "/api/nodes/"+uuid.NewString()+"/pools", adminToken, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点应 404: %d", resp.StatusCode)
	}
}

func TestGPUEndpoints(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	adminToken := f.sessionFor(t, f.admin)
	var gpuID uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO gpus (node_id, device_id) VALUES ($1, $2) RETURNING id`, f.node, "GPU-"+uuid.NewString()).Scan(&gpuID); err != nil {
		t.Fatalf("创建 GPU: %v", err)
	}
	// 列出 GPU。
	resp := panelDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/gpus", adminToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("列出 GPU 应 200: %d", resp.StatusCode)
	}
	// 设独占（无分配）成功。
	resp = panelDo(t, srv, "PATCH", "/api/gpus/"+gpuID.String(), adminToken, `{"exclusive":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("设独占应 200: %d", resp.StatusCode)
	}
	g, _ := f.st.GPUByID(context.Background(), gpuID)
	if !g.Exclusive {
		t.Fatal("独占应生效")
	}
	// 缺 exclusive 字段 400。
	resp = panelDo(t, srv, "PATCH", "/api/gpus/"+gpuID.String(), adminToken, `{}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("缺 exclusive 应 400: %d", resp.StatusCode)
	}
	// 不存在 GPU 404。
	resp = panelDo(t, srv, "PATCH", "/api/gpus/"+uuid.NewString(), adminToken, `{"exclusive":true}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在 GPU 应 404: %d", resp.StatusCode)
	}
}

func TestGPUExclusiveConflictEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	adminToken := f.sessionFor(t, f.admin)
	ctx := context.Background()
	var gpuID uuid.UUID
	_ = f.st.Pool().QueryRow(ctx, `INSERT INTO gpus (node_id, device_id) VALUES ($1, $2) RETURNING id`,
		f.node, "GPU-"+uuid.NewString()).Scan(&gpuID)
	user := f.mustUser(t)
	var proj uuid.UUID
	_ = f.st.Pool().QueryRow(ctx, `INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		f.node, user, "p-"+uuid.NewString()[:12]).Scan(&proj)
	mkInst := func() uuid.UUID {
		var id uuid.UUID
		_ = f.st.Pool().QueryRow(ctx, `INSERT INTO instances (project_id, node_id, name, desired_config) VALUES ($1,$2,$3,'{}'::jsonb) RETURNING id`,
			proj, f.node, "inst-"+uuid.NewString()[:8]).Scan(&id)
		return id
	}
	i1, i2 := mkInst(), mkInst()
	if _, err := f.st.CreateGPUAssignment(ctx, gpuID, i1); err != nil {
		t.Fatalf("分配 i1: %v", err)
	}
	if _, err := f.st.CreateGPUAssignment(ctx, gpuID, i2); err != nil {
		t.Fatalf("分配 i2: %v", err)
	}
	// 多分配置独占冲突 409。
	resp := panelDo(t, srv, "PATCH", "/api/gpus/"+gpuID.String(), adminToken, `{"exclusive":true}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("多分配置独占应 409: %d", resp.StatusCode)
	}
}

func TestProjectPoolEndpoints(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	adminToken := f.sessionFor(t, f.admin)
	ctx := context.Background()
	user := f.mustUser(t)
	var proj uuid.UUID
	_ = f.st.Pool().QueryRow(ctx, `INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		f.node, user, "p-"+uuid.NewString()[:12]).Scan(&proj)
	p1 := f.mustPool(t, f.node)
	p2 := f.mustPool(t, f.node)

	// 初始空清单。
	resp := panelDo(t, srv, "GET", "/api/projects/"+proj.String()+"/pools", adminToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("获准清单应 200: %d", resp.StatusCode)
	}
	var got struct {
		PoolIDs []string `json:"pool_ids"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&got)
	if len(got.PoolIDs) != 0 {
		t.Fatalf("初始应为空清单: %+v", got.PoolIDs)
	}
	// 配置 {p1, p2}。
	body := fmt.Sprintf(`{"pool_ids":[%q,%q]}`, p1, p2)
	resp = panelDo(t, srv, "PUT", "/api/projects/"+proj.String()+"/pools", adminToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("配置获准清单应 200: %d", resp.StatusCode)
	}
	grants, _ := f.st.ListProjectPoolGrants(ctx, proj)
	if len(grants) != 2 {
		t.Fatalf("获准清单应为 2 项: %+v", grants)
	}
	// 跨节点池拒绝。
	otherNode := f.mustNode(t)
	foreign := f.mustPool(t, otherNode)
	body = fmt.Sprintf(`{"pool_ids":[%q]}`, foreign)
	resp = panelDo(t, srv, "PUT", "/api/projects/"+proj.String()+"/pools", adminToken, body)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("跨节点池应 409: %d", resp.StatusCode)
	}
	// 清空。
	resp = panelDo(t, srv, "PUT", "/api/projects/"+proj.String()+"/pools", adminToken, `{"pool_ids":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("清空应 200: %d", resp.StatusCode)
	}
	grants, _ = f.st.ListProjectPoolGrants(ctx, proj)
	if len(grants) != 0 {
		t.Fatalf("清空后应为空: %+v", grants)
	}
	// 非管理员拒绝。
	userToken := f.sessionFor(t, f.user)
	resp = panelDo(t, srv, "PUT", "/api/projects/"+proj.String()+"/pools", userToken, `{"pool_ids":[]}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员应 403: %d", resp.StatusCode)
	}
}

// TestProjectPoolsUserSide 验证用户侧池目录读取按 Project 授权开放（F16-fix）：
// view 或 volume_manage 可读取生效允许池详情；无授权拒绝；PUT 仍 admin。
func TestProjectPoolsUserSide(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	ctx := context.Background()
	owner := f.mustUser(t)
	var proj uuid.UUID
	_ = f.st.Pool().QueryRow(ctx, `INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1,$2,$3) RETURNING id`,
		f.node, owner, "p-"+uuid.NewString()[:12]).Scan(&proj)
	p1 := f.mustPool(t, f.node)
	p2 := f.mustPool(t, f.node)

	viewer := f.mustUser(t)
	grant(t, f.st, viewer, store.ScopeProject, &proj, store.PermissionView)
	manager := f.mustUser(t)
	grant(t, f.st, manager, store.ScopeProject, &proj, store.PermissionVolumeManage)
	outsider := f.mustUser(t)

	readPools := func(token string) (int, []poolJSON, []string, bool) {
		resp := panelDo(t, srv, "GET", "/api/projects/"+proj.String()+"/pools", token, "")
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, nil, nil, false
		}
		var body struct {
			PoolIDs    []string   `json:"pool_ids"`
			Pools      []poolJSON `json:"pools"`
			Configured bool       `json:"configured"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body.Pools, body.PoolIDs, body.Configured
	}

	// 未配置：view 用户读取生效允许池 = 本节点全部池。
	status, pools, ids, configured := readPools(f.sessionFor(t, viewer))
	if status != 200 || configured || len(pools) != 2 || len(ids) != 0 {
		t.Fatalf("未配置 view 用户应见全部池: status=%d configured=%v pools=%d ids=%d", status, configured, len(pools), len(ids))
	}
	// volume_manage 用户同样可读取。
	if status, _, _, _ := readPools(f.sessionFor(t, manager)); status != 200 {
		t.Fatalf("volume_manage 用户应 200: %d", status)
	}
	// 无授权拒绝；未认证 401。
	if resp := panelDo(t, srv, "GET", "/api/projects/"+proj.String()+"/pools", f.sessionFor(t, outsider), ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("无授权应 403: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/projects/"+proj.String()+"/pools", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	// 配置获准 {p1}：生效允许池仅 p1，pool_ids={p1}，configured=true。
	if err := f.st.SetProjectPoolGrants(ctx, proj, []uuid.UUID{p1}); err != nil {
		t.Fatalf("配置获准池: %v", err)
	}
	status, pools, ids, configured = readPools(f.sessionFor(t, viewer))
	if status != 200 || !configured || len(pools) != 1 || pools[0].ID != p1.String() || len(ids) != 1 || ids[0] != p1.String() {
		t.Fatalf("配置后应仅见获准池 p1: status=%d configured=%v pools=%+v ids=%v", status, configured, pools, ids)
	}
	// 池详情含驱动/容量字段。
	if pools[0].Driver != "zfs" || pools[0].NodeID != f.node.String() {
		t.Fatalf("池详情字段缺失: %+v", pools[0])
	}
	_ = p2
	// admin 仍可读。
	if status, _, _, _ := readPools(f.sessionFor(t, f.admin)); status != 200 {
		t.Fatalf("admin 应 200: %d", status)
	}
	// 不存在 Project 404。
	if resp := panelDo(t, srv, "GET", "/api/projects/"+uuid.NewString()+"/pools", f.sessionFor(t, f.admin), ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在 Project 应 404: %d", resp.StatusCode)
	}
}
