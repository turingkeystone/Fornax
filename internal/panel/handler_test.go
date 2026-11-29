package panel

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
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// F16-fix 面板资源读取 API 授权可见性矩阵（embedded-postgres 真实进程，非 root、
// 无 Docker，沿用 F02 测试基建；生产 PG19 实机验证待部署环境）。

var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f16fix-panel-pg")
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
	userA  uuid.UUID
	userB  uuid.UUID
	node   uuid.UUID
	projA  uuid.UUID
	projB  uuid.UUID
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
	f.userA = f.mustUser(t)
	f.userB = f.mustUser(t)
	grant(t, st, f.admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	f.node = f.mustNode(t)
	f.projA = f.mustProject(t, f.userA)
	f.projB = f.mustProject(t, f.userB)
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

func (f *fixture) mustInstance(t *testing.T, proj uuid.UUID, state string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, '{"image":{"source_id":"`+uuid.NewString()+`","fingerprint":"abc","architecture":"x86_64"}}'::jsonb, $4)
		RETURNING id`, proj, f.node, "inst-"+uuid.NewString()[:8], state).Scan(&id); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return id
}

func (f *fixture) mustVolume(t *testing.T, proj uuid.UUID, state string) uuid.UUID {
	t.Helper()
	pool := f.mustPool(t)
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state, linux_account, linux_uid, linux_gid)
		VALUES ($1, $2, $3, $4, 10737418240, $5, 'alice', 10000, 10000) RETURNING id`,
		proj, f.node, pool, "vol-"+uuid.NewString()[:8], state).Scan(&id); err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	return id
}

func (f *fixture) mustPool(t *testing.T) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver) VALUES ($1, $2, 'zfs') RETURNING id`,
		f.node, "pool-"+uuid.NewString()[:8]).Scan(&id); err != nil {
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
	// 管理员开通受管 Project 端点转任务受理（审计直写库供断言）。
	jobsSvc, err := jobs.NewService(f.st, f.engine)
	if err != nil {
		t.Fatalf("jobs.NewService: %v", err)
	}
	jobsSvc.SetAuditRecorder(f.st)
	svc.SetJobsService(jobsSvc)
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

func panelDo(t *testing.T, srv *httptest.Server, method, path, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://panel.example.test")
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

func decodeIDs(t *testing.T, resp *http.Response, key string) []string {
	t.Helper()
	var body map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解码响应: %v", err)
	}
	var items []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body[key], &items); err != nil {
		t.Fatalf("解码 %s: %v", key, err)
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	return ids
}

func contains(ids []string, id string) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// TestProjectVisibility 验证 Project 列表/详情的跨用户隔离与属主/授权可见性。
func TestProjectVisibility(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	ctx := context.Background()
	// userA 持 projA view；userB 持 projB view。
	grant(t, f.st, f.userA, store.ScopeProject, &f.projA, store.PermissionView)
	grant(t, f.st, f.userB, store.ScopeProject, &f.projB, store.PermissionView)
	// userC 仅持 projA instance_create（无 view）→ 仍可见（向导选择）。
	userC := f.mustUser(t)
	grant(t, f.st, userC, store.ScopeProject, &f.projA, store.PermissionInstanceCreate)

	tokenA := f.sessionFor(t, f.userA)
	tokenB := f.sessionFor(t, f.userB)
	tokenC := f.sessionFor(t, userC)
	tokenAdmin := f.sessionFor(t, f.admin)

	// 列表隔离。
	resp := panelDo(t, srv, "GET", "/api/projects", tokenA)
	if resp.StatusCode != 200 {
		t.Fatalf("userA 列表应 200: %d", resp.StatusCode)
	}
	ids := decodeIDs(t, resp, "projects")
	if !contains(ids, f.projA.String()) || contains(ids, f.projB.String()) {
		t.Fatalf("userA 应仅见 projA: %v", ids)
	}
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/projects", tokenB), "projects")
	if !contains(ids, f.projB.String()) || contains(ids, f.projA.String()) {
		t.Fatalf("userB 应仅见 projB: %v", ids)
	}
	// 属主无授权仍可见本人 Project（userB 是 projB 属主，即便无 view）。
	userD := f.mustUser(t)
	projD := f.mustProject(t, userD)
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/projects", f.sessionFor(t, userD)), "projects")
	if !contains(ids, projD.String()) {
		t.Fatalf("属主应可见本人 Project: %v", ids)
	}
	// 仅 instance_create 授权可见。
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/projects", tokenC), "projects")
	if !contains(ids, f.projA.String()) {
		t.Fatalf("持 instance_create 应可见 projA: %v", ids)
	}
	// admin 全量。
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/projects", tokenAdmin), "projects")
	if !contains(ids, f.projA.String()) || !contains(ids, f.projB.String()) {
		t.Fatalf("admin 应见全部: %v", ids)
	}
	// 详情：userA 见 projA，拒 projB；admin 见 projB；不存在 404。
	if resp := panelDo(t, srv, "GET", "/api/projects/"+f.projA.String(), tokenA); resp.StatusCode != 200 {
		t.Fatalf("userA 详情 projA 应 200: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/projects/"+f.projB.String(), tokenA); resp.StatusCode != 403 {
		t.Fatalf("userA 详情 projB 应 403: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/projects/"+f.projB.String(), tokenAdmin); resp.StatusCode != 200 {
		t.Fatalf("admin 详情 projB 应 200: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/projects/"+uuid.NewString(), tokenAdmin); resp.StatusCode != 404 {
		t.Fatalf("不存在 Project 应 404: %d", resp.StatusCode)
	}
	_ = ctx
}

// TestInstanceVisibility 验证实例列表/详情可见性（Project view 派生 + 实例级 view + 已删除排除）。
func TestInstanceVisibility(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	grant(t, f.st, f.userA, store.ScopeProject, &f.projA, store.PermissionView)
	grant(t, f.st, f.userB, store.ScopeProject, &f.projB, store.PermissionView)
	instA1 := f.mustInstance(t, f.projA, "running")
	instA2 := f.mustInstance(t, f.projA, "stopped")
	instB1 := f.mustInstance(t, f.projB, "running")
	instDeleted := f.mustInstance(t, f.projA, "deleted")
	// userB 另持 instA1 实例级 view（跨 Project 单实例可见）。
	grant(t, f.st, f.userB, store.ScopeInstance, &instA1, store.PermissionView)
	// GPU 分配并入 instA1。
	gpu := f.mustGPU(t)
	if _, err := f.st.CreateGPUAssignment(context.Background(), gpu, instA1); err != nil {
		t.Fatalf("分配 GPU: %v", err)
	}

	tokenA := f.sessionFor(t, f.userA)
	tokenB := f.sessionFor(t, f.userB)
	tokenAdmin := f.sessionFor(t, f.admin)

	// userA 见 projA 未删除实例，不见 projB 与已删除。
	ids := decodeIDs(t, panelDo(t, srv, "GET", "/api/instances", tokenA), "instances")
	if !contains(ids, instA1.String()) || !contains(ids, instA2.String()) {
		t.Fatalf("userA 应见 projA 实例: %v", ids)
	}
	if contains(ids, instB1.String()) || contains(ids, instDeleted.String()) {
		t.Fatalf("userA 不应见 projB/已删除: %v", ids)
	}
	// userB 见 instB1（Project view）+ instA1（实例级 view），不见 instA2。
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/instances", tokenB), "instances")
	if !contains(ids, instB1.String()) || !contains(ids, instA1.String()) || contains(ids, instA2.String()) {
		t.Fatalf("userB 可见集合不符: %v", ids)
	}
	// admin 全量（含已删除）。
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/instances", tokenAdmin), "instances")
	if !contains(ids, instDeleted.String()) || !contains(ids, instB1.String()) {
		t.Fatalf("admin 应见全部含已删除: %v", ids)
	}
	// 详情：userA 见 instA1（含 gpus），拒 instB1；userB 见 instA1（实例级 view）。
	resp := panelDo(t, srv, "GET", "/api/instances/"+instA1.String(), tokenA)
	if resp.StatusCode != 200 {
		t.Fatalf("userA 详情 instA1 应 200: %d", resp.StatusCode)
	}
	var detail struct {
		Instance instanceJSON `json:"instance"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("解码详情: %v", err)
	}
	if len(detail.Instance.GPUs) != 1 || detail.Instance.GPUs[0].GPUID != gpu.String() {
		t.Fatalf("实例 GPU 分配应并入: %+v", detail.Instance.GPUs)
	}
	if detail.Instance.GPUs[0].DeviceID == "" || detail.Instance.GPUs[0].PCIAddress == nil {
		t.Fatalf("GPU 分配应含稳定标识/PCI: %+v", detail.Instance.GPUs[0])
	}
	if resp := panelDo(t, srv, "GET", "/api/instances/"+instB1.String(), tokenA); resp.StatusCode != 403 {
		t.Fatalf("userA 详情 instB1 应 403: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/instances/"+instA1.String(), tokenB); resp.StatusCode != 200 {
		t.Fatalf("userB 详情 instA1（实例级 view）应 200: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/instances/"+uuid.NewString(), tokenAdmin); resp.StatusCode != 404 {
		t.Fatalf("不存在实例应 404: %d", resp.StatusCode)
	}
	// 过滤参数：project_id。
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/instances?project_id="+f.projB.String(), tokenAdmin), "instances")
	if len(ids) != 1 || ids[0] != instB1.String() {
		t.Fatalf("project_id 过滤不符: %v", ids)
	}
	// 非法 limit 400。
	if resp := panelDo(t, srv, "GET", "/api/instances?limit=999", tokenAdmin); resp.StatusCode != 400 {
		t.Fatalf("非法 limit 应 400: %d", resp.StatusCode)
	}
}

// TestVolumeVisibility 验证卷列表/详情可见性（归属 Project view）与账户字段。
func TestVolumeVisibility(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	grant(t, f.st, f.userA, store.ScopeProject, &f.projA, store.PermissionView)
	grant(t, f.st, f.userB, store.ScopeProject, &f.projB, store.PermissionView)
	volA := f.mustVolume(t, f.projA, "available")
	volB := f.mustVolume(t, f.projB, "available")
	volDeleted := f.mustVolume(t, f.projA, "deleted")

	tokenA := f.sessionFor(t, f.userA)
	tokenAdmin := f.sessionFor(t, f.admin)

	ids := decodeIDs(t, panelDo(t, srv, "GET", "/api/volumes", tokenA), "volumes")
	if !contains(ids, volA.String()) || contains(ids, volB.String()) || contains(ids, volDeleted.String()) {
		t.Fatalf("userA 卷可见集合不符: %v", ids)
	}
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/volumes", tokenAdmin), "volumes")
	if !contains(ids, volB.String()) || !contains(ids, volDeleted.String()) {
		t.Fatalf("admin 应见全部卷: %v", ids)
	}
	// 详情含 Linux 账户。
	resp := panelDo(t, srv, "GET", "/api/volumes/"+volA.String(), tokenA)
	if resp.StatusCode != 200 {
		t.Fatalf("userA 卷详情应 200: %d", resp.StatusCode)
	}
	var detail struct {
		Volume volumeJSON `json:"volume"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("解码卷详情: %v", err)
	}
	if detail.Volume.LinuxAccount == nil || *detail.Volume.LinuxAccount != "alice" || detail.Volume.LinuxUID == nil {
		t.Fatalf("卷详情应含 Linux 账户/UID: %+v", detail.Volume)
	}
	if resp := panelDo(t, srv, "GET", "/api/volumes/"+volB.String(), tokenA); resp.StatusCode != 403 {
		t.Fatalf("userA 卷详情 volB 应 403: %d", resp.StatusCode)
	}
	// state 过滤。
	ids = decodeIDs(t, panelDo(t, srv, "GET", "/api/volumes?state=deleted", tokenAdmin), "volumes")
	if len(ids) != 1 || ids[0] != volDeleted.String() {
		t.Fatalf("state 过滤不符: %v", ids)
	}
}

// TestUsersEndpoint 验证用户目录仅 platform_admin。
func TestUsersEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	if resp := panelDo(t, srv, "GET", "/api/users", ""); resp.StatusCode != 401 {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", "/api/users", f.sessionFor(t, f.userA)); resp.StatusCode != 403 {
		t.Fatalf("非管理员应 403: %d", resp.StatusCode)
	}
	resp := panelDo(t, srv, "GET", "/api/users", f.sessionFor(t, f.admin))
	if resp.StatusCode != 200 {
		t.Fatalf("管理员应 200: %d", resp.StatusCode)
	}
	var body struct {
		Users []userJSON `json:"users"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解码用户: %v", err)
	}
	if len(body.Users) < 3 {
		t.Fatalf("用户目录应含全部用户: %d", len(body.Users))
	}
	for _, u := range body.Users {
		if u.ID == "" || u.Username == "" {
			t.Fatalf("用户最小字段缺失: %+v", u)
		}
	}
}

// TestUnauthenticated 验证全部读取端点未认证 401。
func TestUnauthenticated(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	for _, path := range []string{"/api/projects", "/api/instances", "/api/volumes", "/api/users",
		"/api/projects/" + uuid.NewString(), "/api/instances/" + uuid.NewString(), "/api/volumes/" + uuid.NewString()} {
		if resp := panelDo(t, srv, "GET", path, ""); resp.StatusCode != 401 {
			t.Fatalf("%s 未认证应 401: %d", path, resp.StatusCode)
		}
	}
}
