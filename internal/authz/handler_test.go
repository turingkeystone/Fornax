package authz

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/store"
)

// --- HTTP 测试基建：假 OIDC discovery + 真实会话 ---

const testPublicOrigin = "https://panel.example.test"

// newFakeDiscovery 提供最小 OIDC discovery 文档（auth.NewHandler 启动时核验 issuer）。
// 本文件测试不走登录流程，会话直接经存储层建立。
func newFakeDiscovery(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"authorization_endpoint":                srv.URL + "/authorize",
			"token_endpoint":                        srv.URL + "/token",
			"jwks_uri":                              srv.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type httpFixture struct {
	engine *Engine
	store  *store.Store
	authH  *auth.Handler
	authzH *Handler
	mux    *http.ServeMux
}

func newHTTPFixture(t *testing.T) *httpFixture {
	t.Helper()
	st := newTestStore(t)
	e, err := NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	fake := newFakeDiscovery(t)
	pat := make([]byte, 16)
	if _, err := rand.Read(pat); err != nil {
		t.Fatal(err)
	}
	cfg := auth.Config{
		Issuer:      fake.URL,
		ClientID:    "test-client",
		RedirectURL: testPublicOrigin + "/api/auth/callback",
		ServicePAT:  "pat-" + base64.RawURLEncoding.EncodeToString(pat),
	}
	ah, err := auth.NewHandler(context.Background(), cfg, st)
	if err != nil {
		t.Fatalf("auth.NewHandler: %v", err)
	}
	h, err := NewHandler(e)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	ah.Register(mux)
	h.Register(mux, ah)
	return &httpFixture{engine: e, store: st, authH: ah, authzH: h, mux: mux}
}

// sessionCookie 为用户建立真实会话并返回会话 Cookie。
func (f *httpFixture) sessionCookie(t *testing.T, userID uuid.UUID) *http.Cookie {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := f.store.CreateSession(context.Background(), userID, sum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return &http.Cookie{Name: auth.DefaultCookieName, Value: token}
}

// do 发送请求；cookie 可为 nil；非安全方法自动携带匹配 Origin（除非 omitOrigin）。
func (f *httpFixture) do(t *testing.T, method, path, body string, cookie *http.Cookie, omitOrigin bool) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if !omitOrigin {
			req.Header.Set("Origin", testPublicOrigin)
		}
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析响应 JSON: %v（body=%s）", err, rec.Body.String())
	}
	return out
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	out := decodeJSON(t, rec)
	errObj, ok := out["error"].(map[string]any)
	if !ok {
		t.Fatalf("响应缺少 error 对象: %s", rec.Body.String())
	}
	code, _ := errObj["code"].(string)
	return code
}

func (f *httpFixture) adminUser(t *testing.T) uuid.UUID {
	t.Helper()
	admin := mustUser(t, f.store)
	mustGrant(t, f.store, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	return admin
}

// --- 认证/授权门控 ---

func TestGrantsEndpointAuthGating(t *testing.T) {
	f := newHTTPFixture(t)
	admin := f.adminUser(t)
	regular := mustUser(t, f.store)

	// 未认证 401（三个方法）。
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		rec := f.do(t, method, "/api/grants", "", nil, false)
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "unauthenticated" {
			t.Fatalf("%s 未认证应 401 unauthenticated，得到 %d %s", method, rec.Code, rec.Body.String())
		}
	}
	// 非管理员 403。
	cookie := f.sessionCookie(t, regular)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		rec := f.do(t, method, "/api/grants", "", cookie, false)
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "forbidden" {
			t.Fatalf("%s 非管理员应 403 forbidden，得到 %d %s", method, rec.Code, rec.Body.String())
		}
	}
	// 管理员 GET 200。
	rec := f.do(t, http.MethodGet, "/api/grants", "", f.sessionCookie(t, admin), false)
	if rec.Code != http.StatusOK {
		t.Fatalf("管理员 GET 应 200，得到 %d %s", rec.Code, rec.Body.String())
	}
}

func TestGrantsCSRF(t *testing.T) {
	f := newHTTPFixture(t)
	admin := f.adminUser(t)
	cookie := f.sessionCookie(t, admin)
	rec := f.do(t, http.MethodPost, "/api/grants", `{}`, cookie, true)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "csrf_origin_mismatch" {
		t.Fatalf("缺 Origin 应 403 csrf_origin_mismatch，得到 %d %s", rec.Code, rec.Body.String())
	}
}

// --- 授予/撤销/列出 ---

func TestGrantLifecycleHTTP(t *testing.T) {
	f := newHTTPFixture(t)
	admin := f.adminUser(t)
	cookie := f.sessionCookie(t, admin)
	user := mustUser(t, f.store)
	node := mustNode(t, f.store)
	project := mustProject(t, f.store, node, user)

	body := `{"user_id":"` + user.String() + `","scope":"project","target_id":"` + project.String() + `","permission":"view"}`
	rec := f.do(t, http.MethodPost, "/api/grants", body, cookie, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("授予应 200，得到 %d %s", rec.Code, rec.Body.String())
	}
	out := decodeJSON(t, rec)
	grants, _ := out["grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("应返回 1 条授权: %s", rec.Body.String())
	}
	first := grants[0].(map[string]any)
	if first["scope"] != "project" || first["permission"] != "view" || first["target_id"] != project.String() ||
		first["granted_by"] != admin.String() {
		t.Fatalf("授权字段不符: %v", first)
	}
	// 幂等：重复授予返回同一 ID。
	rec = f.do(t, http.MethodPost, "/api/grants", body, cookie, false)
	out = decodeJSON(t, rec)
	again := out["grants"].([]any)[0].(map[string]any)
	if again["id"] != first["id"] {
		t.Fatalf("重复授予应幂等: %v != %v", again["id"], first["id"])
	}

	// 列出（按用户过滤）。
	rec = f.do(t, http.MethodGet, "/api/grants?user_id="+user.String(), "", cookie, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("列出应 200，得到 %d", rec.Code)
	}
	out = decodeJSON(t, rec)
	if list, _ := out["grants"].([]any); len(list) != 1 {
		t.Fatalf("过滤后应 1 条: %s", rec.Body.String())
	}
	// 按作用域过滤。
	rec = f.do(t, http.MethodGet, "/api/grants?scope=project&target_id="+project.String(), "", cookie, false)
	out = decodeJSON(t, rec)
	if list, _ := out["grants"].([]any); len(list) != 1 {
		t.Fatalf("作用域+目标过滤应 1 条: %s", rec.Body.String())
	}

	// 授予后判定放行。
	assertDecision(t, f.engine, user, ActionProjectView, ProjectTarget(project), true, "")

	// 撤销 → 204，判定即时拒绝。
	rec = f.do(t, http.MethodDelete, "/api/grants?user_id="+user.String()+"&scope=project&target_id="+project.String()+"&permission=view", "", cookie, false)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("撤销应 204，得到 %d %s", rec.Code, rec.Body.String())
	}
	assertDecision(t, f.engine, user, ActionProjectView, ProjectTarget(project), false, DenyNoGrant)
	// 再撤销 → 404。
	rec = f.do(t, http.MethodDelete, "/api/grants?user_id="+user.String()+"&scope=project&target_id="+project.String()+"&permission=view", "", cookie, false)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "not_found" {
		t.Fatalf("重复撤销应 404 not_found，得到 %d %s", rec.Code, rec.Body.String())
	}
}

func TestGrantRoleHTTP(t *testing.T) {
	f := newHTTPFixture(t)
	admin := f.adminUser(t)
	cookie := f.sessionCookie(t, admin)
	user := mustUser(t, f.store)
	node := mustNode(t, f.store)
	project := mustProject(t, f.store, node, user)
	inst := mustInstance(t, f.store, project, node)

	body := `{"user_id":"` + user.String() + `","scope":"instance","target_id":"` + inst.String() + `","role":"operator"}`
	rec := f.do(t, http.MethodPost, "/api/grants", body, cookie, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("模板授予应 200，得到 %d %s", rec.Code, rec.Body.String())
	}
	out := decodeJSON(t, rec)
	grants, _ := out["grants"].([]any)
	if len(grants) != 3 {
		t.Fatalf("operator 模板应 3 条: %s", rec.Body.String())
	}
	assertDecision(t, f.engine, user, ActionInstanceSSH, InstanceTarget(inst), true, "")
	assertDecision(t, f.engine, user, ActionInstanceStart, InstanceTarget(inst), true, "")
	assertDecision(t, f.engine, user, ActionInstanceResize, InstanceTarget(inst), false, DenyNoGrant)

	// 模板仅实例作用域：project 目标 → 400。
	body = `{"user_id":"` + user.String() + `","scope":"project","target_id":"` + project.String() + `","role":"viewer"}`
	rec = f.do(t, http.MethodPost, "/api/grants", body, cookie, false)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("project 作用域模板应 400，得到 %d %s", rec.Code, rec.Body.String())
	}
	// 未知模板 → 400。
	body = `{"user_id":"` + user.String() + `","scope":"instance","target_id":"` + inst.String() + `","role":"superadmin"}`
	rec = f.do(t, http.MethodPost, "/api/grants", body, cookie, false)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_request" {
		t.Fatalf("未知模板应 400，得到 %d %s", rec.Code, rec.Body.String())
	}
	// role 与 permission 同时携带 → 400。
	body = `{"user_id":"` + user.String() + `","scope":"instance","target_id":"` + inst.String() + `","role":"viewer","permission":"ssh"}`
	rec = f.do(t, http.MethodPost, "/api/grants", body, cookie, false)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("role+permission 应 400，得到 %d", rec.Code)
	}
}

func TestGrantErrorsHTTP(t *testing.T) {
	f := newHTTPFixture(t)
	admin := f.adminUser(t)
	cookie := f.sessionCookie(t, admin)
	user := mustUser(t, f.store)
	node := mustNode(t, f.store)
	project := mustProject(t, f.store, node, user)
	missing := uuid.New().String()

	cases := []struct {
		name string
		body string
		want int
	}{
		{"目标不存在", `{"user_id":"` + user.String() + `","scope":"project","target_id":"` + missing + `","permission":"view"}`, http.StatusNotFound},
		{"实例不存在", `{"user_id":"` + user.String() + `","scope":"instance","target_id":"` + missing + `","permission":"ssh"}`, http.StatusNotFound},
		{"用户不存在", `{"user_id":"` + missing + `","scope":"project","target_id":"` + project.String() + `","permission":"view"}`, http.StatusNotFound},
		{"作用域权限不符", `{"user_id":"` + user.String() + `","scope":"project","target_id":"` + project.String() + `","permission":"instance_delete"}`, http.StatusBadRequest},
		{"未知作用域", `{"user_id":"` + user.String() + `","scope":"bogus","target_id":"` + project.String() + `","permission":"view"}`, http.StatusBadRequest},
		{"平台带目标", `{"user_id":"` + user.String() + `","scope":"platform","target_id":"` + project.String() + `","permission":"platform_admin"}`, http.StatusBadRequest},
		{"project 缺目标", `{"user_id":"` + user.String() + `","scope":"project","permission":"view"}`, http.StatusBadRequest},
		{"缺权限", `{"user_id":"` + user.String() + `","scope":"project","target_id":"` + project.String() + `"}`, http.StatusBadRequest},
		{"坏 UUID", `{"user_id":"not-a-uuid","scope":"project","target_id":"` + project.String() + `","permission":"view"}`, http.StatusBadRequest},
		{"坏 JSON", `{`, http.StatusBadRequest},
		{"未知字段", `{"user_id":"` + user.String() + `","scope":"project","target_id":"` + project.String() + `","permission":"view","extra":1}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.do(t, http.MethodPost, "/api/grants", tc.body, cookie, false)
			if rec.Code != tc.want {
				t.Fatalf("期望 %d，得到 %d %s", tc.want, rec.Code, rec.Body.String())
			}
		})
	}

	// DELETE 参数缺失/非法 → 400。
	for _, q := range []string{
		"",
		"user_id=" + user.String(),
		"user_id=" + user.String() + "&scope=project&permission=view", // 缺 target
		"user_id=bad&scope=project&target_id=" + project.String() + "&permission=view",
		"user_id=" + user.String() + "&scope=project&target_id=bad&permission=view",
	} {
		rec := f.do(t, http.MethodDelete, "/api/grants?"+q, "", cookie, false)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("DELETE %q 应 400，得到 %d %s", q, rec.Code, rec.Body.String())
		}
	}
	// GET 过滤参数非法 → 400。
	for _, q := range []string{"user_id=bad", "scope=bogus", "target_id=bad"} {
		rec := f.do(t, http.MethodGet, "/api/grants?"+q, "", cookie, false)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %q 应 400，得到 %d", q, rec.Code)
		}
	}
}

// --- 有效权限查询 ---

func TestMyPermissionsHTTP(t *testing.T) {
	f := newHTTPFixture(t)
	user := mustUser(t, f.store)
	node := mustNode(t, f.store)
	project := mustProject(t, f.store, node, user)
	inst := mustInstance(t, f.store, project, node)
	// Project view（只读可见性）+ 实例级 ssh/instance_delete（迁移 00008）。
	mustGrant(t, f.store, user, store.ScopeProject, &project, store.PermissionView)
	mustGrant(t, f.store, user, store.ScopeInstance, &inst, store.PermissionSSH)
	mustGrant(t, f.store, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)

	// 未认证 401。
	rec := f.do(t, http.MethodGet, "/api/me/permissions", "", nil, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，得到 %d", rec.Code)
	}

	rec = f.do(t, http.MethodGet, "/api/me/permissions", "", f.sessionCookie(t, user), false)
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，得到 %d %s", rec.Code, rec.Body.String())
	}
	out := decodeJSON(t, rec)
	if out["platform_admin"] != false {
		t.Fatalf("platform_admin 应为 false: %v", out)
	}
	projects, _ := out["projects"].([]any)
	if len(projects) != 1 {
		t.Fatalf("projects 应 1 条: %s", rec.Body.String())
	}
	p0 := projects[0].(map[string]any)
	if p0["project_id"] != project.String() {
		t.Fatalf("project_id 不符: %v", p0)
	}
	if pp, _ := p0["permissions"].([]any); len(pp) != 1 || pp[0] != "view" {
		t.Fatalf("Project 权限应为 [view]: %v", p0["permissions"])
	}
	instances, _ := out["instances"].([]any)
	if len(instances) != 1 {
		t.Fatalf("instances 应 1 条: %s", rec.Body.String())
	}
	i0 := instances[0].(map[string]any)
	if i0["instance_id"] != inst.String() || i0["project_id"] != project.String() {
		t.Fatalf("实例摘要归属不符: %v", i0)
	}
	perms, _ := i0["permissions"].([]any)
	got := make(map[string]bool)
	for _, p := range perms {
		got[p.(string)] = true
	}
	// 实例授权 ssh+instance_delete，并入 Project view 派生的只读可见性。
	if !got["ssh"] || !got["instance_delete"] || !got["view"] || len(got) != 3 {
		t.Fatalf("实例有效权限应为 ssh+instance_delete+view: %v", perms)
	}

	// 管理员：platform_admin=true。
	admin := f.adminUser(t)
	rec = f.do(t, http.MethodGet, "/api/me/permissions", "", f.sessionCookie(t, admin), false)
	out = decodeJSON(t, rec)
	if out["platform_admin"] != true {
		t.Fatalf("管理员 platform_admin 应为 true: %v", out)
	}
}

// --- RequirePermission 中间件助手（后续业务路由用法） ---

func TestRequirePermissionMiddleware(t *testing.T) {
	f := newHTTPFixture(t)
	user := mustUser(t, f.store)
	node := mustNode(t, f.store)
	project := mustProject(t, f.store, node, user)
	inst := mustInstance(t, f.store, project, node)
	mustGrant(t, f.store, user, store.ScopeInstance, &inst, store.PermissionPower)

	// 模拟后续业务路由：从路径参数解析实例目标。
	resolve := func(r *http.Request) (Target, error) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			return Target{}, err
		}
		return InstanceTarget(id), nil
	}
	mux := http.NewServeMux()
	mux.Handle("POST /api/test/instances/{id}/start",
		f.authH.RequireSession(f.authH.CSRFProtect(
			f.authzH.RequirePermission(ActionInstanceStart, resolve)(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusAccepted)
				})))))

	cookie := f.sessionCookie(t, user)
	post := func(id string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/test/instances/"+id+"/start", nil)
		req.Header.Set("Origin", testPublicOrigin)
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 有授权 → 放行。
	if rec := post(inst.String(), cookie); rec.Code != http.StatusAccepted {
		t.Fatalf("有授权应放行 202，得到 %d %s", rec.Code, rec.Body.String())
	}
	// 未认证 401。
	if rec := post(inst.String(), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，得到 %d", rec.Code)
	}
	// 目标不存在 404。
	if rec := post(uuid.New().String(), cookie); rec.Code != http.StatusNotFound || errorCode(t, rec) != "not_found" {
		t.Fatalf("目标不存在应 404，得到 %d %s", rec.Code, rec.Body.String())
	}
	// 坏目标参数 400。
	if rec := post("not-a-uuid", cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("坏目标参数应 400，得到 %d", rec.Code)
	}
	// 无授权 403（另一实例）。
	other := mustInstance(t, f.store, project, node)
	if rec := post(other.String(), cookie); rec.Code != http.StatusForbidden || errorCode(t, rec) != "forbidden" {
		t.Fatalf("无授权应 403，得到 %d %s", rec.Code, rec.Body.String())
	}
	// 撤销即时生效。
	if err := f.store.DeleteGrant(context.Background(), user, store.ScopeInstance, &inst, store.PermissionPower); err != nil {
		t.Fatalf("撤销: %v", err)
	}
	if rec := post(inst.String(), cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("撤销后应 403，得到 %d", rec.Code)
	}

	// 作用域不符：动作与目标种类不匹配 → 400 invalid_target。
	mux.Handle("POST /api/test/mismatch",
		f.authH.RequireSession(f.authH.CSRFProtect(
			f.authzH.RequirePermission(ActionInstanceStart, func(_ *http.Request) (Target, error) {
				return ProjectTarget(project), nil
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
			})))))
	req := httptest.NewRequest(http.MethodPost, "/api/test/mismatch", nil)
	req.Header.Set("Origin", testPublicOrigin)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_target" {
		t.Fatalf("作用域不符应 400 invalid_target，得到 %d %s", rec.Code, rec.Body.String())
	}
}
