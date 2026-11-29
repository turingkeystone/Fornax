package jobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// HTTP 层测试：认证 + CSRF + 受理/查询端点、错误码映射、幂等头。
// 假 OIDC discovery 沿用 cmd/controller 路由挂载测试模式（无真实 ZITADEL）。

type httpFixture struct {
	srv *httptest.Server
	st  *store.Store
	svc *Service
}

func newHTTPFixture(t *testing.T) *httpFixture {
	t.Helper()
	ctx := context.Background()
	st := newTestStore(t)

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
	if _, err := rand.Read(pat); err != nil {
		t.Fatal(err)
	}
	ah, err := auth.NewHandler(ctx, auth.Config{
		Issuer:      discovery.URL,
		ClientID:    "test-client",
		RedirectURL: "https://panel.example.test/api/auth/callback",
		ServicePAT:  "pat-" + base64.RawURLEncoding.EncodeToString(pat),
	}, st)
	if err != nil {
		t.Fatalf("auth.NewHandler: %v", err)
	}
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(st, engine)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(svc)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	ah.Register(mux)
	h.Register(mux, ah)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &httpFixture{srv: srv, st: st, svc: svc}
}

// session 为用户创建会话并返回 Cookie 令牌。
func (f *httpFixture) session(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := f.st.CreateSession(context.Background(), userID, sum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}

// do 发送请求。token 为空表示未认证；withOrigin 控制 CSRF Origin 头。
func (f *httpFixture) do(t *testing.T, method, path, token string, body []byte, withOrigin bool, idemKey string) *http.Response {
	t.Helper()
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequest(method, f.srv.URL+path, bytes.NewReader(body))
	} else {
		req, err = http.NewRequest(method, f.srv.URL+path, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	if withOrigin {
		req.Header.Set("Origin", "https://panel.example.test")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// completeJob 领取指定任务并经 fake 分发器确认成功（释放资源锁，供后续提交）。
func (f *httpFixture) completeJob(t *testing.T, jobID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	jobs, err := f.st.ClaimJobs(ctx, "w-test", 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var target *store.Job
	for _, j := range jobs {
		if j.ID == jobID {
			target = j
		} else if err := f.st.ReleaseJobClaim(ctx, j.ID, "w-test"); err != nil {
			t.Fatal(err)
		}
	}
	if target == nil {
		t.Fatalf("未领取到任务 %s", jobID)
	}
	w := newTestWorker(t, f.svc, &fakeDispatcher{})
	w.processJob(ctx, target)
	if _, err := f.svc.ConfirmReceipt(ctx, confirmParams(target, store.JobSucceeded)); err != nil {
		t.Fatal(err)
	}
}

func jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeResp(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
	return out
}

func assertHTTPError(t *testing.T, resp *http.Response, status int, code string) map[string]any {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("期望 HTTP %d，得到 %d", status, resp.StatusCode)
	}
	body := decodeResp(t, resp)
	e, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("响应缺少 error 对象: %v", body)
	}
	if e["code"] != code {
		t.Fatalf("期望错误码 %s，得到 %v", code, e["code"])
	}
	return e
}

func createBody(f createFixture) map[string]any {
	return map[string]any{
		"project_id": f.project.String(),
		"name":       "inst-" + uuid.NewString()[:8],
		"image": map[string]any{
			"source_id": f.source.String(), "fingerprint": "fp-test", "architecture": "x86_64",
		},
		"root_disk": map[string]any{"size_bytes": 10737418240},
	}
}

func TestHTTPAuthAndCSRF(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	user := mustUser(t, st)
	token := f.session(t, user)

	// 未认证 401。
	resp := f.do(t, "POST", "/api/instances", "", jsonBody(t, map[string]any{}), true, "")
	assertHTTPError(t, resp, http.StatusUnauthorized, "unauthenticated")
	resp = f.do(t, "GET", "/api/jobs", "", nil, false, "")
	assertHTTPError(t, resp, http.StatusUnauthorized, "unauthenticated")
	resp = f.do(t, "GET", "/api/jobs/"+uuid.NewString(), "", nil, false, "")
	assertHTTPError(t, resp, http.StatusUnauthorized, "unauthenticated")

	// CSRF：非安全方法缺 Origin → 403。
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, map[string]any{}), false, "")
	assertHTTPError(t, resp, http.StatusForbidden, "csrf_origin_mismatch")
	// GET 不受 CSRF 限制。
	resp = f.do(t, "GET", "/api/jobs", token, nil, false, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/jobs 应 200，得到 %d", resp.StatusCode)
	}
}

func TestHTTPCreateAndIdempotency(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	fx := newCreateFixture(t, st)
	token := f.session(t, fx.user)
	body := jsonBody(t, createBody(fx))

	resp := f.do(t, "POST", "/api/instances", token, body, true, "idem-1")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("首次提交应 202，得到 %d", resp.StatusCode)
	}
	out := decodeResp(t, resp)
	job := out["job"].(map[string]any)
	if out["replayed"] != false || job["status"] != "queued" || job["kind"] != KindInstanceCreate {
		t.Fatalf("任务响应非法: %v", out)
	}
	firstID := job["id"]

	// 同键重放 → 200 原任务。
	resp = f.do(t, "POST", "/api/instances", token, body, true, "idem-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("重放应 200，得到 %d", resp.StatusCode)
	}
	out = decodeResp(t, resp)
	if out["replayed"] != true || out["job"].(map[string]any)["id"] != firstID {
		t.Fatalf("重放应返回原任务: %v", out)
	}
	// 首个创建完成后（project:create 锁释放），不同键 → 新任务。
	firstUUID, err := uuid.Parse(firstID.(string))
	if err != nil {
		t.Fatal(err)
	}
	f.completeJob(t, firstUUID)
	body2 := jsonBody(t, createBody(fx))
	resp = f.do(t, "POST", "/api/instances", token, body2, true, "idem-2")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("新键应 202，得到 %d", resp.StatusCode)
	}
	out = decodeResp(t, resp)
	secondID, _ := uuid.Parse(out["job"].(map[string]any)["id"].(string))
	f.completeJob(t, secondID)
	// 无键 → 新任务。
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, createBody(fx)), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("无键应 202，得到 %d", resp.StatusCode)
	}
	// 非法键 → 400。
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, createBody(fx)), true, "bad key")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
}

func TestHTTPErrorMapping(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	fx := newCreateFixture(t, st)
	token := f.session(t, fx.user)

	// 请求体非法 400。
	resp := f.do(t, "POST", "/api/instances", token, []byte(`{bad json`), true, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, map[string]any{"unknown_field": 1}), true, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, map[string]any{"project_id": fx.project.String()}), true, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")

	// 无授权 403。
	other := mustUser(t, st)
	otherToken := f.session(t, other)
	resp = f.do(t, "POST", "/api/instances", otherToken, jsonBody(t, createBody(fx)), true, "")
	assertHTTPError(t, resp, http.StatusForbidden, "forbidden")

	// 节点不可用 409。
	setNodeField(t, st, fx.node, "connection_status", "offline")
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, createBody(fx)), true, "")
	e := assertHTTPError(t, resp, http.StatusConflict, "node_unavailable")
	if e["reason"] != "node_unavailable" {
		t.Fatalf("reason 非法: %v", e)
	}
	setNodeField(t, st, fx.node, "connection_status", "online")

	// 前置不满足 409（卷已关联）。
	vol := mustVolume(t, st, fx.project, fx.node, fx.pool)
	inst := mustInstance(t, st, fx.project, fx.node, "stopped")
	attachVolume(t, st, vol, inst)
	body := createBody(fx)
	body["volume_id"] = vol.String()
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, body), true, "")
	e = assertHTTPError(t, resp, http.StatusConflict, "precondition_failed")
	if e["reason"] != "volume_attached" {
		t.Fatalf("reason 非法: %v", e)
	}

	// 资源冲突 409 + conflict_keys（同实例两个操作）。
	grantInstance(t, st, fx.user, inst, store.PermissionPower)
	resp = f.do(t, "POST", "/api/instances/"+inst.String()+"/actions", token, jsonBody(t, map[string]any{"action": "start"}), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start 应 202，得到 %d", resp.StatusCode)
	}
	resp = f.do(t, "POST", "/api/instances/"+inst.String()+"/actions", token, jsonBody(t, map[string]any{"action": "start"}), true, "")
	e = assertHTTPError(t, resp, http.StatusConflict, "resource_conflict")
	keys, ok := e["conflict_keys"].([]any)
	if !ok || len(keys) == 0 {
		t.Fatalf("冲突应给出 conflict_keys: %v", e)
	}

	// 容器数上限 409。
	setInstanceLimit(t, st, fx.project, 1)
	resp = f.do(t, "POST", "/api/instances", token, jsonBody(t, createBody(fx)), true, "")
	assertHTTPError(t, resp, http.StatusConflict, "quota_exceeded")

	// 目标不存在 404。
	resp = f.do(t, "DELETE", "/api/instances/"+uuid.NewString(), token, nil, true, "")
	assertHTTPError(t, resp, http.StatusNotFound, "not_found")
	// 路径参数非法 400。
	resp = f.do(t, "DELETE", "/api/instances/not-a-uuid", token, nil, true, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
}

func TestHTTPActionAndResizeRoutes(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	token := f.session(t, user)

	inst := mustInstance(t, st, proj, node, "stopped")
	grantInstance(t, st, user, inst, store.PermissionPower)
	grantInstance(t, st, user, inst, store.PermissionResize)

	// start 202。
	resp := f.do(t, "POST", "/api/instances/"+inst.String()+"/actions", token, jsonBody(t, map[string]any{"action": "start"}), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start 应 202，得到 %d", resp.StatusCode)
	}
	// 未知动作 400。
	resp = f.do(t, "POST", "/api/instances/"+inst.String()+"/actions", token, jsonBody(t, map[string]any{"action": "fly"}), true, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")

	// rebuild：运行中拒绝（先确认 start 成功推进到 running）。
	job, _ := st.ListJobs(context.Background(), store.JobFilter{TargetID: &inst})
	if len(job) == 0 {
		t.Fatal("应有 start 任务")
	}
	w := newTestWorker(t, f.svc, &fakeDispatcher{})
	claimed := claimOne(t, st, "w-test", time.Minute)
	w.processJob(context.Background(), claimed)
	if _, err := f.svc.ConfirmReceipt(context.Background(), confirmParams(claimed, store.JobSucceeded)); err != nil {
		t.Fatal(err)
	}
	resp = f.do(t, "POST", "/api/instances/"+inst.String()+"/actions", token, jsonBody(t, map[string]any{"action": "rebuild"}), true, "")
	assertHTTPError(t, resp, http.StatusConflict, "precondition_failed")

	// CPU 在线调整 202。
	resp = f.do(t, "PATCH", "/api/instances/"+inst.String(), token, jsonBody(t, map[string]any{"cpu_limit": 4}), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("CPU 调整应 202，得到 %d", resp.StatusCode)
	}
	// 磁盘运行中拒绝 409。
	resp = f.do(t, "PATCH", "/api/instances/"+inst.String(), token, jsonBody(t, map[string]any{"root_disk_size_bytes": 21474836480}), true, "")
	assertHTTPError(t, resp, http.StatusConflict, "precondition_failed")
}

func TestHTTPVolumeAndGPURoutes(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	fx := newCreateFixture(t, st)
	token := f.session(t, fx.user)

	// 建卷 202。
	resp := f.do(t, "POST", "/api/volumes", token, jsonBody(t, map[string]any{
		"project_id": fx.project.String(), "name": "vol-" + uuid.NewString()[:8],
		"pool_id": fx.pool.String(), "size_bytes": 1073741824,
	}), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("建卷应 202，得到 %d", resp.StatusCode)
	}
	out := decodeResp(t, resp)
	volID := out["job"].(map[string]any)["target_id"].(string)
	volJobID, _ := uuid.Parse(out["job"].(map[string]any)["id"].(string))

	// 卷删除：状态 pending（未确认创建完成）→ 409。
	resp = f.do(t, "DELETE", "/api/volumes/"+volID, token, nil, true, "")
	assertHTTPError(t, resp, http.StatusConflict, "precondition_failed")

	// 确认创建完成后，卷调整 202（未关联）。
	f.completeJob(t, volJobID)
	resp = f.do(t, "PATCH", "/api/volumes/"+volID, token, jsonBody(t, map[string]any{"size_bytes": 2147483648}), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("卷调整应 202，得到 %d", resp.StatusCode)
	}

	// GPU 附加/移除。
	inst := mustInstance(t, st, fx.project, fx.node, "running")
	grantInstance(t, st, fx.user, inst, store.PermissionResize)
	g := mustGPU(t, st, fx.node, false)
	resp = f.do(t, "POST", "/api/instances/"+inst.String()+"/gpus", token, jsonBody(t, map[string]any{"gpu_id": g.String()}), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("GPU 附加应 202，得到 %d", resp.StatusCode)
	}
	// 移除未确认分配 → 409。
	resp = f.do(t, "DELETE", "/api/instances/"+inst.String()+"/gpus/"+g.String(), token, nil, true, "")
	assertHTTPError(t, resp, http.StatusConflict, "precondition_failed")
	// GPU 不存在 → 404。
	resp = f.do(t, "POST", "/api/instances/"+inst.String()+"/gpus", token, jsonBody(t, map[string]any{"gpu_id": uuid.NewString()}), true, "")
	assertHTTPError(t, resp, http.StatusNotFound, "not_found")
}

func TestHTTPJobQueryVisibility(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	fx := newCreateFixture(t, st)
	token := f.session(t, fx.user)

	// 提交一个任务。
	resp := f.do(t, "POST", "/api/instances", token, jsonBody(t, createBody(fx)), true, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("提交应 202，得到 %d", resp.StatusCode)
	}
	out := decodeResp(t, resp)
	jobID := out["job"].(map[string]any)["id"].(string)

	// 详情：本人可见，含 locks/receipts。
	resp = f.do(t, "GET", "/api/jobs/"+jobID, token, nil, false, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("详情应 200，得到 %d", resp.StatusCode)
	}
	out = decodeResp(t, resp)
	if out["job"].(map[string]any)["id"] != jobID {
		t.Fatal("详情任务标识不符")
	}
	if locks, ok := out["locks"].([]any); !ok || len(locks) == 0 {
		t.Fatalf("详情应含资源锁: %v", out)
	}
	if _, ok := out["receipts"].([]any); !ok {
		t.Fatal("详情应含回执数组")
	}

	// 他人不可见 → 403。
	other := mustUser(t, st)
	otherToken := f.session(t, other)
	resp = f.do(t, "GET", "/api/jobs/"+jobID, otherToken, nil, false, "")
	assertHTTPError(t, resp, http.StatusForbidden, "forbidden")
	// 他人列表不含该任务。
	resp = f.do(t, "GET", "/api/jobs", otherToken, nil, false, "")
	out = decodeResp(t, resp)
	if jobs := out["jobs"].([]any); len(jobs) != 0 {
		t.Fatalf("他人列表应为空，得到 %d", len(jobs))
	}

	// Project view 用户可见项目内实例任务（只读可见性）。
	viewer := mustUser(t, st)
	grantProject(t, st, viewer, fx.project, store.PermissionView)
	viewerToken := f.session(t, viewer)
	resp = f.do(t, "GET", "/api/jobs/"+jobID, viewerToken, nil, false, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Project view 用户应可见，得到 %d", resp.StatusCode)
	}
	resp = f.do(t, "GET", "/api/jobs", viewerToken, nil, false, "")
	out = decodeResp(t, resp)
	if jobs := out["jobs"].([]any); len(jobs) != 1 {
		t.Fatalf("Project view 列表应含 1 任务，得到 %d", len(jobs))
	}

	// 管理员全量可见。
	admin := mustUser(t, st)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	adminToken := f.session(t, admin)
	resp = f.do(t, "GET", "/api/jobs/"+jobID, adminToken, nil, false, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("管理员应可见，得到 %d", resp.StatusCode)
	}

	// 列表过滤与非法参数。
	resp = f.do(t, "GET", "/api/jobs?status=queued&limit=10", token, nil, false, "")
	out = decodeResp(t, resp)
	if jobs := out["jobs"].([]any); len(jobs) != 1 {
		t.Fatalf("status 过滤应含 1 任务，得到 %d", len(jobs))
	}
	resp = f.do(t, "GET", "/api/jobs?status=bogus", token, nil, false, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
	resp = f.do(t, "GET", "/api/jobs?limit=0", token, nil, false, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
	resp = f.do(t, "GET", "/api/jobs?node_id=bad", token, nil, false, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
	resp = f.do(t, "GET", "/api/jobs?target_kind=bogus", token, nil, false, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")
	resp = f.do(t, "GET", "/api/jobs?offset=-1", token, nil, false, "")
	assertHTTPError(t, resp, http.StatusBadRequest, "invalid_request")

	// 不存在的任务 404。
	resp = f.do(t, "GET", "/api/jobs/"+uuid.NewString(), adminToken, nil, false, "")
	assertHTTPError(t, resp, http.StatusNotFound, "not_found")
}

func TestHTTPDeleteInstanceRoute(t *testing.T) {
	f := newHTTPFixture(t)
	st := f.st
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "stopped")
	grantInstance(t, st, user, inst, store.PermissionInstanceDelete)
	token := f.session(t, user)

	resp := f.do(t, "DELETE", "/api/instances/"+inst.String(), token, nil, true, "del-1")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("删除应 202，得到 %d", resp.StatusCode)
	}
	out := decodeResp(t, resp)
	if out["job"].(map[string]any)["kind"] != KindInstanceDelete {
		t.Fatal("删除任务种类非法")
	}
	// 幂等重放。
	resp = f.do(t, "DELETE", "/api/instances/"+inst.String(), token, nil, true, "del-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("删除重放应 200，得到 %d", resp.StatusCode)
	}
	// 无删除授权 403。
	other := mustUser(t, st)
	otherToken := f.session(t, other)
	resp = f.do(t, "DELETE", "/api/instances/"+inst.String(), otherToken, nil, true, "")
	assertHTTPError(t, resp, http.StatusForbidden, "forbidden")
}
