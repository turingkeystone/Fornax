package nodemgr

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
)

// panelServer 启动挂载 F09 路由的面板服务（假 OIDC discovery + 会话 + CSRF）。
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
	if _, err := rand.Read(pat); err != nil {
		t.Fatal(err)
	}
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
	nh, err := NewHandler(f.st, f.driftSvc)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	nh.Register(mux, ah, zh)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// sessionFor 为用户创建会话，返回 Cookie 令牌。
func (f *fixture) sessionFor(t *testing.T, userID uuid.UUID) string {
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

func decodeError(t *testing.T, resp *http.Response) (string, string) {
	t.Helper()
	var body struct {
		Error struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解析错误响应: %v", err)
	}
	return body.Error.Code, body.Error.Reason
}

func TestStatusEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	adminTok := f.sessionFor(t, admin)
	plain := f.mustUser(t)
	plainTok := f.sessionFor(t, plain)
	path := "/api/nodes/" + nodeID.String() + "/status"

	if resp := panelDo(t, srv, http.MethodGet, path, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, http.MethodGet, path, plainTok, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员应 403，得到 %d", resp.StatusCode)
	}
	resp := panelDo(t, srv, http.MethodGet, path, adminTok, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("管理员应 200，得到 %d", resp.StatusCode)
	}
	var body struct {
		Status struct {
			NodeID           string `json:"node_id"`
			MgmtState        string `json:"mgmt_state"`
			ReconcileStatus  string `json:"reconcile_status"`
			ConnectionStatus string `json:"connection_status"`
		} `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Status.NodeID != nodeID.String() || body.Status.MgmtState != MgmtReady ||
		body.Status.ReconcileStatus != "ready" || body.Status.ConnectionStatus != "online" {
		t.Fatalf("状态视图不符: %+v", body.Status)
	}
	// 不存在节点 → 404。
	if resp := panelDo(t, srv, http.MethodGet, "/api/nodes/"+uuid.NewString()+"/status", adminTok, ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点应 404，得到 %d", resp.StatusCode)
	}
}

func TestDriftListEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	nodeID := f.mustNode(t)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	adminTok := f.sessionFor(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"a":1}`))
	path := "/api/nodes/" + nodeID.String() + "/drift"

	if resp := panelDo(t, srv, http.MethodGet, path, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，得到 %d", resp.StatusCode)
	}
	resp := panelDo(t, srv, http.MethodGet, path, adminTok, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("管理员应 200，得到 %d", resp.StatusCode)
	}
	var body struct {
		Drifts []driftJSON `json:"drifts"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if len(body.Drifts) != 1 || body.Drifts[0].Status != "open" {
		t.Fatalf("漂移列表不符: %+v", body.Drifts)
	}
	// 非法 status 过滤 → 400。
	if resp := panelDo(t, srv, http.MethodGet, path+"?status=bogus", adminTok, ""); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法过滤应 400，得到 %d", resp.StatusCode)
	}
}

func TestDriftResolveEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	adminTok := f.sessionFor(t, admin)
	plain := f.mustUser(t)
	plainTok := f.sessionFor(t, plain)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	driftID := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{"cpu_limit":2}`), json.RawMessage(`{"cpu_limit":4}`))
	path := "/api/nodes/" + nodeID.String() + "/drift/" + driftID.String() + "/resolve"

	// 未认证 401。
	if resp := panelDo(t, srv, http.MethodPost, path, "", `{"resolution":"adopt_actual"}`); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401，得到 %d", resp.StatusCode)
	}
	// 非管理员 403。
	if resp := panelDo(t, srv, http.MethodPost, path, plainTok, `{"resolution":"adopt_actual"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员应 403，得到 %d", resp.StatusCode)
	}
	// 非法 resolution 400。
	resp := panelDo(t, srv, http.MethodPost, path, adminTok, `{"resolution":"bogus"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法 resolution 应 400，得到 %d", resp.StatusCode)
	}
	if code, reason := decodeError(t, resp); code != "invalid_request" || reason != "invalid_resolution" {
		t.Fatalf("错误码不符: %s %s", code, reason)
	}
	// 采纳实际 200。
	resp = panelDo(t, srv, http.MethodPost, path, adminTok, `{"resolution":"adopt_actual"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("采纳实际应 200，得到 %d", resp.StatusCode)
	}
	var body struct {
		Drift driftJSON `json:"drift"`
		JobID *string   `json:"job_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body.Drift.Status != "resolved" || body.Drift.Resolution == nil || *body.Drift.Resolution != "adopt_actual" || body.JobID != nil {
		t.Fatalf("处置响应不符: %+v", body)
	}
	// 已处置再处置 409 invalid_transition。
	resp = panelDo(t, srv, http.MethodPost, path, adminTok, `{"resolution":"adopt_actual"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("已处置应 409，得到 %d", resp.StatusCode)
	}
	if code, _ := decodeError(t, resp); code != "invalid_transition" {
		t.Fatalf("错误码应 invalid_transition，得到 %s", code)
	}
	// 跨节点漂移 404。
	otherPath := "/api/nodes/" + uuid.NewString() + "/drift/" + driftID.String() + "/resolve"
	if resp := panelDo(t, srv, http.MethodPost, otherPath, adminTok, `{"resolution":"adopt_actual"}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("跨节点应 404，得到 %d", resp.StatusCode)
	}
}

// CSRF：POST 缺失 Origin → 403。
func TestDriftResolveCSRF(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	nodeID := f.mustNode(t)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	adminTok := f.sessionFor(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	driftID := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"a":1}`))
	path := "/api/nodes/" + nodeID.String() + "/drift/" + driftID.String() + "/resolve"

	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(`{"resolution":"adopt_actual"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: adminTok})
	// 故意不设置 Origin。
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("缺失 Origin 应 403，得到 %d", resp.StatusCode)
	}
}
