package enroll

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
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

const adminTestOrigin = "https://panel.example.test"

// adminServer 挂载管理员节点路由（会话 + CSRF + platform_admin），假 OIDC discovery。
type adminServer struct {
	f   *fixture
	srv *httptest.Server
}

func newAdminServer(t *testing.T, f *fixture) *adminServer {
	t.Helper()
	ctx := context.Background()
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
		RedirectURL: adminTestOrigin + "/api/auth/callback",
		ServicePAT:  "pat-" + base64.RawURLEncoding.EncodeToString(pat),
	}, f.st)
	if err != nil {
		t.Fatalf("auth.NewHandler: %v", err)
	}
	engine, err := authz.NewEngine(f.st)
	if err != nil {
		t.Fatal(err)
	}
	zh, err := authz.NewHandler(engine)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(f.svc, f.gate)
	if err != nil {
		t.Fatal(err)
	}
	h.SetAuditRecorder(f.audit)
	f.svc.SetAuditRecorder(f.audit)
	mux := http.NewServeMux()
	h.RegisterAdmin(mux, ah, zh)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &adminServer{f: f, srv: srv}
}

// session 创建用户与会话，返回会话令牌与用户标识；admin=true 授予 platform_admin。
func (as *adminServer) session(t *testing.T, admin bool) (string, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	u, err := as.f.st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	if admin {
		if _, err := as.f.st.CreateGrant(ctx, store.CreateGrantParams{
			UserID: u.ID, Scope: store.ScopePlatform, Permission: store.PermissionPlatformAdmin, GrantedBy: u.ID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := as.f.st.CreateSession(ctx, u.ID, sum[:], time.Hour); err != nil {
		t.Fatal(err)
	}
	return token, u.ID
}

// do 发起管理 API 请求（携带 Origin 与可选会话 Cookie）。
func (as *adminServer) do(t *testing.T, method, path, token string, body any) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(data))
	}
	req, err := http.NewRequest(method, as.srv.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", adminTestOrigin)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
	}
	resp, err := as.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decodeJSON(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
}

// TestAdminAuthorization 非管理员 403、未认证 401（全部管理端点）。
func TestAdminAuthorization(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	userToken, _ := as.session(t, false)

	endpoints := []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/nodes", map[string]string{"name": "n1"}},
		{"GET", "/api/nodes", nil},
		{"GET", "/api/nodes/" + uuid.NewString(), nil},
		{"PATCH", "/api/nodes/" + uuid.NewString(), map[string]string{"state": "disabled"}},
		{"POST", "/api/nodes/" + uuid.NewString() + "/jwt-key/rotate", map[string]string{}},
		{"GET", "/api/nodes/" + uuid.NewString() + "/certs", nil},
		{"POST", "/api/nodes/" + uuid.NewString() + "/certs/123/revoke", map[string]string{}},
		{"POST", "/api/nodes/" + uuid.NewString() + "/recovery-approvals", map[string]string{}},
	}
	for _, ep := range endpoints {
		if resp := as.do(t, ep.method, ep.path, "", ep.body); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s 未认证应 401，得到 %d", ep.method, ep.path, resp.StatusCode)
		}
		if resp := as.do(t, ep.method, ep.path, userToken, ep.body); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s 非管理员应 403，得到 %d", ep.method, ep.path, resp.StatusCode)
		}
	}
}

// TestAdminCreateNodeConfigPackage 登记节点返回一次性配置包。
func TestAdminCreateNodeConfigPackage(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	adminToken, _ := as.session(t, true)

	resp := as.do(t, "POST", "/api/nodes", adminToken, map[string]string{"name": "node-cfg"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("登记应 201，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	var body struct {
		Node   nodeJSON `json:"node"`
		Config struct {
			NodeID         string `json:"node_id"`
			ControllerAddr string `json:"controller_addr"`
			CACertPEM      string `json:"ca_cert_pem"`
			JWTKeyB64      string `json:"jwt_key_b64"`
		} `json:"config"`
	}
	decodeJSON(t, resp, &body)
	if body.Node.Name != "node-cfg" || body.Node.State != "enabled" {
		t.Fatalf("节点记录不符: %+v", body.Node)
	}
	if body.Config.NodeID != body.Node.ID {
		t.Fatal("配置包 node_id 应与节点一致")
	}
	if body.Config.ControllerAddr != "127.0.0.1:9443" {
		t.Fatalf("controller_addr 不符: %s", body.Config.ControllerAddr)
	}
	if body.Config.CACertPEM != f.ca.CertificatePEM {
		t.Fatal("ca_cert_pem 应为 CA 公共证书")
	}
	key, err := base64.StdEncoding.DecodeString(body.Config.JWTKeyB64)
	if err != nil || len(key) != 32 {
		t.Fatalf("jwt_key_b64 应为 32 字节密钥: %v %d", err, len(key))
	}
	// 密钥可签发通过核验的令牌（证明配置包密钥即登记密钥）。
	nodeID, err := uuid.Parse(body.Config.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	gwKey := newGatewayKey(t)
	_, digest := gatewayCSR(t, nodeID, gwKey)
	token := nodeToken(t, key, nodeID, store.JWTRegister, digest)
	if _, err := pki.VerifyNodeToken(key, token, store.JWTRegister, time.Time{}); err != nil {
		t.Fatalf("配置包密钥应可核验: %v", err)
	}
	// 节点与密钥同事务登记。
	if _, err := f.st.ActiveNodeJWTKey(context.Background(), nodeID); err != nil {
		t.Fatalf("密钥应已登记: %v", err)
	}
}

// TestAdminConfigPackageOneTime JWT Key 仅登记/轮换返回；查询端点不泄露；
// 轮换后旧密钥签发的令牌失效。
func TestAdminConfigPackageOneTime(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	adminToken, _ := as.session(t, true)

	resp := as.do(t, "POST", "/api/nodes", adminToken, map[string]string{"name": "node-once"})
	var created struct {
		Node   nodeJSON `json:"node"`
		Config struct {
			JWTKeyB64 string `json:"jwt_key_b64"`
		} `json:"config"`
	}
	decodeJSON(t, resp, &created)
	oldKeyB64 := created.Config.JWTKeyB64
	nodeID := created.Node.ID

	// 查询端点不含密钥材料。
	for _, path := range []string{"/api/nodes", "/api/nodes/" + nodeID, "/api/nodes/" + nodeID + "/certs"} {
		r := as.do(t, "GET", path, adminToken, nil)
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), oldKeyB64) || strings.Contains(string(data), "jwt_key_b64") {
			t.Fatalf("%s 不应泄露 JWT Key", path)
		}
	}

	// 轮换返回新密钥。
	rot := as.do(t, "POST", "/api/nodes/"+nodeID+"/jwt-key/rotate", adminToken, map[string]string{})
	if rot.StatusCode != http.StatusOK {
		t.Fatalf("轮换应 200，得到 %d", rot.StatusCode)
	}
	var rotBody struct {
		JWTKeyB64  string `json:"jwt_key_b64"`
		KeyVersion int    `json:"key_version"`
	}
	decodeJSON(t, rot, &rotBody)
	if rotBody.JWTKeyB64 == oldKeyB64 || rotBody.KeyVersion != 2 {
		t.Fatalf("轮换应返回新密钥版本 2: %+v", rotBody)
	}

	// 旧密钥签发的令牌注册失效（坏签名）。
	nid, _ := uuid.Parse(nodeID)
	oldKey, _ := base64.StdEncoding.DecodeString(oldKeyB64)
	enrollSrv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	gwKey := newGatewayKey(t)
	csrPEM, digest := gatewayCSR(t, nid, gwKey)
	oldToken := nodeToken(t, oldKey, nid, store.JWTRegister, digest)
	r := postJSON(t, client, enrollSrv.URL+"/node/v1/register", map[string]string{
		"node_id": nodeID, "csr_pem": string(csrPEM), "jwt": oldToken,
	})
	defer r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized || errorCode(t, r) != "token_signature_invalid" {
		t.Fatalf("轮换后旧密钥令牌应 401 token_signature_invalid，得到 %d %s", r.StatusCode, errorCode(t, r))
	}
}

// TestAdminListGetPatch 列表/详情/启用禁用。
func TestAdminListGetPatch(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	adminToken, _ := as.session(t, true)
	nodeID, _ := f.mustNodeWithKey(t)

	list := as.do(t, "GET", "/api/nodes", adminToken, nil)
	var lb struct {
		Nodes []nodeJSON `json:"nodes"`
	}
	decodeJSON(t, list, &lb)
	if len(lb.Nodes) != 1 || lb.Nodes[0].ID != nodeID.String() {
		t.Fatalf("列表应含节点: %+v", lb.Nodes)
	}

	get := as.do(t, "GET", "/api/nodes/"+nodeID.String(), adminToken, nil)
	if get.StatusCode != http.StatusOK {
		t.Fatalf("详情应 200，得到 %d", get.StatusCode)
	}

	var events []Event
	f.events.Subscribe(func(ev Event) { events = append(events, ev) })
	patch := as.do(t, "PATCH", "/api/nodes/"+nodeID.String(), adminToken, map[string]string{"state": "disabled"})
	if patch.StatusCode != http.StatusOK {
		t.Fatalf("禁用应 200，得到 %d", patch.StatusCode)
	}
	var pb struct {
		Node nodeJSON `json:"node"`
	}
	decodeJSON(t, patch, &pb)
	if pb.Node.State != "disabled" {
		t.Fatalf("状态应 disabled: %+v", pb.Node)
	}
	if len(events) != 1 || events[0].Kind != EventNodeDisabled {
		t.Fatalf("禁用应广播事件: %+v", events)
	}

	bad := as.do(t, "PATCH", "/api/nodes/"+nodeID.String(), adminToken, map[string]string{"state": "bogus"})
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法状态应 400，得到 %d", bad.StatusCode)
	}
}

// TestAdminCertsRevoke 证书查询/撤销/归属校验/状态转换。
func TestAdminCertsRevoke(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	adminToken, _ := as.session(t, true)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	enrollSrv := f.enrollmentServer(t)
	reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)

	certs := as.do(t, "GET", "/api/nodes/"+nodeID.String()+"/certs", adminToken, nil)
	var cb struct {
		Certificates []certJSON `json:"certificates"`
	}
	decodeJSON(t, certs, &cb)
	if len(cb.Certificates) != 1 || cb.Certificates[0].SerialNumber != reg.rec.SerialNumber {
		t.Fatalf("证书列表不符: %+v", cb.Certificates)
	}

	var events []Event
	f.events.Subscribe(func(ev Event) { events = append(events, ev) })
	rev := as.do(t, "POST", "/api/nodes/"+nodeID.String()+"/certs/"+reg.rec.SerialNumber+"/revoke", adminToken, map[string]string{"reason": "运维撤销"})
	if rev.StatusCode != http.StatusNoContent {
		t.Fatalf("撤销应 204，得到 %d（%s）", rev.StatusCode, errorCode(t, rev))
	}
	rec, err := f.st.CertificateBySerial(context.Background(), reg.rec.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != store.CertRevoked {
		t.Fatalf("证书应撤销，得到 %s", rec.Status)
	}
	if len(events) != 1 || events[0].Kind != EventCertRevoked {
		t.Fatalf("撤销应广播事件: %+v", events)
	}

	// 再次撤销：非 active → 409。
	rev2 := as.do(t, "POST", "/api/nodes/"+nodeID.String()+"/certs/"+reg.rec.SerialNumber+"/revoke", adminToken, map[string]string{})
	if rev2.StatusCode != http.StatusConflict {
		t.Fatalf("重复撤销应 409，得到 %d", rev2.StatusCode)
	}

	// 撤销他节点证书 → 404。
	otherID, otherKey := f.mustNodeWithKey(t)
	otherReg := f.registerViaHTTP(t, enrollSrv.URL, otherID, otherKey)
	rev3 := as.do(t, "POST", "/api/nodes/"+nodeID.String()+"/certs/"+otherReg.rec.SerialNumber+"/revoke", adminToken, map[string]string{})
	if rev3.StatusCode != http.StatusNotFound {
		t.Fatalf("他节点证书应 404，得到 %d", rev3.StatusCode)
	}
}

// TestAdminRecoveryApproval 管理员批准记录经恢复请求消费（跨入口）。
func TestAdminRecoveryApproval(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	adminToken, adminID := as.session(t, true)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	enrollSrv := f.enrollmentServer(t)
	f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey) // 有效旧证书

	ap := as.do(t, "POST", "/api/nodes/"+nodeID.String()+"/recovery-approvals", adminToken, map[string]string{})
	if ap.StatusCode != http.StatusCreated {
		t.Fatalf("批准应 201，得到 %d（%s）", ap.StatusCode, errorCode(t, ap))
	}
	var ab struct {
		Approval struct {
			ID         string `json:"id"`
			NodeID     string `json:"node_id"`
			ApprovedBy string `json:"approved_by"`
		} `json:"approval"`
	}
	decodeJSON(t, ap, &ab)
	if ab.Approval.NodeID != nodeID.String() || ab.Approval.ApprovedBy != adminID.String() {
		t.Fatalf("批准记录不符: %+v", ab.Approval)
	}

	// 恢复消费批准。
	client := tlsClient(t, f.ca, nil)
	resp := postJSON(t, client, enrollSrv.URL+"/node/v1/recover", recoverRequest(t, nodeID, jwtKey))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("批准后恢复应 200，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	var consumed int
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM node_recovery_approvals WHERE consumed_at IS NOT NULL").Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if consumed != 1 {
		t.Fatalf("批准应被消费，得到 %d", consumed)
	}
}

// TestAdminErrors 重名 409、不存在 404、非法请求 400。
func TestAdminErrors(t *testing.T) {
	f := newFixture(t)
	as := newAdminServer(t, f)
	adminToken, _ := as.session(t, true)

	r := as.do(t, "POST", "/api/nodes", adminToken, map[string]string{"name": "dup"})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("首次登记应 201，得到 %d", r.StatusCode)
	}
	r2 := as.do(t, "POST", "/api/nodes", adminToken, map[string]string{"name": "dup"})
	if r2.StatusCode != http.StatusConflict {
		t.Fatalf("重名应 409，得到 %d", r2.StatusCode)
	}
	r3 := as.do(t, "POST", "/api/nodes", adminToken, map[string]string{"name": ""})
	if r3.StatusCode != http.StatusBadRequest {
		t.Fatalf("空名应 400，得到 %d", r3.StatusCode)
	}
	r4 := as.do(t, "GET", "/api/nodes/"+uuid.NewString(), adminToken, nil)
	if r4.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点应 404，得到 %d", r4.StatusCode)
	}
	r5 := as.do(t, "POST", "/api/nodes/"+uuid.NewString()+"/recovery-approvals", adminToken, map[string]string{})
	if r5.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点批准应 404，得到 %d", r5.StatusCode)
	}
}
