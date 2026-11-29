package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/turingkeystone/fornax/internal/enroll"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/nodemgr"
	"github.com/turingkeystone/fornax/internal/observ"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/sshgen"
	"github.com/turingkeystone/fornax/internal/store"
)

// 路由挂载集成测试：embedded-postgres（沿用 F02/F03/F04 测试基建，
// 非 root 用户态、无 Docker）+ 假 OIDC discovery，验证 buildMux 完整挂载。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f04-controller-pg")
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

func newControllerTestStore(t *testing.T) *store.Store {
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

func TestBuildMuxWiring(t *testing.T) {
	ctx := context.Background()
	st := newControllerTestStore(t)

	// 最小假 OIDC discovery（buildMux 内 auth.NewHandler 启动时核验）。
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
	cfg := config{Auth: auth.Config{
		Issuer:      discovery.URL,
		ClientID:    "test-client",
		RedirectURL: "https://panel.example.test/api/auth/callback",
		ServicePAT:  "pat-" + base64.RawURLEncoding.EncodeToString(pat),
	}}
	// F07 管理员节点路由挂载所需的 enroll 处理器（引导测试 CA）。
	_, ca, enc, err := buildPKI(ctx, config{CredentialMasterKey: testMasterKeyB64(t), TLSDNSNames: []string{"localhost"}}, st)
	if err != nil {
		t.Fatalf("buildPKI: %v", err)
	}
	creds, err := pki.NewCredentialService(st, enc)
	if err != nil {
		t.Fatalf("NewCredentialService: %v", err)
	}
	events := enroll.NewNotifier()
	svc, err := enroll.NewService(st, ca, creds, "127.0.0.1:9443", events)
	if err != nil {
		t.Fatalf("enroll.NewService: %v", err)
	}
	gate, err := enroll.NewGate(ca, st, events)
	if err != nil {
		t.Fatalf("enroll.NewGate: %v", err)
	}
	eh, err := enroll.NewHandler(svc, gate)
	if err != nil {
		t.Fatalf("enroll.NewHandler: %v", err)
	}
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("authz.NewEngine: %v", err)
	}
	jobsSvc, err := jobs.NewService(st, engine)
	if err != nil {
		t.Fatalf("jobs.NewService: %v", err)
	}
	jobsSvc.SetWriteGate(nodemgr.WriteGate)
	driftSvc, err := nodemgr.NewDriftService(st, engine)
	if err != nil {
		t.Fatalf("nodemgr.NewDriftService: %v", err)
	}
	nmHandler, err := nodemgr.NewHandler(st, driftSvc)
	if err != nil {
		t.Fatalf("nodemgr.NewHandler: %v", err)
	}
	sshSvc, err := sshgen.New(sshgen.Config{Store: st})
	if err != nil {
		t.Fatalf("sshgen.New: %v", err)
	}
	recorder := observ.NewRecorder(st)
	metricsSvc, err := observ.NewMetricsService(st, engine)
	if err != nil {
		t.Fatalf("observ.NewMetricsService: %v", err)
	}
	alertSvc, err := observ.NewAlertService(st)
	if err != nil {
		t.Fatalf("observ.NewAlertService: %v", err)
	}
	obsHandler, err := observ.NewHandler(st, metricsSvc, alertSvc)
	if err != nil {
		t.Fatalf("observ.NewHandler: %v", err)
	}
	mux, err := buildMux(ctx, cfg, st, eh, jobsSvc, nmHandler, sshSvc, obsHandler, recorder)
	if err != nil {
		t.Fatalf("buildMux: %v", err)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// 用户与会话。
	user, err := st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "user-wiring")
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := st.CreateSession(ctx, user.ID, sum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	do := func(method, path string, withSession bool) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", "https://panel.example.test")
		if withSession {
			req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	// 探活。
	if resp := do(http.MethodGet, "/healthz", false); resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz 应 200，得到 %d", resp.StatusCode)
	}
	// F19 面板 SPA 兜底路由已挂载：仓库态（未内嵌前端产物）应 503 明确提示，
	// make web-embed 后应 200 index.html；不得落入 /api/ 占位（501）或 404。
	for _, path := range []string{"/", "/nodes/deep-link"} {
		resp := do(http.MethodGet, path, false)
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s 应由内嵌面板 handler 服务（200/503），得到 %d", path, resp.StatusCode)
		}
	}
	// F04 路由已挂载：未认证 401（而非占位 501）。
	if resp := do(http.MethodGet, "/api/grants", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/grants 未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/me/permissions", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/me/permissions 未认证应 401，得到 %d", resp.StatusCode)
	}
	// 普通用户：授权管理 403，有效权限 200。
	if resp := do(http.MethodGet, "/api/grants", true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员 /api/grants 应 403，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/me/permissions", true); resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/me/permissions 应 200，得到 %d", resp.StatusCode)
	}
	// 未实现的业务占位仍为 501。
	if resp := do(http.MethodPost, "/api/unknown-placeholder", true); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("业务占位应 501，得到 %d", resp.StatusCode)
	}
	// F07 节点路由已挂载：未认证 401；非管理员 403（而非占位 501）。
	if resp := do(http.MethodPost, "/api/nodes", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/nodes 未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodPost, "/api/nodes", true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员 /api/nodes 应 403，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/nodes", true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员 GET /api/nodes 应 403，得到 %d", resp.StatusCode)
	}
	// F09 节点状态/漂移路由已挂载：未认证 401；非管理员 403（status 门控）/漂移列表 200 空集。
	nodePath := "/api/nodes/" + uuid.NewString()
	if resp := do(http.MethodGet, nodePath+"/status", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证 GET status 应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, nodePath+"/status", true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员 GET status 应 403，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, nodePath+"/drift", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证 GET drift 应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodPost, nodePath+"/drift/"+uuid.NewString()+"/resolve", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证 POST resolve 应 401，得到 %d", resp.StatusCode)
	}
	// F05 任务路由已挂载：未认证 401；已认证空请求体 400（而非占位 501）。
	if resp := do(http.MethodPost, "/api/instances", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/instances 未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodPost, "/api/instances", true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("/api/instances 空请求体应 400，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/jobs", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/jobs 未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/jobs", true); resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/jobs 应 200，得到 %d", resp.StatusCode)
	}
	// F03 路由不受影响。
	if resp := do(http.MethodGet, "/api/auth/me", true); resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/auth/me 应 200，得到 %d", resp.StatusCode)
	}
	// F15 SSH 路由已挂载：未认证 401；本人公钥 200 空集；节点 ssh-status 非管理员 403。
	if resp := do(http.MethodGet, "/api/me/ssh-keys", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/me/ssh-keys 未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/me/ssh-keys", true); resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/me/ssh-keys 应 200，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/instances/"+uuid.NewString()+"/ssh", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("实例 ssh 未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, nodePath+"/ssh-status", true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员 GET ssh-status 应 403，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodPut, nodePath+"/ssh-endpoint", false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ssh-endpoint 未认证应 401，得到 %d", resp.StatusCode)
	}

	// F16-fix 面板读取路由已挂载：未认证 401；已认证列表 200（而非占位 501）。
	for _, path := range []string{"/api/projects", "/api/instances", "/api/volumes", "/api/image-sources"} {
		if resp := do(http.MethodGet, path, false); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s 未认证应 401，得到 %d", path, resp.StatusCode)
		}
		if resp := do(http.MethodGet, path, true); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s 已认证应 200，得到 %d", path, resp.StatusCode)
		}
	}
	// 用户目录仅管理员：普通用户 403。
	if resp := do(http.MethodGet, "/api/users", true); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员 /api/users 应 403，得到 %d", resp.StatusCode)
	}
	// 镜像目录缺 source_id 400（而非占位 501）。
	if resp := do(http.MethodGet, "/api/images", true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("/api/images 缺 source_id 应 400，得到 %d", resp.StatusCode)
	}
	// 实例/卷/Project 详情路由已挂载：不存在目标 404（而非占位 501）。
	if resp := do(http.MethodGet, "/api/instances/"+uuid.NewString(), true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在实例详情应 404，得到 %d", resp.StatusCode)
	}
	if resp := do(http.MethodGet, "/api/volumes/"+uuid.NewString(), true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在卷详情应 404，得到 %d", resp.StatusCode)
	}

	// 授予 platform_admin 后授权管理放开。
	admin, err := st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "admin-wiring")
	if err != nil {
		t.Fatalf("创建管理员: %v", err)
	}
	if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
		UserID: admin.ID, Scope: store.ScopePlatform, Permission: store.PermissionPlatformAdmin, GrantedBy: admin.ID,
	}); err != nil {
		t.Fatalf("授予 platform_admin: %v", err)
	}
	rawAdmin := make([]byte, 32)
	if _, err := rand.Read(rawAdmin); err != nil {
		t.Fatal(err)
	}
	adminToken := base64.RawURLEncoding.EncodeToString(rawAdmin)
	adminSum := sha256.Sum256([]byte(adminToken))
	if _, err := st.CreateSession(ctx, admin.ID, adminSum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession(admin): %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/grants", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: adminToken})
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("管理员 /api/grants 应 200，得到 %d", resp.StatusCode)
	}
	// 管理员节点列表放开（F07）。
	reqNodes, err := http.NewRequest(http.MethodGet, srv.URL+"/api/nodes", nil)
	if err != nil {
		t.Fatal(err)
	}
	reqNodes.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: adminToken})
	respNodes, err := srv.Client().Do(reqNodes)
	if err != nil {
		t.Fatal(err)
	}
	defer respNodes.Body.Close()
	if respNodes.StatusCode != http.StatusOK {
		t.Fatalf("管理员 GET /api/nodes 应 200，得到 %d", respNodes.StatusCode)
	}
}

// TestBuildPKI 验证启动迁移后的 PKI 引导接入（F06）：首装生成 CA 与服务端证书、
// 重启加载同一 CA 并重新签发服务端证书、TLS 配置获取接口、主密钥缺失/非法启动失败。
func TestBuildPKI(t *testing.T) {
	ctx := context.Background()
	st := newControllerTestStore(t)
	cfg := config{
		CredentialMasterKey: testMasterKeyB64(t),
		TLSDNSNames:         []string{"controller.example.test"},
	}

	m, _, _, err := buildPKI(ctx, cfg, st)
	if err != nil {
		t.Fatalf("buildPKI: %v", err)
	}
	// TLS 配置获取接口：GetCertificate 返回当前服务端证书。
	tlsCfg := m.TLSConfig()
	cert, err := tlsCfg.GetCertificate(nil)
	if err != nil || cert == nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "controller.example.test" {
		t.Fatalf("DNS SAN 不符: %v", leaf.DNSNames)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("EKU 不符: %v", leaf.ExtKeyUsage)
	}
	if leaf.SerialNumber.String() != m.Record().SerialNumber {
		t.Fatal("TLS 证书应与登记一致")
	}

	var caCount, certCount int
	if err := st.Pool().QueryRow(ctx, "SELECT count(*) FROM ca_material").Scan(&caCount); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, "SELECT count(*) FROM certificates").Scan(&certCount); err != nil {
		t.Fatal(err)
	}
	if caCount != 1 || certCount != 2 { // CA + 服务端
		t.Fatalf("首装登记数量不符: ca=%d certs=%d", caCount, certCount)
	}
	firstServerSerial := m.Record().SerialNumber

	// 重启路径：加载同一 CA，重新签发服务端证书（旧登记 superseded）。
	m2, _, _, err := buildPKI(ctx, cfg, st)
	if err != nil {
		t.Fatalf("重启 buildPKI: %v", err)
	}
	if m2.Record().SerialNumber == firstServerSerial {
		t.Fatal("重启应重新签发服务端证书")
	}
	old, err := st.CertificateBySerial(ctx, firstServerSerial)
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != store.CertSuperseded {
		t.Fatalf("旧服务端证书应 superseded，得到 %s", old.Status)
	}
	if err := st.Pool().QueryRow(ctx, "SELECT count(*) FROM ca_material").Scan(&caCount); err != nil {
		t.Fatal(err)
	}
	if caCount != 1 {
		t.Fatal("重启不得重建 CA 材料")
	}

	// 主密钥缺失/非法：启动路径失败。
	if _, _, _, err := buildPKI(ctx, config{TLSDNSNames: cfg.TLSDNSNames}, st); err == nil {
		t.Fatal("主密钥缺失应启动失败")
	}
	if _, _, _, err := buildPKI(ctx, config{CredentialMasterKey: "not-a-key", TLSDNSNames: cfg.TLSDNSNames}, st); err == nil {
		t.Fatal("主密钥非法应启动失败")
	}
}

// TestBuildManagementServer 验证管理 mTLS 入口构建（F08）：续期与 gRPC
// 管理通道同监听、ALPN h2/http1.1、服务端 Keepalive 60s/20s（http.HTTP2Config）。
func TestBuildManagementServer(t *testing.T) {
	ctx := context.Background()
	st := newControllerTestStore(t)
	serverCerts, ca, enc, err := buildPKI(ctx, config{CredentialMasterKey: testMasterKeyB64(t), TLSDNSNames: []string{"localhost"}}, st)
	if err != nil {
		t.Fatalf("buildPKI: %v", err)
	}
	creds, err := pki.NewCredentialService(st, enc)
	if err != nil {
		t.Fatalf("NewCredentialService: %v", err)
	}
	events := enroll.NewNotifier()
	svc, err := enroll.NewService(st, ca, creds, "127.0.0.1:9443", events)
	if err != nil {
		t.Fatalf("enroll.NewService: %v", err)
	}
	gate, err := enroll.NewGate(ca, st, events)
	if err != nil {
		t.Fatalf("enroll.NewGate: %v", err)
	}
	eh, err := enroll.NewHandler(svc, gate)
	if err != nil {
		t.Fatalf("enroll.NewHandler: %v", err)
	}
	wiringEngine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("authz.NewEngine: %v", err)
	}
	wiringJobs, err := jobs.NewService(st, wiringEngine)
	if err != nil {
		t.Fatalf("jobs.NewService: %v", err)
	}
	hub, err := nodehub.New(nodehub.Config{Store: st, Gate: gate, Events: events, Confirmer: wiringJobs.ConfirmReceipt})
	if err != nil {
		t.Fatalf("nodehub.New: %v", err)
	}
	t.Cleanup(hub.Close)

	cfg := config{
		ManagementListenAddr: "127.0.0.1:9443",
		ReadHeaderTimeout:    5 * time.Second,
		ReadTimeout:          15 * time.Second,
		WriteTimeout:         30 * time.Second,
		IdleTimeout:          60 * time.Second,
	}
	srv := buildManagementServer(cfg, eh, hub, gate, serverCerts)

	// Keepalive 参数断言（设计 §3.3：周期 60s、超时 20s）。
	if srv.HTTP2 == nil || srv.HTTP2.SendPingTimeout != 60*time.Second || srv.HTTP2.PingTimeout != 20*time.Second {
		t.Fatalf("服务端 Keepalive 应为 60s/20s，得到 %+v", srv.HTTP2)
	}
	// ALPN：h2（gRPC）+ http/1.1（续期）；mTLS 门控口径沿用 F07。
	protos := srv.TLSConfig.NextProtos
	if len(protos) != 2 || protos[0] != "h2" || protos[1] != "http/1.1" {
		t.Fatalf("ALPN 应为 [h2 http/1.1]，得到 %v", protos)
	}
	if srv.TLSConfig.ClientAuth != tls.RequireAnyClientCert || !srv.TLSConfig.SessionTicketsDisabled {
		t.Fatal("管理入口 mTLS 门控口径不符（F07）")
	}

	// gRPC 路由已挂载：非 HTTP/2 请求经 ServeHTTP 拒绝（505），而非 404 占位。
	req := httptest.NewRequest(http.MethodPost, "/node.v1.NodeManagement/Stream", nil)
	req.Header.Set("Content-Type", "application/grpc")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusHTTPVersionNotSupported {
		t.Fatalf("gRPC 路由应挂载（非 HTTP/2 → 505），得到 %d", rec.Code)
	}
	// 续期路由仍挂载：无 TLS/客户端证书 → 401。
	req = httptest.NewRequest(http.MethodPost, "/node/v1/renew", nil)
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("续期路由无证书应 401，得到 %d", rec.Code)
	}
}
