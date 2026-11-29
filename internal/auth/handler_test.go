package auth

import (
	"context"
	"crypto/sha256"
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
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/store"
)

// 与 internal/store 测试一致：embedded-postgres 真实进程（非 root 用户态，无 Docker），
// V18 = PostgreSQL 18.3；生产 PG19 实机验证在目标部署环境补做。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f03-auth-pg")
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

func newAuthTestStore(t *testing.T) *store.Store {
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

const testPublicOrigin = "https://panel.example.test"

func newTestHandler(t *testing.T, f *fakeOIDC, st *store.Store) (*Handler, Config) {
	t.Helper()
	cfg := testConfig(f.issuer()).withDefaults()
	cfg.ServicePAT = "pat-" + randomTestString(t)
	h, err := NewHandler(context.Background(), cfg, st)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h, cfg
}

func newAuthMux(h *Handler) *http.ServeMux {
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// performLogin 走完 login → 假授权端点 → callback，返回回调响应。
// 回调携带 login 下发的全部 Cookie（含 state 绑定 Cookie，R2 浏览器绑定）。
func performLogin(t *testing.T, mux *http.ServeMux, f *fakeOIDC) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login 期望 302，得到 %d: %s", rec.Code, rec.Body.String())
	}
	state, code := f.authorize(t, rec.Header().Get("Location"))
	req := httptest.NewRequest(http.MethodGet,
		"/api/auth/callback?state="+state+"&code="+code, nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req)
	return rec2
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("响应缺少 Cookie %s", name)
	return nil
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) errorDetail {
	t.Helper()
	var body errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析错误响应: %v (%s)", err, rec.Body.String())
	}
	return body.Error
}

func TestLoginCallbackMeFlow(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	rec := performLogin(t, mux, f)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("callback 期望 302 至 /，得到 %d %s", rec.Code, rec.Header().Get("Location"))
	}
	cookie := sessionCookie(t, rec, cfg.CookieName)
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Fatalf("Cookie 属性不符: %+v", cookie)
	}
	if cookie.MaxAge != int(cfg.SessionTTL.Seconds()) {
		t.Fatalf("Cookie MaxAge 应为会话 TTL: %d", cookie.MaxAge)
	}

	// 数据库只存哈希，不存明文令牌。
	sum := sha256.Sum256([]byte(cookie.Value))
	var count int
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM sessions WHERE token_hash = $1`, sum[:]).Scan(&count); err != nil || count != 1 {
		t.Fatalf("会话哈希应落库: %d %v", count, err)
	}
	var stored string
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT username FROM users`).Scan(&stored); err != nil {
		t.Fatalf("用户应已登记: %v", err)
	}
	if stored != f.getUsername() {
		t.Fatalf("用户名应来自 User API: %s", stored)
	}

	// User API 请求携带 Bearer PAT 与正确路径。
	f.mu.Lock()
	lastPAT, lastPath := f.lastPAT, f.lastUserPath
	f.mu.Unlock()
	if lastPAT != "Bearer "+cfg.ServicePAT {
		t.Fatal("User API 请求应携带 Bearer PAT")
	}
	if lastPath != "/v2/users/"+f.getSubject() {
		t.Fatalf("User API 路径不符: %s", lastPath)
	}

	// /me 返回身份。
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, req)
	if meRec.Code != http.StatusOK {
		t.Fatalf("me 期望 200，得到 %d: %s", meRec.Code, meRec.Body.String())
	}
	var me meResponse
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil {
		t.Fatalf("解析 me 响应: %v", err)
	}
	if me.Username != f.getUsername() || me.UserID == "" || me.SessionExpiresAt == "" {
		t.Fatalf("me 响应不符: %+v", me)
	}
}

func TestSecondLoginReusesUserAndUpdatesUsername(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	rec1 := performLogin(t, mux, f)
	c1 := sessionCookie(t, rec1, cfg.CookieName)
	var id1 uuid.UUID
	if err := st.Pool().QueryRow(context.Background(), `SELECT id FROM users`).Scan(&id1); err != nil {
		t.Fatal(err)
	}

	f.setUsername("renamed-user")
	rec2 := performLogin(t, mux, f)
	c2 := sessionCookie(t, rec2, cfg.CookieName)
	if c2.Value == c1.Value {
		t.Fatal("两次登录应产生不同会话令牌")
	}
	var id2 uuid.UUID
	var username string
	if err := st.Pool().QueryRow(context.Background(), `SELECT id, username FROM users`).Scan(&id2, &username); err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Fatal("同 issuer+subject 应复用内部用户 ID")
	}
	if username != "renamed-user" {
		t.Fatalf("用户名应同步更新: %s", username)
	}
	var sessions int
	if err := st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 2 {
		t.Fatalf("应有两个会话: %d %v", sessions, err)
	}
}

func TestDifferentSubjectDifferentUser(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	performLogin(t, mux, f)
	f.mu.Lock()
	f.subject = "another-subject"
	f.mu.Unlock()
	performLogin(t, mux, f)

	var users int
	if err := st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&users); err != nil || users != 2 {
		t.Fatalf("不同 subject 应为不同用户: %d %v", users, err)
	}
}

func TestMeUnauthenticated(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/me", nil))
	if rec.Code != http.StatusUnauthorized || decodeError(t, rec).Code != "unauthenticated" {
		t.Fatalf("无 Cookie 应 401 unauthenticated: %d %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: "bogus-token"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未知令牌应 401: %d", rec.Code)
	}
}

func TestSessionExpiredRejected(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	cookie := sessionCookie(t, performLogin(t, mux, f), cfg.CookieName)

	// 保持 CHECK (expires_at > created_at)：把创建时间拨早，过期时间设为过去。
	if _, err := st.Pool().Exec(context.Background(),
		`UPDATE sessions SET created_at = now() - interval '2 hour', expires_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("过期会话应 401: %d", rec.Code)
	}
}

func TestSessionRevokedRejected(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	cookie := sessionCookie(t, performLogin(t, mux, f), cfg.CookieName)

	if _, err := st.Pool().Exec(context.Background(),
		`UPDATE sessions SET revoked_at = now()`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("已撤销会话应 401: %d", rec.Code)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	cookie := sessionCookie(t, performLogin(t, mux, f), cfg.CookieName)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", testPublicOrigin)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout 期望 204，得到 %d: %s", rec.Code, rec.Body.String())
	}
	if sc := rec.Header().Get("Set-Cookie"); !strings.Contains(sc, "Max-Age=0") {
		t.Fatalf("logout 应删除 Cookie: %s", sc)
	}
	var revoked bool
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT revoked_at IS NOT NULL FROM sessions`).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("会话应已撤销: %v %v", revoked, err)
	}

	// 登出后会话失效。
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("登出后 me 应 401: %d", meRec.Code)
	}

	// 幂等：再次登出仍 204。
	req2 := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req2.AddCookie(cookie)
	req2.Header.Set("Origin", testPublicOrigin)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNoContent {
		t.Fatalf("重复登出应 204: %d", rec2.Code)
	}
}

func TestLogoutWithoutSession(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Origin", testPublicOrigin)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("无会话登出应 204: %d", rec.Code)
	}
}

// TestLogoutDBFailure 验证复查应修项 R4：登出期间会话查询发生数据库错误时
// 应返回 500 internal_error，不得静默 204（服务端会话实际未撤销）。
func TestLogoutDBFailure(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	cookie := sessionCookie(t, performLogin(t, mux, f), cfg.CookieName)

	// 关闭连接池模拟数据库不可用（pgxpool.Close 经 closeOnce 幂等，
	// cleanup 重复关闭安全；官方源码 pgxpool/pool.go:483-488）。
	st.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", testPublicOrigin)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Code != "internal_error" {
		t.Fatalf("DB 失败时登出应 500 internal_error，得到 %d: %s", rec.Code, rec.Body.String())
	}
	if sc := rec.Header().Get("Set-Cookie"); sc != "" {
		t.Fatalf("DB 失败时不应清除 Cookie: %s", sc)
	}
}

func TestCSRFOriginCheck(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	cookie := sessionCookie(t, performLogin(t, mux, f), cfg.CookieName)

	// 安全方法不受 Origin 校验限制（先于登出用例执行，避免会话被撤销）。
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", "https://evil.example.test")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 不应受 Origin 校验限制: %d", rec.Code)
	}

	cases := []struct {
		name   string
		origin string
		want   int
	}{
		{"缺失 Origin", "", http.StatusForbidden},
		{"跨站 Origin", "https://evil.example.test", http.StatusForbidden},
		{"同主机不同协议", "http://panel.example.test", http.StatusForbidden},
		{"匹配 Origin", testPublicOrigin, http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
			req.AddCookie(cookie)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("期望 %d，得到 %d: %s", tc.want, rec.Code, rec.Body.String())
			}
			if tc.want == http.StatusForbidden && decodeError(t, rec).Code != "csrf_origin_mismatch" {
				t.Fatalf("错误码应为 csrf_origin_mismatch: %s", rec.Body.String())
			}
		})
	}
}

func TestCallbackMissingParams(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	for _, path := range []string{
		"/api/auth/callback",
		"/api/auth/callback?state=x",
		"/api/auth/callback?code=y",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusBadRequest || decodeError(t, rec).Code != "invalid_request" {
			t.Fatalf("%s 应 400 invalid_request: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestCallbackIDPError(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/auth/callback?error=access_denied&error_description=whatever", nil))
	if rec.Code != http.StatusBadRequest || decodeError(t, rec).Code != "authorization_error" {
		t.Fatalf("IdP 错误应 400 authorization_error: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(decodeError(t, rec).Message, "access_denied") {
		t.Fatalf("消息应含错误码: %s", rec.Body.String())
	}
	// 非法字符的错误码不回显。
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/auth/callback?error=%3Cscript%3E", nil))
	if strings.Contains(rec.Body.String(), "script") {
		t.Fatalf("非法错误码不得回显: %s", rec.Body.String())
	}
}

func TestCallbackStateReplay(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	state, code := f.authorize(t, rec.Header().Get("Location"))
	path := "/api/auth/callback?state=" + state + "&code=" + code
	newCallbackReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		return req
	}

	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, newCallbackReq())
	if rec1.Code != http.StatusFound {
		t.Fatalf("首次回调应 302: %d %s", rec1.Code, rec1.Body.String())
	}
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, newCallbackReq())
	if rec2.Code != http.StatusBadRequest || decodeError(t, rec2).Code != "invalid_state" {
		t.Fatalf("重放应 400 invalid_state: %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestCallbackExchangeFailure(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	f.setTokenBehavior(http.StatusBadRequest, false, false, nil)

	rec := performLogin(t, mux, f)
	if rec.Code != http.StatusBadGateway || decodeError(t, rec).Code != "code_exchange_failed" {
		t.Fatalf("交换失败应 502 code_exchange_failed: %d %s", rec.Code, rec.Body.String())
	}
	// 失败回调不得发放会话 Cookie（R2 绑定 Cookie 的清除属预期，按名区分）。
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.CookieName {
			t.Fatal("失败回调不应发放会话 Cookie")
		}
	}
}

func TestCallbackBadNonce(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	state, code := f.authorize(t, rec.Header().Get("Location"))
	f.setTokenBehavior(0, false, false, func(c jwt.MapClaims) { c["nonce"] = "wrong" })

	req := httptest.NewRequest(http.MethodGet,
		"/api/auth/callback?state="+state+"&code="+code, nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized || decodeError(t, rec2).Code != "id_token_invalid" {
		t.Fatalf("nonce 不符应 401 id_token_invalid: %d %s", rec2.Code, rec2.Body.String())
	}
}

func TestUsernameSyncDegradationExistingUser(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	performLogin(t, mux, f)

	// 同步失败：已有用户沿用库内用户名继续登录。
	f.setUserBehavior(http.StatusInternalServerError, "")
	rec := performLogin(t, mux, f)
	if rec.Code != http.StatusFound {
		t.Fatalf("已有用户降级登录应成功: %d %s", rec.Code, rec.Body.String())
	}
	cookie := sessionCookie(t, rec, cfg.CookieName)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, req)
	var me meResponse
	_ = json.Unmarshal(meRec.Body.Bytes(), &me)
	if meRec.Code != http.StatusOK || me.Username != f.getUsername() {
		t.Fatalf("降级后应沿用原用户名: %d %+v", meRec.Code, me)
	}
}

func TestUsernameSyncFailureNewUser(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	f.setUserBehavior(http.StatusServiceUnavailable, "")

	rec := performLogin(t, mux, f)
	if rec.Code != http.StatusBadGateway || decodeError(t, rec).Code != "username_sync_failed" {
		t.Fatalf("新用户同步失败应 502 username_sync_failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.CookieName {
			t.Fatal("失败登录不应发放会话 Cookie")
		}
	}
	var users int
	if err := st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&users); err != nil || users != 0 {
		t.Fatalf("不应登记用户: %d %v", users, err)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/login", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST login 应 405: %d", rec.Code)
	}
}

// TestLoginSetsBindingCookie 验证复查应修项 R2：login 应下发绑定发起浏览器的
// 临时 Cookie（HttpOnly/Secure/SameSite=Lax，Max-Age=LoginFlowTTL 秒）。
func TestLoginSetsBindingCookie(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, cfg := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login 期望 302，得到 %d", rec.Code)
	}
	c := sessionCookie(t, rec, "fornax_login_flow")
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("绑定 Cookie 属性不符: %+v", c)
	}
	if c.MaxAge != int(cfg.LoginFlowTTL.Seconds()) {
		t.Fatalf("绑定 Cookie MaxAge 应为 LoginFlowTTL 秒: %d", c.MaxAge)
	}
	if c.Value == "" {
		t.Fatal("绑定 Cookie 值不应为空")
	}
}

// TestHTTPPublicBaseCookieNotSecure 验证 F19 入口形态变更：公开基址为 http
// 时会话/绑定 Cookie 不带 Secure（HttpsOnly/SameSite/Path 不变），CSRF 公开
// 来源随之取 http origin。
func TestHTTPPublicBaseCookieNotSecure(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	cfg := testConfig(f.issuer()).withDefaults()
	cfg.ServicePAT = "pat-" + randomTestString(t)
	cfg.PublicURL = "http://panel.example.test"
	h, err := NewHandler(context.Background(), cfg, st)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := newAuthMux(h)
	rec := performLogin(t, mux, f)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback 期望 302，得到 %d: %s", rec.Code, rec.Body.String())
	}
	for _, name := range []string{cfg.CookieName, "fornax_login_flow"} {
		c := sessionCookie(t, rec, name)
		if c.Secure {
			t.Fatalf("http 公开基址下 %s 不应带 Secure", name)
		}
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("%s 其余属性不变: %+v", name, c)
		}
	}
	// CSRF 公开来源取 PublicURL 的 http origin：https Origin 拒绝、http 放行。
	logout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logout.Header.Set("Origin", "https://panel.example.test")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, logout)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("https Origin 与 http 公开来源不符应 403，得到 %d", rec2.Code)
	}
	logout = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logout.Header.Set("Origin", "http://panel.example.test")
	rec2 = httptest.NewRecorder()
	mux.ServeHTTP(rec2, logout)
	if rec2.Code != http.StatusNoContent {
		t.Fatalf("http Origin 与公开来源一致应 204，得到 %d", rec2.Code)
	}
}

// TestCallbackRequiresBrowserBinding 验证复查应修项 R2（登录 CSRF）：
// 回调必须携带与 state 绑定的 Cookie；缺失或不匹配一律按无效 state 拒绝，
// 且拒绝不消费服务端 state（合法浏览器随后仍可完成登录）。
func TestCallbackRequiresBrowserBinding(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	binding := sessionCookie(t, rec, "fornax_login_flow")
	state, code := f.authorize(t, rec.Header().Get("Location"))
	path := "/api/auth/callback?state=" + state + "&code=" + code

	// 无绑定 Cookie（攻击者诱导的顶层导航不携带受害者 Cookie）→ 拒绝。
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, path, nil))
	if rec2.Code != http.StatusBadRequest || decodeError(t, rec2).Code != "invalid_state" {
		t.Fatalf("无绑定 Cookie 的回调应 400 invalid_state，得到 %d: %s", rec2.Code, rec2.Body.String())
	}
	// 拒绝不消费 state：携正确绑定 Cookie 仍可完成登录。
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(binding)
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req)
	if rec3.Code != http.StatusFound {
		t.Fatalf("携绑定 Cookie 的回调应 302，得到 %d: %s", rec3.Code, rec3.Body.String())
	}

	// 绑定 Cookie 与 state 不匹配（持旧流程绑定访问新流程回调）→ 拒绝。
	rec4 := httptest.NewRecorder()
	mux.ServeHTTP(rec4, httptest.NewRequest(http.MethodGet, "/api/auth/login", nil))
	state2, code2 := f.authorize(t, rec4.Header().Get("Location"))
	req2 := httptest.NewRequest(http.MethodGet,
		"/api/auth/callback?state="+state2+"&code="+code2, nil)
	req2.AddCookie(binding) // 第一次登录的绑定，与 state2 不匹配
	rec5 := httptest.NewRecorder()
	mux.ServeHTTP(rec5, req2)
	if rec5.Code != http.StatusBadRequest || decodeError(t, rec5).Code != "invalid_state" {
		t.Fatalf("绑定不匹配应 400 invalid_state，得到 %d: %s", rec5.Code, rec5.Body.String())
	}
}

// TestCallbackClearsBindingCookie 验证复查应修项 R2：成功回调应清除绑定
// Cookie（一次性，Max-Age=0 且值为空）。
func TestCallbackClearsBindingCookie(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newTestHandler(t, f, st)
	mux := newAuthMux(h)
	rec := performLogin(t, mux, f)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback 期望 302，得到 %d: %s", rec.Code, rec.Body.String())
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "fornax_login_flow" {
			if c.MaxAge != -1 || c.Value != "" {
				t.Fatalf("绑定 Cookie 应以空值+Max-Age=0 清除: %+v", c)
			}
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("成功回调应清除绑定 Cookie")
	}
}
