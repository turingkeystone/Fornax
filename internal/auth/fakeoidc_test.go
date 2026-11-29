package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// fakeOIDC 是 httptest 假 OIDC 提供方 + 假 ZITADEL User API v2（同一服务器），
// 用随机生成的测试 RSA 密钥签发 ID Token，不依赖真实 ZITADEL 进程。
// 所有凭据均为测试内随机假值。
type fakeOIDC struct {
	server   *httptest.Server
	key      *rsa.PrivateKey
	wrongKey *rsa.PrivateKey
	clientID string

	mu              sync.Mutex
	challenge       string // /authorize 记录的 code_challenge
	challengeMethod string
	authState       string
	authNonce       string
	subject         string
	username        string

	tokenStatus   int  // 非 0 且非 200 时 /token 返回该状态
	omitIDToken   bool // /token 不返回 id_token
	signWrongKey  bool // 用不在 JWKS 中的密钥签名
	claimsMutator func(jwt.MapClaims)

	userStatus   int    // 非 0 且非 200 时 /v2/users 返回该状态
	userBody     string // 非空时作为 /v2/users 响应体
	lastPAT      string // 记录收到的 Authorization 头
	lastUserPath string

	jwksFetches int  // /jwks 被拉取次数（R3 缓存刷新断言用）
	jwksRotated bool // 置位后 /jwks 只发布新密钥（原密钥被 IdP 移除）
}

func newFakeOIDC(t *testing.T, clientID string) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{
		key:      key,
		wrongKey: wrongKey,
		clientID: clientID,
		subject:  "subject-" + randomTestString(t),
		username: "user-" + randomTestString(t)[:8],
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.handleDiscovery)
	mux.HandleFunc("GET /jwks", f.handleJWKS)
	mux.HandleFunc("GET /authorize", f.handleAuthorize)
	mux.HandleFunc("POST /token", f.handleToken)
	mux.HandleFunc("GET /v2/users/", f.handleUser)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func randomTestString(t *testing.T) string {
	t.Helper()
	s, err := randomToken(16)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fakeOIDC) issuer() string { return f.server.URL }

func (f *fakeOIDC) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeTestJSON(w, map[string]any{
		"issuer":                                f.issuer(),
		"authorization_endpoint":                f.issuer() + "/authorize",
		"token_endpoint":                        f.issuer() + "/token",
		"jwks_uri":                              f.issuer() + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (f *fakeOIDC) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	f.jwksFetches++
	rotated := f.jwksRotated
	f.mu.Unlock()
	// 轮换后只发布新密钥（新 kid）；原密钥不再出现于 JWKS，
	// 但 handleToken 仍可用原密钥签发（模拟泄露/被撤销密钥遭滥用）。
	key, kid := f.key, "test-key"
	if rotated {
		key, kid = f.wrongKey, "test-key-2"
	}
	pub := key.PublicKey
	writeTestJSON(w, map[string]any{"keys": []map[string]any{{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

// rotateJWKS 模拟 IdP 密钥轮换：JWKS 移除原密钥，仅发布新密钥。
func (f *fakeOIDC) rotateJWKS() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jwksRotated = true
}

func (f *fakeOIDC) getJWKSFetches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jwksFetches
}

// handleAuthorize 记录 PKCE challenge 与 nonce，按授权码流程重定向回 redirect_uri。
func (f *fakeOIDC) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	f.challenge = q.Get("code_challenge")
	f.challengeMethod = q.Get("code_challenge_method")
	f.authState = q.Get("state")
	f.authNonce = q.Get("nonce")
	f.mu.Unlock()
	redirect := q.Get("redirect_uri") + "?code=fake-code&state=" + url.QueryEscape(q.Get("state"))
	http.Redirect(w, r, redirect, http.StatusFound)
}

// handleToken 独立核验 PKCE S256（base64url(sha256(verifier)) == 记录的 challenge），
// 然后按配置签发 ID Token。
func (f *fakeOIDC) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	status := f.tokenStatus
	omit := f.omitIDToken
	wrongKey := f.signWrongKey
	mutator := f.claimsMutator
	challenge, method, nonce, subject := f.challenge, f.challengeMethod, f.authNonce, f.subject
	f.mu.Unlock()

	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
		writeTestJSON(w, map[string]any{"error": "invalid_grant"})
		return
	}
	verifier := r.PostFormValue("code_verifier")
	sum := sha256.Sum256([]byte(verifier))
	if method != "S256" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
		w.WriteHeader(http.StatusBadRequest)
		writeTestJSON(w, map[string]any{"error": "invalid_grant", "error_description": "PKCE verification failed"})
		return
	}

	resp := map[string]any{
		"access_token": "fake-access-token",
		"token_type":   "Bearer",
		"expires_in":   300,
	}
	if !omit {
		claims := jwt.MapClaims{
			"iss":   f.issuer(),
			"sub":   subject,
			"aud":   f.clientID,
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
			"iat":   time.Now().Unix(),
			"nonce": nonce,
		}
		if mutator != nil {
			mutator(claims)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "test-key"
		signKey := f.key
		if wrongKey {
			signKey = f.wrongKey
		}
		signed, err := tok.SignedString(signKey)
		if err != nil {
			http.Error(w, "sign failed", http.StatusInternalServerError)
			return
		}
		resp["id_token"] = signed
	}
	writeTestJSON(w, resp)
}

func (f *fakeOIDC) handleUser(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	status, body, username := f.userStatus, f.userBody, f.username
	f.lastPAT = r.Header.Get("Authorization")
	f.lastUserPath = r.URL.Path
	f.mu.Unlock()
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
		writeTestJSON(w, map[string]any{"error": "unavailable"})
		return
	}
	if body != "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
		return
	}
	id := r.URL.Path[len("/v2/users/"):]
	writeTestJSON(w, map[string]any{"user": map[string]any{
		"userId":   id,
		"username": username,
	}})
}

func (f *fakeOIDC) setTokenBehavior(status int, omitIDToken, signWrongKey bool, mutator func(jwt.MapClaims)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenStatus, f.omitIDToken, f.signWrongKey, f.claimsMutator = status, omitIDToken, signWrongKey, mutator
}

func (f *fakeOIDC) setUserBehavior(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.userStatus, f.userBody = status, body
}

func (f *fakeOIDC) setUsername(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.username = name
}

func (f *fakeOIDC) getUsername() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.username
}

func (f *fakeOIDC) getSubject() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.subject
}

func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// new404Server 返回对所有路径返回 404 的测试服务器（discovery 失败路径用）。
func new404Server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.NotFound(w, nil)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// noRedirectClient 返回不跟随重定向的 HTTP 客户端。
func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// authorize 访问授权端点，返回回调 Location 中的 state 与 code。
func (f *fakeOIDC) authorize(t *testing.T, authURL string) (state, code string) {
	t.Helper()
	resp, err := noRedirectClient().Get(authURL)
	if err != nil {
		t.Fatalf("访问授权端点: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("授权端点期望 302，得到 %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("解析回调 Location: %v", err)
	}
	return loc.Query().Get("state"), loc.Query().Get("code")
}
