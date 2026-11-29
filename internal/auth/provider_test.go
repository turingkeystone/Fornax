package auth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testClientID = "test-client-id"

func testConfig(issuer string) Config {
	return Config{
		Issuer:       issuer,
		ClientID:     testClientID,
		RedirectURL:  "https://panel.example.test/api/auth/callback",
		ServicePAT:   "pat-" + strings.Repeat("x", 24), // 测试假值
		LoginFlowTTL: time.Minute,
	}
}

func newTestProvider(t *testing.T, f *fakeOIDC) *provider {
	t.Helper()
	p, err := newProvider(context.Background(), testConfig(f.issuer()).withDefaults(),
		&http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("newProvider: %v", err)
	}
	return p
}

// loginAndAuthorize 发起登录并访问假授权端点，返回 state 与 code。
func loginAndAuthorize(t *testing.T, p *provider, f *fakeOIDC) (state, code string) {
	t.Helper()
	authURL, err := p.loginURL()
	if err != nil {
		t.Fatalf("loginURL: %v", err)
	}
	return f.authorize(t, authURL)
}

func TestPKCES256Correctness(t *testing.T) {
	f := newFakeOIDC(t, testClientID)
	p := newTestProvider(t, f)

	authURL, err := p.loginURL()
	if err != nil {
		t.Fatalf("loginURL: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("解析授权 URL: %v", err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" {
		t.Fatalf("response_type 应为 code: %s", q.Get("response_type"))
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("code_challenge_method 应为 S256: %s", q.Get("code_challenge_method"))
	}
	if q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatal("授权请求缺少 code_challenge/state/nonce")
	}
	if q.Get("client_id") != testClientID {
		t.Fatalf("client_id 不符: %s", q.Get("client_id"))
	}
	if !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("scope 应含 openid: %s", q.Get("scope"))
	}

	state, code := f.authorize(t, authURL)
	// 假 /token 端点独立核验 base64url(sha256(verifier)) == challenge，
	// 交换成功即证明 verifier/challenge 的 S256 正确性。
	tokens, err := p.exchange(context.Background(), state, code)
	if err != nil {
		t.Fatalf("exchange（PKCE 核验应通过）: %v", err)
	}
	if tokens.IDTokenClaims.GetSubject() != f.getSubject() {
		t.Fatalf("subject 不符: %s", tokens.IDTokenClaims.GetSubject())
	}
}

func TestStateOneTimeConsumptionAndReplay(t *testing.T) {
	f := newFakeOIDC(t, testClientID)
	p := newTestProvider(t, f)
	state, code := loginAndAuthorize(t, p, f)

	if _, err := p.exchange(context.Background(), state, code); err != nil {
		t.Fatalf("首次交换: %v", err)
	}
	// 重放同一 state：拒绝。
	if _, err := p.exchange(context.Background(), state, code); err == nil {
		t.Fatal("重放 state 应被拒绝")
	} else if !isInvalidState(err) {
		t.Fatalf("重放应返回 ErrInvalidState，得到 %v", err)
	}
	// 未知 state：拒绝。
	if _, err := p.exchange(context.Background(), "unknown-state", code); !isInvalidState(err) {
		t.Fatalf("未知 state 应返回 ErrInvalidState，得到 %v", err)
	}
}

func TestStateExpiry(t *testing.T) {
	f := newFakeOIDC(t, testClientID)
	cfg := testConfig(f.issuer()).withDefaults()
	cfg.LoginFlowTTL = 30 * time.Millisecond
	p, err := newProvider(context.Background(), cfg, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("newProvider: %v", err)
	}
	state, code := loginAndAuthorize(t, p, f)
	time.Sleep(50 * time.Millisecond)
	if _, err := p.exchange(context.Background(), state, code); !isInvalidState(err) {
		t.Fatalf("过期 state 应返回 ErrInvalidState，得到 %v", err)
	}
}

func TestLoginURLUniqueness(t *testing.T) {
	f := newFakeOIDC(t, testClientID)
	p := newTestProvider(t, f)
	seen := make(map[string]bool)
	for i := 0; i < 8; i++ {
		u, err := p.loginURL()
		if err != nil {
			t.Fatal(err)
		}
		q, _ := url.ParseQuery(strings.SplitN(u, "?", 2)[1])
		for _, k := range []string{"state", "nonce", "code_challenge"} {
			v := q.Get(k)
			if seen[k+":"+v] {
				t.Fatalf("%s 重复: %s", k, v)
			}
			seen[k+":"+v] = true
		}
	}
}

// TestJWKSCacheRevokedKeyRejected 验证复查应修项 R3：官方 NewRemoteKeySet
// 默认缓存永不过期（rp/jwks.go CacheTTL 文档），IdP 移除（撤销/泄露）的
// 签名密钥只要 kid 匹配仍被持续接受。修复后缓存带 TTL：到期刷新即拒绝。
// 修复前运行本测试（无 TTL 覆写、等待后仍接受原密钥）已记录失败。
func TestJWKSCacheRevokedKeyRejected(t *testing.T) {
	oldTTL := jwksCacheTTL
	jwksCacheTTL = 200 * time.Millisecond
	t.Cleanup(func() { jwksCacheTTL = oldTTL })

	f := newFakeOIDC(t, testClientID)
	p := newTestProvider(t, f)
	state, code := loginAndAuthorize(t, p, f)
	if _, err := p.exchange(context.Background(), state, code); err != nil {
		t.Fatalf("首次登录: %v", err)
	}
	fetches := f.getJWKSFetches()
	if fetches == 0 {
		t.Fatal("首次核验应拉取 JWKS")
	}

	// IdP 轮换：JWKS 不再包含原密钥；令牌仍由原密钥签发（泄露密钥滥用场景）。
	f.rotateJWKS()

	// TTL 内：缓存仍有效（有界窗口），不重新拉取。
	state2, code2 := loginAndAuthorize(t, p, f)
	if _, err := p.exchange(context.Background(), state2, code2); err != nil {
		t.Fatalf("缓存 TTL 内应仍用缓存密钥核验: %v", err)
	}
	if f.getJWKSFetches() != fetches {
		t.Fatal("TTL 内不应重新拉取 JWKS")
	}

	// TTL 过期后：刷新拉取新密钥集，原密钥令牌被拒绝。
	time.Sleep(300 * time.Millisecond)
	state3, code3 := loginAndAuthorize(t, p, f)
	_, err := p.exchange(context.Background(), state3, code3)
	if err == nil {
		t.Fatal("JWKS 已移除的密钥不应继续被接受（缓存应到期刷新）")
	}
	if status, ecode := classifyExchangeError(err); status != http.StatusUnauthorized || ecode != "id_token_invalid" {
		t.Fatalf("应映射 401 id_token_invalid，得到 %d %s", status, ecode)
	}
	if f.getJWKSFetches() <= fetches {
		t.Fatal("缓存过期后应重新拉取 JWKS")
	}
}

func TestNonceMismatchRejected(t *testing.T) {
	f := newFakeOIDC(t, testClientID)
	p := newTestProvider(t, f)
	state, code := loginAndAuthorize(t, p, f)
	f.setTokenBehavior(0, false, false, func(c jwt.MapClaims) {
		c["nonce"] = "attacker-chosen-nonce"
	})
	_, err := p.exchange(context.Background(), state, code)
	if err == nil {
		t.Fatal("nonce 不匹配应被拒绝")
	}
	if status, code := classifyExchangeError(err); status != http.StatusUnauthorized || code != "id_token_invalid" {
		t.Fatalf("nonce 不匹配应映射 401 id_token_invalid，得到 %d %s", status, code)
	}
}

func TestIDTokenVerificationFailureMatrix(t *testing.T) {
	cases := []struct {
		name    string
		mutator func(jwt.MapClaims)
	}{
		{"错误 issuer", func(c jwt.MapClaims) { c["iss"] = "https://evil.example.test" }},
		{"错误 audience", func(c jwt.MapClaims) { c["aud"] = "other-client" }},
		{"已过期", func(c jwt.MapClaims) {
			c["exp"] = time.Now().Add(-time.Hour).Unix()
			c["iat"] = time.Now().Add(-2 * time.Hour).Unix()
		}},
		{"缺 nonce", func(c jwt.MapClaims) { delete(c, "nonce") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeOIDC(t, testClientID)
			p := newTestProvider(t, f)
			state, code := loginAndAuthorize(t, p, f)
			f.setTokenBehavior(0, false, false, tc.mutator)
			_, err := p.exchange(context.Background(), state, code)
			if err == nil {
				t.Fatal("核验应失败")
			}
			if status, ecode := classifyExchangeError(err); status != http.StatusUnauthorized || ecode != "id_token_invalid" {
				t.Fatalf("应映射 401 id_token_invalid，得到 %d %s", status, ecode)
			}
		})
	}
	t.Run("坏签名", func(t *testing.T) {
		f := newFakeOIDC(t, testClientID)
		p := newTestProvider(t, f)
		state, code := loginAndAuthorize(t, p, f)
		f.setTokenBehavior(0, false, true, nil)
		_, err := p.exchange(context.Background(), state, code)
		if err == nil {
			t.Fatal("坏签名应被拒绝")
		}
		if status, ecode := classifyExchangeError(err); status != http.StatusUnauthorized || ecode != "id_token_invalid" {
			t.Fatalf("应映射 401 id_token_invalid，得到 %d %s", status, ecode)
		}
	})
}

func TestCodeExchangeFailure(t *testing.T) {
	t.Run("token 端点拒绝", func(t *testing.T) {
		f := newFakeOIDC(t, testClientID)
		p := newTestProvider(t, f)
		state, code := loginAndAuthorize(t, p, f)
		f.setTokenBehavior(http.StatusBadRequest, false, false, nil)
		_, err := p.exchange(context.Background(), state, code)
		if err == nil {
			t.Fatal("token 端点 400 应失败")
		}
		if status, ecode := classifyExchangeError(err); status != http.StatusBadGateway || ecode != "code_exchange_failed" {
			t.Fatalf("应映射 502 code_exchange_failed，得到 %d %s", status, ecode)
		}
	})
	t.Run("缺少 id_token", func(t *testing.T) {
		f := newFakeOIDC(t, testClientID)
		p := newTestProvider(t, f)
		state, code := loginAndAuthorize(t, p, f)
		f.setTokenBehavior(0, true, false, nil)
		_, err := p.exchange(context.Background(), state, code)
		if err == nil {
			t.Fatal("缺少 id_token 应失败")
		}
		if status, ecode := classifyExchangeError(err); status != http.StatusBadGateway || ecode != "code_exchange_failed" {
			t.Fatalf("应映射 502 code_exchange_failed，得到 %d %s", status, ecode)
		}
	})
}

func TestDiscoveryFailure(t *testing.T) {
	t.Run("不可达 issuer", func(t *testing.T) {
		cfg := testConfig("http://127.0.0.1:1").withDefaults()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := newProvider(ctx, cfg, &http.Client{Timeout: 2 * time.Second}); err == nil {
			t.Fatal("不可达 issuer 应 discovery 失败")
		}
	})
	t.Run("discovery 404", func(t *testing.T) {
		srv := new404Server(t)
		cfg := testConfig(srv.URL).withDefaults()
		if _, err := newProvider(context.Background(), cfg, &http.Client{Timeout: 2 * time.Second}); err == nil {
			t.Fatal("discovery 404 应失败")
		}
	})
}

func isInvalidState(err error) bool {
	return errors.Is(err, ErrInvalidState)
}
