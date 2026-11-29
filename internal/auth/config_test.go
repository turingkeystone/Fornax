package auth

import (
	"testing"
	"time"
)

// TestLoginFlowTTLUpperBound 验证复查应修项 R1：LoginFlowTTL 应有合理上限，
// 防止超大 TTL 放大 state 内存存储规模。错误信息只含配置项名。
func TestLoginFlowTTLUpperBound(t *testing.T) {
	cfg := testConfig("https://id.example.test").withDefaults()
	cfg.LoginFlowTTL = 24 * time.Hour
	if err := cfg.validate(); err == nil {
		t.Fatal("超大 LoginFlowTTL 应校验失败")
	}
	cfg.LoginFlowTTL = 30 * time.Minute
	if err := cfg.validate(); err != nil {
		t.Fatalf("上限内的 LoginFlowTTL 应合法: %v", err)
	}
}

// TestPublicOriginPrefersPublicURL 验证 F19 入口形态变更：公开来源优先取
// PublicURL（外部公开基址），未配置时回退 RedirectURL（兼容既有部署）。
func TestPublicOriginPrefersPublicURL(t *testing.T) {
	cfg := testConfig("https://id.example.test")
	if got := cfg.publicOrigin(); got != "https://panel.example.test" {
		t.Fatalf("未配置 PublicURL 应回退 RedirectURL origin，得到 %s", got)
	}
	cfg.PublicURL = "https://public.example.test:8443"
	if got := cfg.publicOrigin(); got != "https://public.example.test:8443" {
		t.Fatalf("PublicURL 应优先作为公开来源，得到 %s", got)
	}
	cfg.PublicURL = "http://public.example.test/"
	if got := cfg.publicOrigin(); got != "http://public.example.test" {
		t.Fatalf("公开来源应为 scheme://host，得到 %s", got)
	}
}

// TestCookieSecureByPublicScheme 验证 Cookie Secure 由公开基址 scheme 决定：
// https → true、http → false；解析失败保守取 true。
func TestCookieSecureByPublicScheme(t *testing.T) {
	cfg := testConfig("https://id.example.test")
	if !cfg.cookieSecure() {
		t.Fatal("https 公开基址 Cookie 应带 Secure")
	}
	cfg.PublicURL = "http://panel.example.test"
	if cfg.cookieSecure() {
		t.Fatal("http 公开基址 Cookie 不应带 Secure")
	}
	cfg.PublicURL = "https://panel.example.test"
	if !cfg.cookieSecure() {
		t.Fatal("https PublicURL 应带 Secure")
	}
	cfg.PublicURL = ""
	cfg.RedirectURL = "http://panel.example.test/api/auth/callback"
	if cfg.cookieSecure() {
		t.Fatal("回退 RedirectURL 为 http 时同样不应带 Secure")
	}
	cfg.RedirectURL = "://bad-url"
	if !cfg.cookieSecure() {
		t.Fatal("解析失败应保守取 Secure=true")
	}
}

// TestPublicURLValidation 验证 PublicURL 非空时须为绝对 http(s) URL。
func TestPublicURLValidation(t *testing.T) {
	cfg := testConfig("https://id.example.test").withDefaults()
	cfg.PublicURL = "not-a-url"
	if err := cfg.validate(); err == nil {
		t.Fatal("非法 PublicURL 应校验失败")
	}
	cfg.PublicURL = "ftp://panel.example.test"
	if err := cfg.validate(); err == nil {
		t.Fatal("非 http(s) PublicURL 应校验失败")
	}
	cfg.PublicURL = "https://panel.example.test:8443"
	if err := cfg.validate(); err != nil {
		t.Fatalf("合法 PublicURL 应通过: %v", err)
	}
}
