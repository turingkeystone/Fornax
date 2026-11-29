// Package auth 实现面板身份与会话（设计 §2.1，任务 F03）：
// ZITADEL OIDC Authorization Code + PKCE 登录、(issuer, subject) 稳定身份、
// ZITADEL User API v2 用户名同步、Controller 自管会话与认证/CSRF 中间件。
//
// 本包只做身份与会话；授权判定（F04）与业务 API 不在范围内。
package auth

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// 默认值（规格见 docs/specs/F03-identity.md）。
const (
	DefaultSessionTTL    = 12 * time.Hour
	DefaultLoginFlowTTL  = 5 * time.Minute
	DefaultHTTPTimeout   = 10 * time.Second
	DefaultCookieName    = "fornax_session"
	DefaultScopes        = "openid profile email"
	defaultLoginRedirect = "/"

	// maxLoginFlowTTL 是 LoginFlowTTL 的校验上限（复查应修项 R1）：
	// 超大 TTL 会放大 state 内存存储的稳态规模，授权流程正常在数分钟内完成。
	maxLoginFlowTTL = 30 * time.Minute
)

// Config 是身份与会话配置。凭据（ClientSecret、ServicePAT）只经配置注入，
// 任何日志与错误输出不得包含其值。
type Config struct {
	// Issuer 为 ZITADEL 实例的 OIDC issuer URL（同时作为 User API v2 基地址）。
	Issuer string
	// ClientID 为 ZITADEL 应用客户端 ID。
	ClientID string
	// ClientSecret 可选；ZITADEL public 客户端（仅 PKCE）可为空。
	ClientSecret string
	// RedirectURL 为回调地址，必须与 ZITADEL 应用登记一致；
	// 未配置 PublicURL 时其 scheme://host 作为 CSRF Origin 校验的允许来源。
	RedirectURL string
	// PublicURL 为外部公开访问基址（F19 入口形态变更，如 https://panel.example.com，
	// 可带端口）。非空时优先作为公开来源（CSRF Origin 全等校验）与 Cookie Secure
	// 判定依据；空则回退 RedirectURL 推导（兼容既有部署）。
	PublicURL string
	// Scopes 为授权请求 scope，默认 openid profile email。
	Scopes []string
	// ServicePAT 为服务用户 Personal Access Token，用于 User API v2 GetUserByID。
	ServicePAT string
	// BootstrapAdminSubjects 为首任平台管理员自举清单（F19-fix，逗号分隔
	// ZITADEL subject，可含 issuer 限定 "issuer|subject" 形式；缺省空=不生效）。
	// 部署期信任根：仅部署管理员可设置；命中身份的登录在 upsert 后同事务授予
	// platform_admin 并写 bootstrap_admin 审计（幂等）。授予后从清单移除不影响
	// 已授予授权，撤销走正常授权管理 API（撤销前须先移除清单条目并重启，
	// 否则下次登录再次自举）。配置变更重启生效。语义详见 bootstrap.go。
	BootstrapAdminSubjects string

	SessionTTL   time.Duration
	LoginFlowTTL time.Duration
	HTTPTimeout  time.Duration
	CookieName   string
}

// withDefaults 返回填充默认值后的配置副本。
func (c Config) withDefaults() Config {
	if len(c.Scopes) == 0 {
		c.Scopes = strings.Fields(DefaultScopes)
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = DefaultSessionTTL
	}
	if c.LoginFlowTTL <= 0 {
		c.LoginFlowTTL = DefaultLoginFlowTTL
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = DefaultHTTPTimeout
	}
	if c.CookieName == "" {
		c.CookieName = DefaultCookieName
	}
	return c
}

// validate 校验必需项与取值合法性。错误信息只含配置项名，不含配置值。
func (c Config) validate() error {
	var missing []string
	if c.Issuer == "" {
		missing = append(missing, "Issuer")
	}
	if c.ClientID == "" {
		missing = append(missing, "ClientID")
	}
	if c.RedirectURL == "" {
		missing = append(missing, "RedirectURL")
	}
	if c.ServicePAT == "" {
		missing = append(missing, "ServicePAT")
	}
	if len(missing) > 0 {
		return fmt.Errorf("auth: 缺少必需配置: %s", strings.Join(missing, ", "))
	}
	for _, item := range []struct{ name, value string }{
		{"Issuer", c.Issuer},
		{"RedirectURL", c.RedirectURL},
	} {
		u, err := url.Parse(item.value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("auth: %s 必须为绝对 http(s) URL", item.name)
		}
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("auth: PublicURL 必须为绝对 http(s) URL")
		}
	}
	if c.SessionTTL <= 0 || c.LoginFlowTTL <= 0 || c.HTTPTimeout <= 0 {
		return fmt.Errorf("auth: SessionTTL/LoginFlowTTL/HTTPTimeout 必须为正")
	}
	if c.LoginFlowTTL > maxLoginFlowTTL {
		return fmt.Errorf("auth: LoginFlowTTL 超出上限")
	}
	return nil
}

// publicOrigin 推导 CSRF 允许来源（scheme://host[:port]）：
// 优先取 PublicURL（外部公开基址），未配置时回退 RedirectURL（兼容既有部署）。
func (c Config) publicOrigin() string {
	u, err := url.Parse(c.publicBase())
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// publicBase 返回公开基址配置值（PublicURL 优先，回退 RedirectURL）。
func (c Config) publicBase() string {
	if c.PublicURL != "" {
		return c.PublicURL
	}
	return c.RedirectURL
}

// cookieSecure 由公开基址 scheme 决定（F19 入口形态变更）：https → true，
// http → false（明文外部访问，启动侧另行告警）；解析失败保守取 true。
func (c Config) cookieSecure() bool {
	u, err := url.Parse(c.publicBase())
	return err != nil || u.Scheme != "http"
}
