package main

import (
	"flag"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/proxy"
)

// config 是 controller 运行配置。来源优先级：flag > 环境变量 > 默认值。
// 凭据（数据库口令、ClientSecret、服务 PAT、凭据加密主密钥）只经配置注入，
// 错误与日志只引用配置项名，绝不输出其值。
type config struct {
	ShowVersion bool
	// CARotate 为 F22 CA 信任根轮换一次性模式：替换信任根后退出，不启动
	// 监听（仅需 database-url 与 credential-master-key，runbook 见
	// docs/deployment/ca-rotation.md）。
	CARotate bool
	// CARotateOut 为轮换后新 CA 公共证书 PEM 的输出文件路径（可选；
	// 空则打印到 stdout，供带外分发给节点）。
	CARotateOut     string
	ListenAddr      string
	DatabaseURL     string
	Auth            auth.Config
	ShutdownTimeout time.Duration

	// PublicURL 为外部公开访问基址（F19 入口形态变更，形如
	// https://panel.example.com，可带端口）：面板经部署者自备的外部反代访问，
	// TLS 在反代终止。用于 host 校验、CSRF 公开来源与 Cookie Secure 判定；
	// 未设置时兼容沿用从 redirect-url 推导公开来源的既有行为。
	PublicURL string
	// TrustedProxies 为可信反代网段（CIDR，可多个）；缺省空 = 不信任任何反代，
	// 忽略全部 X-Forwarded-* 头。只作用于面板 HTTP 监听。
	TrustedProxies []*net.IPNet

	// CredentialMasterKey 为凭据加密主密钥（F06，32 字节 base64/hex），
	// 只经配置注入，与数据库分别保管，绝不入库、不入日志。
	CredentialMasterKey string
	// TLSDNSNames 承载 Controller 服务端证书的 SAN 清单（F06 签发，F07 监听使用；
	// IP 字面量签入 IP SAN、域名签入 DNS SAN，签发时分类）。可选覆盖
	// （-tls-dns-names / FNX_TLS_DNS_NAMES，空格分隔，可多个，IP/域名混合）；
	// 未设置时由 -controller-addr 列表各项 host 推导（去重保序）。
	TLSDNSNames []string

	// EnrollmentListenAddr 为注册/恢复 TLS 入口监听地址（F07，仅服务端 TLS）。
	EnrollmentListenAddr string
	// ManagementListenAddr 为管理 mTLS 入口监听地址（F07，续期 + F08 gRPC）。
	ManagementListenAddr string
	// ControllerAddr 为向 Agent 通告的管理入口地址（配置包内容，F07），
	// 取 -controller-addr 列表第一项（规整为可拨号的 host:port，裸 host 补
	// ManagementListenAddr 的端口）；列表未设置时取 ManagementListenAddr。
	ControllerAddr string

	// InternalListenAddr 为内部 dispatch 端点监听地址（F09，仅内部网络/环回可达，
	// 非面板 API）；Worker 跨进程分发经此交由 nodehub 流下发。
	InternalListenAddr string
	// InternalToken 为内部 dispatch 端点共享密钥（F09，只经配置注入，不入仓库/日志）。
	InternalToken string
	// EnableDispatchLoop 启用 Controller 内嵌任务领取/分发循环（F08 临时态，F09
	// 缺省关闭，由独立 cmd/worker 领取分发；单进程部署可开启，进程职责须单一）。
	EnableDispatchLoop bool

	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration

	// ImageCatalogTTL 为镜像目录缓存有效期（F16-fix，设计 §7.1）；
	// 缺省 10 分钟，来源拉取失败返回明确错误不以过期数据冒充。
	ImageCatalogTTL time.Duration

	// MetricsRetention 为指标采样保留期（F18，设计 §10.1）；缺省 7 天。
	MetricsRetention time.Duration
	// RetentionCleanupInterval 为指标采样保留清理周期（F18）；缺省 1 小时。
	// 会话保留清理（F22-fix 承接 F03-R5）共用本周期。
	RetentionCleanupInterval time.Duration
	// SessionRetention 为过期/撤销会话行清理宽限期（F22-fix 承接 F03-R5）；
	// 缺省 24 小时。宽限期内过期/撤销的行保留供排查追溯。
	SessionRetention time.Duration
	// AlertEvalInterval 为告警周期巡检间隔（F18，指标入库即时评估之外的兜底）；缺省 30 秒。
	AlertEvalInterval time.Duration
}

// envName 与 flag 名的对应关系（环境变量统一 FNX_ 前缀）。
var envNames = map[string]string{
	"listen":                   "FNX_LISTEN_ADDR",
	"database-url":             "FNX_DATABASE_URL",
	"public-url":               "FNX_PUBLIC_URL",
	"trusted-proxies":          "FNX_TRUSTED_PROXIES",
	"issuer":                   "FNX_ZITADEL_ISSUER",
	"client-id":                "FNX_ZITADEL_CLIENT_ID",
	"client-secret":            "FNX_ZITADEL_CLIENT_SECRET",
	"redirect-url":             "FNX_ZITADEL_REDIRECT_URL",
	"service-pat":              "FNX_ZITADEL_SERVICE_PAT",
	"bootstrap-admin-subjects": "FNX_BOOTSTRAP_ADMIN_SUBJECTS",
	"session-ttl":              "FNX_SESSION_TTL",
	"login-flow-ttl":           "FNX_LOGIN_FLOW_TTL",
	"oidc-scopes":              "FNX_OIDC_SCOPES",
	"http-timeout":             "FNX_HTTP_TIMEOUT",
	"shutdown-timeout":         "FNX_SHUTDOWN_TIMEOUT",

	"credential-master-key": "FNX_CREDENTIAL_MASTER_KEY",
	"tls-dns-names":         "FNX_TLS_DNS_NAMES",

	"enrollment-listen": "FNX_ENROLLMENT_LISTEN_ADDR",
	"management-listen": "FNX_MANAGEMENT_LISTEN_ADDR",
	"controller-addr":   "FNX_CONTROLLER_ADDR",

	"internal-listen":      "FNX_INTERNAL_LISTEN_ADDR",
	"internal-token":       "FNX_INTERNAL_TOKEN",
	"enable-dispatch-loop": "FNX_ENABLE_DISPATCH_LOOP",

	"image-catalog-ttl": "FNX_IMAGE_CATALOG_TTL",

	"metrics-retention":          "FNX_METRICS_RETENTION",
	"retention-cleanup-interval": "FNX_RETENTION_CLEANUP_INTERVAL",
	"session-retention":          "FNX_SESSION_RETENTION",
	"alert-eval-interval":        "FNX_ALERT_EVAL_INTERVAL",
}

// loadConfig 解析 flag 与环境变量并校验。getenv 便于测试注入。
func loadConfig(args []string, getenv func(string) string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印构建版本信息并退出")
	fs.BoolVar(&cfg.CARotate, "ca-rotate", false, "一次性模式：轮换 CA 信任根后退出（F22；仅需 -database-url 与 -credential-master-key）")
	fs.StringVar(&cfg.CARotateOut, "ca-rotate-out", "", "CA 轮换后新 CA 公共证书 PEM 输出文件路径（可选，缺省打印到 stdout）")
	fs.StringVar(&cfg.ListenAddr, "listen", "127.0.0.1:8080", "HTTP 监听地址")
	fs.StringVar(&cfg.DatabaseURL, "database-url", "", "PostgreSQL 连接串（必需）")
	fs.StringVar(&cfg.PublicURL, "public-url", "", "外部公开访问基址（形如 https://panel.example.com，可带端口；TLS 由部署者外部反代终止）")
	trustedProxies := fs.String("trusted-proxies", "", "可信反代网段（CIDR 或裸 IP，逗号/空格分隔；缺省空=不信任任何反代头）")
	fs.StringVar(&cfg.Auth.Issuer, "issuer", "", "ZITADEL OIDC issuer URL（必需）")
	fs.StringVar(&cfg.Auth.ClientID, "client-id", "", "ZITADEL 应用客户端 ID（必需）")
	fs.StringVar(&cfg.Auth.ClientSecret, "client-secret", "", "ZITADEL 客户端密钥（public 客户端可省略）")
	fs.StringVar(&cfg.Auth.RedirectURL, "redirect-url", "", "OIDC 回调地址（可选；未设置时由 -public-url 推导 <public-url>/api/auth/callback）")
	fs.StringVar(&cfg.Auth.ServicePAT, "service-pat", "", "ZITADEL 服务用户 PAT（必需）")
	fs.StringVar(&cfg.Auth.BootstrapAdminSubjects, "bootstrap-admin-subjects", "",
		"首管理员自举清单（逗号分隔 ZITADEL subject，可含 issuer|subject 限定；缺省空=不生效；部署期信任根，仅部署管理员可设置）")
	sessionTTL := fs.Duration("session-ttl", auth.DefaultSessionTTL, "会话有效期")
	flowTTL := fs.Duration("login-flow-ttl", auth.DefaultLoginFlowTTL, "登录流程 state 有效期")
	scopes := fs.String("oidc-scopes", auth.DefaultScopes, "OIDC scope（空格分隔）")
	httpTimeout := fs.Duration("http-timeout", auth.DefaultHTTPTimeout, "OIDC/User API 出站请求超时")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", 10*time.Second, "优雅退出超时")
	fs.DurationVar(&cfg.ReadHeaderTimeout, "read-header-timeout", 5*time.Second, "HTTP 读请求头超时")
	fs.DurationVar(&cfg.ReadTimeout, "read-timeout", 15*time.Second, "HTTP 读请求超时")
	fs.DurationVar(&cfg.WriteTimeout, "write-timeout", 30*time.Second, "HTTP 写响应超时")
	fs.DurationVar(&cfg.IdleTimeout, "idle-timeout", 60*time.Second, "HTTP 空闲连接超时")
	fs.StringVar(&cfg.CredentialMasterKey, "credential-master-key", "", "凭据加密主密钥（32 字节 base64/hex，必需）")
	tlsDNSNames := fs.String("tls-dns-names", "", "Controller 服务端证书 SAN（IP 或域名，空格分隔；可选覆盖，缺省由 -controller-addr 列表各项 host 推导）")
	fs.StringVar(&cfg.EnrollmentListenAddr, "enrollment-listen", "127.0.0.1:8443", "注册/恢复 TLS 入口监听地址（仅服务端 TLS）")
	fs.StringVar(&cfg.ManagementListenAddr, "management-listen", "127.0.0.1:9443", "管理 mTLS 入口监听地址（续期 + gRPC）")
	controllerAddr := fs.String("controller-addr", "", "向 Agent 通告的管理入口地址列表（逗号/空格分隔，每项 host:port 或裸 host；第一项为通告地址，裸 host 补 -management-listen 的端口；未设置 -tls-dns-names 时全部项 host 推导为证书 SAN，IP/域名分别签入 IP/DNS SAN）")
	fs.StringVar(&cfg.InternalListenAddr, "internal-listen", "127.0.0.1:9080", "内部 dispatch 端点监听地址（仅内部网络/环回）")
	fs.StringVar(&cfg.InternalToken, "internal-token", "", "内部 dispatch 端点共享密钥（必需）")
	fs.BoolVar(&cfg.EnableDispatchLoop, "enable-dispatch-loop", false, "启用 Controller 内嵌任务领取/分发循环（缺省关闭，由独立 worker 分发）")
	fs.DurationVar(&cfg.ImageCatalogTTL, "image-catalog-ttl", 10*time.Minute, "镜像目录缓存有效期（F16-fix）")
	fs.DurationVar(&cfg.MetricsRetention, "metrics-retention", 7*24*time.Hour, "指标采样保留期（F18）")
	fs.DurationVar(&cfg.RetentionCleanupInterval, "retention-cleanup-interval", time.Hour, "指标采样保留清理周期（F18；会话保留清理共用）")
	fs.DurationVar(&cfg.SessionRetention, "session-retention", auth.DefaultSessionRetention, "过期/撤销会话行清理宽限期（F22-fix 承接 F03-R5）")
	fs.DurationVar(&cfg.AlertEvalInterval, "alert-eval-interval", 30*time.Second, "告警周期巡检间隔（F18）")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}

	// 未显式设置的 flag 回退到环境变量。
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var envErrs []string
	for name, env := range envNames {
		if set[name] {
			continue
		}
		v := getenv(env)
		if v == "" {
			continue
		}
		if err := fs.Set(name, v); err != nil {
			envErrs = append(envErrs, fmt.Sprintf("%s 取值非法", env))
		}
	}
	if len(envErrs) > 0 {
		return config{}, fmt.Errorf("controller: %s", strings.Join(envErrs, "; "))
	}
	cfg.Auth.SessionTTL = *sessionTTL
	cfg.Auth.LoginFlowTTL = *flowTTL
	cfg.Auth.HTTPTimeout = *httpTimeout
	cfg.Auth.Scopes = strings.Fields(*scopes)
	cfg.TLSDNSNames = strings.Fields(*tlsDNSNames)
	// -controller-addr 为地址列表（逗号/空格分隔，每项 host:port 或裸 host）：
	// 第一项是向 Agent 通告的管理入口（须可拨号 host:port，裸 host 补
	// -management-listen 的端口）；全部项 host 去重保序作为服务端证书 SAN 来源
	// （IP 字面量签入 IP SAN、域名签入 DNS SAN，签发时分类）。
	// 任一项非法即启动失败，错误只列配置项名，不回显取值。
	var sanHosts []string
	entries := strings.Fields(strings.ReplaceAll(*controllerAddr, ",", " "))
	if len(entries) > 0 {
		seen := make(map[string]bool)
		for i, entry := range entries {
			host, port, err := parseAddrEntry(entry)
			if err != nil {
				return config{}, fmt.Errorf("controller: -controller-addr（%s）含非法地址项", envNames["controller-addr"])
			}
			if i == 0 {
				if port == "" {
					_, port, err = parseAddrEntry(cfg.ManagementListenAddr)
					if err != nil || port == "" {
						return config{}, fmt.Errorf("controller: -controller-addr（%s）第一项为裸 host，且 -management-listen（%s）无法提供端口",
							envNames["controller-addr"], envNames["management-listen"])
					}
				}
				// IPv6 字面量重新加方括号，其余 host:port 原样。
				cfg.ControllerAddr = net.JoinHostPort(host, port)
			}
			if !seen[host] {
				seen[host] = true
				sanHosts = append(sanHosts, host)
			}
		}
	} else {
		// 列表未设置：沿用现状，通告地址回退管理入口监听地址，
		// SAN 由其 host 推导（恰一个）。
		cfg.ControllerAddr = cfg.ManagementListenAddr
		host, _, err := parseAddrEntry(cfg.ControllerAddr)
		if err != nil {
			return config{}, fmt.Errorf("controller: -controller-addr（%s）未设置，且 -management-listen（%s）非法，无法推导服务端证书 SAN",
				envNames["controller-addr"], envNames["management-listen"])
		}
		sanHosts = []string{host}
	}
	// SAN 可选覆盖：显式 -tls-dns-names 优先（可多个，IP/域名混合）；
	// 未设置时用 controller-addr 列表推导的 host 列表。
	if len(cfg.TLSDNSNames) == 0 {
		cfg.TLSDNSNames = sanHosts
	}
	trusted, err := proxy.ParseTrustedProxies(*trustedProxies)
	if err != nil {
		return config{}, fmt.Errorf("controller: -trusted-proxies（%s）非法: %v", envNames["trusted-proxies"], err)
	}
	cfg.TrustedProxies = trusted
	// 回调地址可选：未显式设置时由公开基址推导（显式值优先）；
	// 两者都缺在 validate 中报错并列出配置项名。
	if cfg.Auth.RedirectURL == "" && cfg.PublicURL != "" {
		cfg.Auth.RedirectURL = strings.TrimSuffix(cfg.PublicURL, "/") + "/api/auth/callback"
	}
	cfg.Auth.PublicURL = cfg.PublicURL

	if cfg.ShowVersion {
		return cfg, nil
	}
	if cfg.CARotate {
		// 一次性轮换模式不启动监听/OIDC，仅要求数据库与主密钥（与 -version
		// 同样在完整校验前分流；错误只含配置项名，不回显取值）。
		var missing []string
		if cfg.DatabaseURL == "" {
			missing = append(missing, fmt.Sprintf("-database-url（或 %s）", envNames["database-url"]))
		}
		if cfg.CredentialMasterKey == "" {
			missing = append(missing, fmt.Sprintf("-credential-master-key（或 %s）", envNames["credential-master-key"]))
		}
		if len(missing) > 0 {
			return config{}, fmt.Errorf("controller: -ca-rotate 缺少必需配置: %s", strings.Join(missing, ", "))
		}
		return cfg, nil
	}
	if err := cfg.validate(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// parseAddrEntry 解析单个地址项（-controller-addr 列表项 / 监听地址）：
// host:port 拆出 host 与 port（端口须为数字），IPv6 字面量去方括号；
// 裸 host（无端口）原样取 host、port 为空。形式非法（空 host、空/非数字端口、
// 带 scheme 或路径分隔符、方括号仅用于 IPv6 等）返回错误，
// 由调用方以配置项名报错，不回显取值。
func parseAddrEntry(entry string) (host, port string, err error) {
	invalid := fmt.Errorf("地址形式非法")
	if entry == "" {
		return "", "", invalid
	}
	// 裸 IP 字面量（IPv4/IPv6，无端口、无方括号）。
	if net.ParseIP(entry) != nil {
		return entry, "", nil
	}
	host = entry
	if h, p, splitErr := net.SplitHostPort(entry); splitErr == nil {
		if p == "" || strings.ContainsFunc(p, func(r rune) bool { return r < '0' || r > '9' }) {
			return "", "", invalid
		}
		host, port = h, p
	} else if strings.HasPrefix(entry, "[") && strings.HasSuffix(entry, "]") {
		host = entry[1 : len(entry)-1]
	}
	// 方括号仅用于 IPv6 字面量。
	if strings.HasPrefix(entry, "[") && net.ParseIP(host) == nil {
		return "", "", invalid
	}
	if host == "" {
		return "", "", invalid
	}
	// IP 字面量（含 IPv6 的冒号）直接放行；其余按主机名检查非法字符。
	if net.ParseIP(host) != nil {
		return host, port, nil
	}
	if strings.ContainsAny(host, ":/\\@ \t") {
		return "", "", invalid
	}
	return host, port, nil
}

// validate 校验必需项与取值。错误只含配置项名（flag 名与对应环境变量名）。
func (c config) validate() error {
	var missing []string
	for _, item := range []struct{ flagName, value string }{
		{"database-url", c.DatabaseURL},
		{"issuer", c.Auth.Issuer},
		{"client-id", c.Auth.ClientID},
		{"service-pat", c.Auth.ServicePAT},
		{"credential-master-key", c.CredentialMasterKey},
		{"internal-token", c.InternalToken},
	} {
		if item.value == "" {
			missing = append(missing, fmt.Sprintf("-%s（或 %s）", item.flagName, envNames[item.flagName]))
		}
	}
	// 回调地址与公开基址至少配置一项：redirect-url 未显式设置时已由
	// public-url 推导（loadConfig）；两者都缺即无法确定公开来源。
	if c.Auth.RedirectURL == "" {
		missing = append(missing,
			fmt.Sprintf("-public-url（或 %s）", envNames["public-url"]),
			fmt.Sprintf("-redirect-url（或 %s）", envNames["redirect-url"]))
	}
	if len(missing) > 0 {
		return fmt.Errorf("controller: 缺少必需配置: %s", strings.Join(missing, ", "))
	}
	// 公开基址：绝对 http(s) URL，host 非空，path 只允许空或 /，不得带 query/fragment。
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Opaque != "" {
			return fmt.Errorf("controller: -public-url（%s）必须为绝对 http(s) URL", envNames["public-url"])
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
			return fmt.Errorf("controller: -public-url（%s）只允许 scheme://host[:port]，不得带路径（/ 除外）、query 或 fragment", envNames["public-url"])
		}
	}
	for _, item := range []struct{ flagName, value string }{
		{"issuer", c.Auth.Issuer},
		{"redirect-url", c.Auth.RedirectURL},
	} {
		u, err := url.Parse(item.value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("controller: -%s（%s）必须为绝对 http(s) URL", item.flagName, envNames[item.flagName])
		}
	}
	// 自举清单非法时启动失败（fail-fast；auth.NewHandler 同样校验，纵深防御）。
	if _, err := auth.ParseBootstrapAdmins(c.Auth.BootstrapAdminSubjects); err != nil {
		return fmt.Errorf("controller: -bootstrap-admin-subjects（%s）非法: %v",
			envNames["bootstrap-admin-subjects"], err)
	}
	for _, item := range []struct {
		name  string
		value time.Duration
	}{
		{"session-ttl", c.Auth.SessionTTL},
		{"login-flow-ttl", c.Auth.LoginFlowTTL},
		{"http-timeout", c.Auth.HTTPTimeout},
		{"shutdown-timeout", c.ShutdownTimeout},
		{"image-catalog-ttl", c.ImageCatalogTTL},
		{"metrics-retention", c.MetricsRetention},
		{"retention-cleanup-interval", c.RetentionCleanupInterval},
		{"session-retention", c.SessionRetention},
		{"alert-eval-interval", c.AlertEvalInterval},
	} {
		if item.value <= 0 {
			return fmt.Errorf("controller: -%s（%s）必须为正", item.name, envNames[item.name])
		}
	}
	if c.ListenAddr == "" {
		return fmt.Errorf("controller: -listen（%s）不能为空", envNames["listen"])
	}
	if len(c.TLSDNSNames) == 0 {
		return fmt.Errorf("controller: -tls-dns-names（%s）不能为空", envNames["tls-dns-names"])
	}
	for _, item := range []struct{ flagName, value string }{
		{"enrollment-listen", c.EnrollmentListenAddr},
		{"management-listen", c.ManagementListenAddr},
		{"controller-addr", c.ControllerAddr},
		{"internal-listen", c.InternalListenAddr},
	} {
		if item.value == "" {
			return fmt.Errorf("controller: -%s（%s）不能为空", item.flagName, envNames[item.flagName])
		}
	}
	return nil
}
