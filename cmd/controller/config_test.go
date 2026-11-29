package main

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/auth"
)

func envFromMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// testMasterKeyB64 生成测试用随机主密钥（真实凭据不入仓库）。
func testMasterKeyB64(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func validEnv() map[string]string {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return map[string]string{
		"FNX_DATABASE_URL":          "postgres://u:p@127.0.0.1:5432/db?sslmode=disable",
		"FNX_ZITADEL_ISSUER":        "https://id.example.test",
		"FNX_ZITADEL_CLIENT_ID":     "client-1",
		"FNX_ZITADEL_REDIRECT_URL":  "https://panel.example.test/api/auth/callback",
		"FNX_ZITADEL_SERVICE_PAT":   "pat-" + strings.Repeat("z", 32),
		"FNX_CREDENTIAL_MASTER_KEY": base64.StdEncoding.EncodeToString(key),
		"FNX_INTERNAL_TOKEN":        "internal-" + strings.Repeat("k", 24),
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(nil, envFromMap(validEnv()))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" {
		t.Fatalf("默认监听地址不符: %s", cfg.ListenAddr)
	}
	if cfg.Auth.SessionTTL != auth.DefaultSessionTTL || cfg.Auth.LoginFlowTTL != auth.DefaultLoginFlowTTL {
		t.Fatalf("默认 TTL 不符: %+v", cfg.Auth)
	}
	if cfg.Auth.HTTPTimeout != auth.DefaultHTTPTimeout || cfg.ShutdownTimeout != 10*time.Second {
		t.Fatalf("默认超时不符: %+v", cfg)
	}
	if strings.Join(cfg.Auth.Scopes, " ") != auth.DefaultScopes {
		t.Fatalf("默认 scopes 不符: %v", cfg.Auth.Scopes)
	}
	if cfg.ReadHeaderTimeout <= 0 || cfg.ReadTimeout <= 0 || cfg.WriteTimeout <= 0 || cfg.IdleTimeout <= 0 {
		t.Fatal("HTTP 超时应为正")
	}
	// 缺省 SAN 由管理入口监听地址（controller-addr 回退来源）的 host 推导。
	if strings.Join(cfg.TLSDNSNames, " ") != "127.0.0.1" {
		t.Fatalf("默认 TLS SAN 应推导自管理入口 host: %v", cfg.TLSDNSNames)
	}
	if cfg.EnrollmentListenAddr != "127.0.0.1:8443" || cfg.ManagementListenAddr != "127.0.0.1:9443" {
		t.Fatalf("默认节点入口监听地址不符: %s %s", cfg.EnrollmentListenAddr, cfg.ManagementListenAddr)
	}
	if cfg.ControllerAddr != cfg.ManagementListenAddr {
		t.Fatalf("缺省通告地址应取管理入口: %s", cfg.ControllerAddr)
	}
	// F09：内部 dispatch 端点缺省环回监听；内嵌领取循环缺省关闭。
	if cfg.InternalListenAddr != "127.0.0.1:9080" {
		t.Fatalf("默认内部监听地址不符: %s", cfg.InternalListenAddr)
	}
	if cfg.EnableDispatchLoop {
		t.Fatal("内嵌领取循环应缺省关闭")
	}
	if cfg.InternalToken == "" {
		t.Fatal("内部共享密钥应经配置注入")
	}
}

func TestLoadConfigInternalDispatch(t *testing.T) {
	env := validEnv()
	env["FNX_INTERNAL_LISTEN_ADDR"] = "127.0.0.1:19080"
	env["FNX_ENABLE_DISPATCH_LOOP"] = "true"
	cfg, err := loadConfig(nil, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.InternalListenAddr != "127.0.0.1:19080" || !cfg.EnableDispatchLoop {
		t.Fatalf("内部 dispatch 配置解析不符: %s %v", cfg.InternalListenAddr, cfg.EnableDispatchLoop)
	}
	// 缺内部共享密钥启动失败。
	missing := validEnv()
	delete(missing, "FNX_INTERNAL_TOKEN")
	if _, err := loadConfig(nil, envFromMap(missing)); err == nil || !strings.Contains(err.Error(), "internal-token") {
		t.Fatalf("缺内部密钥应启动失败并引用项名，得到 %v", err)
	}
	// 空内部监听地址启动失败。
	if _, err := loadConfig([]string{"-internal-listen", ""}, envFromMap(validEnv())); err == nil {
		t.Fatal("内部监听地址为空应启动失败")
	}
}

func TestLoadConfigNodeListeners(t *testing.T) {
	env := validEnv()
	env["FNX_ENROLLMENT_LISTEN_ADDR"] = "127.0.0.1:18443"
	env["FNX_MANAGEMENT_LISTEN_ADDR"] = "127.0.0.1:19443"
	env["FNX_CONTROLLER_ADDR"] = "ctrl.example.test:19443"
	cfg, err := loadConfig(nil, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.EnrollmentListenAddr != "127.0.0.1:18443" || cfg.ManagementListenAddr != "127.0.0.1:19443" {
		t.Fatalf("节点入口监听地址解析不符: %s %s", cfg.EnrollmentListenAddr, cfg.ManagementListenAddr)
	}
	if cfg.ControllerAddr != "ctrl.example.test:19443" {
		t.Fatalf("通告地址解析不符: %s", cfg.ControllerAddr)
	}
	if strings.Join(cfg.TLSDNSNames, " ") != "ctrl.example.test" {
		t.Fatalf("DNS SAN 应推导自通告地址 host: %v", cfg.TLSDNSNames)
	}
	// 空监听地址启动失败（flag 显式置空）。
	for _, flagName := range []string{"-enrollment-listen", "-management-listen"} {
		if _, err := loadConfig([]string{flagName, ""}, envFromMap(validEnv())); err == nil {
			t.Fatalf("%s 为空应启动失败", flagName)
		}
	}
}

// TestLoadConfigTLSDNSNames 钉住 SAN 可选覆盖语义：缺省由 controller-addr
// 列表各项 host 推导（列表未设置时回退 management-listen），显式值优先
// （可多个，空格分隔，IP/域名混合）。
func TestLoadConfigTLSDNSNames(t *testing.T) {
	t.Run("缺省推导自管理入口回退", func(t *testing.T) {
		cfg, err := loadConfig(nil, envFromMap(validEnv()))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "127.0.0.1" {
			t.Fatalf("缺省应推导 management-listen host: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("推导发生在 controller-addr 回退之后", func(t *testing.T) {
		env := validEnv()
		env["FNX_MANAGEMENT_LISTEN_ADDR"] = "192.168.1.10:9443"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "192.168.1.10:9443" {
			t.Fatalf("通告地址应回退管理入口: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "192.168.1.10" {
			t.Fatalf("DNS SAN 应推导回退后的 host: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("host:port 与裸 host", func(t *testing.T) {
		for _, addr := range []string{"control.example.test:9443", "control.example.test"} {
			env := validEnv()
			env["FNX_CONTROLLER_ADDR"] = addr
			cfg, err := loadConfig(nil, envFromMap(env))
			if err != nil {
				t.Fatalf("loadConfig(%s): %v", addr, err)
			}
			if strings.Join(cfg.TLSDNSNames, " ") != "control.example.test" {
				t.Fatalf("地址 %s 应推导恰一个 SAN host: %v", addr, cfg.TLSDNSNames)
			}
			// 单项向后兼容：带端口原样通告，裸 host 补管理入口端口。
			if cfg.ControllerAddr != "control.example.test:9443" {
				t.Fatalf("地址 %s 通告地址应为 host:port: %s", addr, cfg.ControllerAddr)
			}
		}
	})
	t.Run("IPv6 字面量去方括号", func(t *testing.T) {
		for _, addr := range []string{"[2001:db8::1]:9443", "[2001:db8::1]", "2001:db8::1"} {
			env := validEnv()
			env["FNX_CONTROLLER_ADDR"] = addr
			cfg, err := loadConfig(nil, envFromMap(env))
			if err != nil {
				t.Fatalf("loadConfig(%s): %v", addr, err)
			}
			if strings.Join(cfg.TLSDNSNames, " ") != "2001:db8::1" {
				t.Fatalf("地址 %s 应去方括号推导: %v", addr, cfg.TLSDNSNames)
			}
			// 通告地址 IPv6 重新加方括号（裸 host 补管理入口端口）。
			if cfg.ControllerAddr != "[2001:db8::1]:9443" {
				t.Fatalf("地址 %s 通告地址应重新加方括号: %s", addr, cfg.ControllerAddr)
			}
		}
	})
	t.Run("显式覆盖优先", func(t *testing.T) {
		env := validEnv()
		env["FNX_TLS_DNS_NAMES"] = "controller.example.test ctrl.internal.example.test"
		env["FNX_CONTROLLER_ADDR"] = "other.example.test:9443"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if len(cfg.TLSDNSNames) != 2 || cfg.TLSDNSNames[0] != "controller.example.test" {
			t.Fatalf("显式 DNS SAN 应优先（可多个）: %v", cfg.TLSDNSNames)
		}
		cfg, err = loadConfig([]string{"-tls-dns-names", "flag.example.test"}, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "flag.example.test" {
			t.Fatalf("flag 应覆盖环境变量: %v", cfg.TLSDNSNames)
		}
		// 显式覆盖可为 IP/域名混合（签发时分别进 IP/DNS SAN）。
		cfg, err = loadConfig([]string{"-tls-dns-names", "10.0.0.5 san.example.test 2001:db8::1"}, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "10.0.0.5 san.example.test 2001:db8::1" {
			t.Fatalf("显式覆盖应支持 IP/域名混合: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("显式置空仍走推导", func(t *testing.T) {
		cfg, err := loadConfig([]string{"-tls-dns-names", "  ", "-controller-addr", "control.example.test:9443"}, envFromMap(validEnv()))
		if err != nil {
			t.Fatalf("显式空白应回退推导而非报错: %v", err)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "control.example.test" {
			t.Fatalf("空白覆盖应推导: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("controller-addr 非法报错只列项名", func(t *testing.T) {
		for _, bad := range []string{":9443", "http://control.example.test:9443", "a:b:c", "control.example.test:", "[abc]:9443"} {
			env := validEnv()
			env["FNX_CONTROLLER_ADDR"] = bad
			_, err := loadConfig(nil, envFromMap(env))
			if err == nil || !strings.Contains(err.Error(), "FNX_CONTROLLER_ADDR") {
				t.Fatalf("非法地址 %q 应报错并列出配置项名: %v", bad, err)
			}
			if strings.Contains(err.Error(), bad) {
				t.Fatalf("错误不得回显取值 %q: %v", bad, err)
			}
		}
		// 列表未设置且管理入口显式置空 → 推导来源为空，同样报错。
		_, err := loadConfig([]string{"-controller-addr", "", "-management-listen", ""}, envFromMap(validEnv()))
		if err == nil || !strings.Contains(err.Error(), "FNX_CONTROLLER_ADDR") {
			t.Fatalf("推导来源为空应报错并列出项名: %v", err)
		}
	})
}

// TestLoadConfigControllerAddrList 钉住 -controller-addr 多地址列表语义：
// 第一项为通告地址（裸 host 补管理端口），全部项 host 去重保序推导 SAN，
// 非法项报错只列配置项名，列表为空回退 management-listen。
func TestLoadConfigControllerAddrList(t *testing.T) {
	t.Run("多地址列表逗号分隔", func(t *testing.T) {
		env := validEnv()
		env["FNX_CONTROLLER_ADDR"] = "control.example.test:9443,10.0.0.5:9443"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "control.example.test:9443" {
			t.Fatalf("第一项应为通告地址: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "control.example.test 10.0.0.5" {
			t.Fatalf("全部项 host 应保序推导 SAN: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("空格分隔与混合分隔", func(t *testing.T) {
		for _, list := range []string{
			"control.example.test:9443 10.0.0.5:9443",
			"control.example.test:9443, 10.0.0.5:9443",
		} {
			env := validEnv()
			env["FNX_CONTROLLER_ADDR"] = list
			cfg, err := loadConfig(nil, envFromMap(env))
			if err != nil {
				t.Fatalf("loadConfig(%q): %v", list, err)
			}
			if cfg.ControllerAddr != "control.example.test:9443" ||
				strings.Join(cfg.TLSDNSNames, " ") != "control.example.test 10.0.0.5" {
				t.Fatalf("列表 %q 解析不符: %s %v", list, cfg.ControllerAddr, cfg.TLSDNSNames)
			}
		}
	})
	t.Run("第一项带端口原样通告", func(t *testing.T) {
		env := validEnv()
		env["FNX_MANAGEMENT_LISTEN_ADDR"] = "0.0.0.0:19443"
		env["FNX_CONTROLLER_ADDR"] = "control.example.test:9443,10.0.0.5"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "control.example.test:9443" {
			t.Fatalf("第一项带端口应原样用（不受管理端口影响）: %s", cfg.ControllerAddr)
		}
	})
	t.Run("第一项裸 host 补管理端口", func(t *testing.T) {
		env := validEnv()
		env["FNX_MANAGEMENT_LISTEN_ADDR"] = "0.0.0.0:19443"
		env["FNX_CONTROLLER_ADDR"] = "control.example.test,10.0.0.5:9443"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "control.example.test:19443" {
			t.Fatalf("第一项裸 host 应补管理入口端口: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "control.example.test 10.0.0.5" {
			t.Fatalf("SAN host 列表不符: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("第一项裸 host 而管理入口无端口报错", func(t *testing.T) {
		_, err := loadConfig([]string{"-controller-addr", "control.example.test", "-management-listen", "0.0.0.0"}, envFromMap(validEnv()))
		if err == nil || !strings.Contains(err.Error(), "FNX_CONTROLLER_ADDR") || !strings.Contains(err.Error(), "FNX_MANAGEMENT_LISTEN_ADDR") {
			t.Fatalf("无法补端口应报错并列出项名: %v", err)
		}
	})
	t.Run("IPv6 列表项", func(t *testing.T) {
		env := validEnv()
		env["FNX_CONTROLLER_ADDR"] = "[2001:db8::1]:9443,2001:db8::2,control.example.test:9443"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "[2001:db8::1]:9443" {
			t.Fatalf("IPv6 通告地址应带方括号: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "2001:db8::1 2001:db8::2 control.example.test" {
			t.Fatalf("IPv6 项应去方括号推导 SAN: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("SAN 去重保序", func(t *testing.T) {
		env := validEnv()
		env["FNX_CONTROLLER_ADDR"] = "a.example.test:9443,10.0.0.5:9443,a.example.test:8443,10.0.0.5"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "a.example.test:9443" {
			t.Fatalf("第一项应为通告地址: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "a.example.test 10.0.0.5" {
			t.Fatalf("host 应去重保序: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("列表中非法项报错只列项名", func(t *testing.T) {
		for _, bad := range []string{
			"control.example.test:9443,:9443",
			"control.example.test:9443 http://10.0.0.5:9443",
			"control.example.test:9443,[abc]:9443",
			"control.example.test:9443,10.0.0.5:",
		} {
			env := validEnv()
			env["FNX_CONTROLLER_ADDR"] = bad
			_, err := loadConfig(nil, envFromMap(env))
			if err == nil || !strings.Contains(err.Error(), "FNX_CONTROLLER_ADDR") {
				t.Fatalf("非法列表 %q 应报错并列出项名: %v", bad, err)
			}
			if strings.Contains(err.Error(), bad) {
				t.Fatalf("错误不得回显取值 %q: %v", bad, err)
			}
		}
	})
	t.Run("列表为空回退管理入口", func(t *testing.T) {
		env := validEnv()
		env["FNX_MANAGEMENT_LISTEN_ADDR"] = "192.168.1.10:19443"
		cfg, err := loadConfig([]string{"-controller-addr", ""}, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "192.168.1.10:19443" {
			t.Fatalf("空列表应回退管理入口: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "192.168.1.10" {
			t.Fatalf("SAN 应推导回退地址 host（恰一个）: %v", cfg.TLSDNSNames)
		}
	})
	t.Run("flag 覆盖环境变量列表", func(t *testing.T) {
		env := validEnv()
		env["FNX_CONTROLLER_ADDR"] = "env.example.test:9443"
		cfg, err := loadConfig([]string{"-controller-addr", "flag.example.test:9443,10.0.0.5"}, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "flag.example.test:9443" ||
			strings.Join(cfg.TLSDNSNames, " ") != "flag.example.test 10.0.0.5" {
			t.Fatalf("flag 列表应覆盖环境变量: %s %v", cfg.ControllerAddr, cfg.TLSDNSNames)
		}
	})
	t.Run("显式 SAN 覆盖优先于列表推导", func(t *testing.T) {
		env := validEnv()
		env["FNX_CONTROLLER_ADDR"] = "control.example.test:9443,10.0.0.5:9443"
		env["FNX_TLS_DNS_NAMES"] = "san.example.test 192.168.1.20"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.ControllerAddr != "control.example.test:9443" {
			t.Fatalf("覆盖不影响通告地址: %s", cfg.ControllerAddr)
		}
		if strings.Join(cfg.TLSDNSNames, " ") != "san.example.test 192.168.1.20" {
			t.Fatalf("显式 SAN 覆盖应优先: %v", cfg.TLSDNSNames)
		}
	})
}

func TestLoadConfigMasterKeySecretOmitted(t *testing.T) {
	env := validEnv()
	masterKey := env["FNX_CREDENTIAL_MASTER_KEY"]
	delete(env, "FNX_DATABASE_URL")
	_, err := loadConfig(nil, envFromMap(env))
	if err == nil || strings.Contains(err.Error(), masterKey) {
		t.Fatalf("错误不得包含主密钥值: %v", err)
	}
}

func TestLoadConfigMissingRequired(t *testing.T) {
	for _, key := range []string{
		"FNX_DATABASE_URL", "FNX_ZITADEL_ISSUER", "FNX_ZITADEL_CLIENT_ID",
		"FNX_ZITADEL_REDIRECT_URL", "FNX_ZITADEL_SERVICE_PAT", "FNX_CREDENTIAL_MASTER_KEY",
	} {
		env := validEnv()
		delete(env, key)
		_, err := loadConfig(nil, envFromMap(env))
		if err == nil {
			t.Fatalf("缺少 %s 应启动失败", key)
		}
		if !strings.Contains(err.Error(), key) {
			t.Fatalf("错误应指明缺失项 %s: %v", key, err)
		}
	}
}

func TestLoadConfigErrorOmitsSecrets(t *testing.T) {
	env := validEnv()
	pat := env["FNX_ZITADEL_SERVICE_PAT"]
	delete(env, "FNX_DATABASE_URL")
	_, err := loadConfig(nil, envFromMap(env))
	if err == nil || strings.Contains(err.Error(), pat) {
		t.Fatalf("错误不得包含 PAT 值: %v", err)
	}
}

func TestLoadConfigFlagOverridesEnv(t *testing.T) {
	cfg, err := loadConfig([]string{
		"-listen", "127.0.0.1:9999",
		"-session-ttl", "1h",
		"-issuer", "https://flag.example.test",
	}, envFromMap(validEnv()))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9999" || cfg.Auth.SessionTTL != time.Hour ||
		cfg.Auth.Issuer != "https://flag.example.test" {
		t.Fatalf("flag 应覆盖环境变量: %+v", cfg)
	}
}

func TestLoadConfigEnvDurations(t *testing.T) {
	env := validEnv()
	env["FNX_SESSION_TTL"] = "30m"
	env["FNX_LOGIN_FLOW_TTL"] = "2m"
	cfg, err := loadConfig(nil, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Auth.SessionTTL != 30*time.Minute || cfg.Auth.LoginFlowTTL != 2*time.Minute {
		t.Fatalf("环境变量 TTL 不符: %+v", cfg.Auth)
	}
}

func TestLoadConfigInvalidValues(t *testing.T) {
	t.Run("非法 duration 环境变量", func(t *testing.T) {
		env := validEnv()
		env["FNX_SESSION_TTL"] = "not-a-duration"
		_, err := loadConfig(nil, envFromMap(env))
		if err == nil || !strings.Contains(err.Error(), "FNX_SESSION_TTL") {
			t.Fatalf("应指明非法环境变量: %v", err)
		}
	})
	t.Run("非法 issuer URL", func(t *testing.T) {
		env := validEnv()
		env["FNX_ZITADEL_ISSUER"] = "not-a-url"
		if _, err := loadConfig(nil, envFromMap(env)); err == nil {
			t.Fatal("非法 issuer 应报错")
		}
	})
	t.Run("非正 TTL", func(t *testing.T) {
		if _, err := loadConfig([]string{"-session-ttl", "0"}, envFromMap(validEnv())); err == nil {
			t.Fatal("非正 TTL 应报错")
		}
	})
}

func TestLoadConfigVersionSkipsValidation(t *testing.T) {
	cfg, err := loadConfig([]string{"-version"}, envFromMap(map[string]string{}))
	if err != nil {
		t.Fatalf("-version 不应要求必需配置: %v", err)
	}
	if !cfg.ShowVersion {
		t.Fatal("ShowVersion 应为 true")
	}
}

func TestLoadConfigCARotateSkipsValidation(t *testing.T) {
	// 一次性轮换模式仅需 database-url 与主密钥（不要求 OIDC/内部 token）。
	env := map[string]string{
		"FNX_DATABASE_URL":          "postgres://u:p@127.0.0.1:5432/db?sslmode=disable",
		"FNX_CREDENTIAL_MASTER_KEY": testMasterKeyB64(t),
	}
	cfg, err := loadConfig([]string{"-ca-rotate", "-ca-rotate-out", "/tmp/new-ca.pem"}, envFromMap(env))
	if err != nil {
		t.Fatalf("-ca-rotate 不应要求完整服务配置: %v", err)
	}
	if !cfg.CARotate || cfg.CARotateOut != "/tmp/new-ca.pem" {
		t.Fatalf("轮换标志解析不符: %+v", cfg)
	}
}

// TestLoadConfigPublicURL 验证 F19 入口形态变更新配置项：公开基址解析、
// 回调推导（显式 redirect-url 优先）、可信反代网段解析与缺省兼容行为。
func TestLoadConfigPublicURL(t *testing.T) {
	t.Run("缺省兼容：无 public-url 沿用 redirect-url", func(t *testing.T) {
		cfg, err := loadConfig(nil, envFromMap(validEnv()))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.PublicURL != "" || cfg.Auth.PublicURL != "" {
			t.Fatalf("缺省公开基址应为空: %+v", cfg)
		}
		if len(cfg.TrustedProxies) != 0 {
			t.Fatalf("缺省不应信任任何反代: %v", cfg.TrustedProxies)
		}
		if cfg.Auth.RedirectURL != "https://panel.example.test/api/auth/callback" {
			t.Fatalf("既有 redirect-url 应保持不变: %s", cfg.Auth.RedirectURL)
		}
	})
	t.Run("redirect 由 public-url 推导", func(t *testing.T) {
		env := validEnv()
		delete(env, "FNX_ZITADEL_REDIRECT_URL")
		env["FNX_PUBLIC_URL"] = "https://public.example.test:8443"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.Auth.RedirectURL != "https://public.example.test:8443/api/auth/callback" {
			t.Fatalf("回调推导不符: %s", cfg.Auth.RedirectURL)
		}
		if cfg.Auth.PublicURL != env["FNX_PUBLIC_URL"] {
			t.Fatalf("auth 公开基址未接线: %s", cfg.Auth.PublicURL)
		}
		// 尾斜杠不产生双斜杠。
		env["FNX_PUBLIC_URL"] = "https://public.example.test/"
		cfg, err = loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.Auth.RedirectURL != "https://public.example.test/api/auth/callback" {
			t.Fatalf("尾斜杠推导不符: %s", cfg.Auth.RedirectURL)
		}
	})
	t.Run("显式 redirect-url 优先", func(t *testing.T) {
		env := validEnv()
		env["FNX_PUBLIC_URL"] = "https://public.example.test"
		cfg, err := loadConfig(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.Auth.RedirectURL != "https://panel.example.test/api/auth/callback" {
			t.Fatalf("显式回调应优先: %s", cfg.Auth.RedirectURL)
		}
	})
	t.Run("两者皆缺报错并列出项名", func(t *testing.T) {
		env := validEnv()
		delete(env, "FNX_ZITADEL_REDIRECT_URL")
		_, err := loadConfig(nil, envFromMap(env))
		if err == nil || !strings.Contains(err.Error(), "FNX_PUBLIC_URL") || !strings.Contains(err.Error(), "FNX_ZITADEL_REDIRECT_URL") {
			t.Fatalf("两者皆缺应列出两个配置项名: %v", err)
		}
	})
	t.Run("flag 覆盖环境变量", func(t *testing.T) {
		env := validEnv()
		env["FNX_PUBLIC_URL"] = "https://env.example.test"
		cfg, err := loadConfig([]string{"-public-url", "https://flag.example.test"}, envFromMap(env))
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		if cfg.PublicURL != "https://flag.example.test" {
			t.Fatalf("flag 应覆盖环境变量: %s", cfg.PublicURL)
		}
	})
}

func TestLoadConfigPublicURLInvalid(t *testing.T) {
	for _, bad := range []string{
		"not-a-url",
		"ftp://panel.example.test",
		"https://panel.example.test/base",
		"https://panel.example.test/?q=1",
		"https://panel.example.test/#frag",
		"https:///no-host",
	} {
		env := validEnv()
		env["FNX_PUBLIC_URL"] = bad
		if _, err := loadConfig(nil, envFromMap(env)); err == nil {
			t.Fatalf("非法 public-url %q 应启动失败", bad)
		}
	}
}

func TestLoadConfigTrustedProxies(t *testing.T) {
	env := validEnv()
	env["FNX_TRUSTED_PROXIES"] = "127.0.0.1/32, ::1/128 10.0.0.0/8"
	cfg, err := loadConfig(nil, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if len(cfg.TrustedProxies) != 3 {
		t.Fatalf("可信网段解析不符: %v", cfg.TrustedProxies)
	}
	// 裸 IP 补掩码。
	env["FNX_TRUSTED_PROXIES"] = "192.168.1.5"
	cfg, err = loadConfig(nil, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if len(cfg.TrustedProxies) != 1 || cfg.TrustedProxies[0].String() != "192.168.1.5/32" {
		t.Fatalf("裸 IP 应按 /32 解析: %v", cfg.TrustedProxies)
	}
	// 非法 CIDR fail-fast，错误含配置项名。
	for _, bad := range []string{"abc", "10.0.0.0/33", "127.0.0.1/32,not-an-ip"} {
		env["FNX_TRUSTED_PROXIES"] = bad
		_, err := loadConfig(nil, envFromMap(env))
		if err == nil || !strings.Contains(err.Error(), "FNX_TRUSTED_PROXIES") {
			t.Fatalf("非法可信网段 %q 应报错并含项名: %v", bad, err)
		}
	}
}

func TestLoadConfigCARotateMissingRequired(t *testing.T) {
	if _, err := loadConfig([]string{"-ca-rotate"}, envFromMap(map[string]string{})); err == nil {
		t.Fatal("-ca-rotate 缺少 database-url/主密钥应失败")
	}
	env := map[string]string{"FNX_DATABASE_URL": "postgres://u:p@127.0.0.1:5432/db?sslmode=disable"}
	_, err := loadConfig([]string{"-ca-rotate"}, envFromMap(env))
	if err == nil || !strings.Contains(err.Error(), "credential-master-key") {
		t.Fatalf("缺主密钥错误应只含配置项名: %v", err)
	}
	if strings.Contains(err.Error(), env["FNX_DATABASE_URL"]) {
		t.Fatal("错误不得回显配置取值")
	}
}
