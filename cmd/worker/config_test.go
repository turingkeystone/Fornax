package main

import (
	"strings"
	"testing"
	"time"
)

func noEnv(string) string { return "" }

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// baseEnv 为满足必需项的环境变量（数据库 + 内部 dispatch 端点地址与密钥）。
func baseEnv() map[string]string {
	return map[string]string{
		"FNX_DATABASE_URL":            "postgres://example/db",
		"FNX_CONTROLLER_INTERNAL_URL": "http://127.0.0.1:9080",
		"FNX_INTERNAL_TOKEN":          "tok",
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig([]string{"-database-url", "postgres://example/db",
		"-controller-internal-url", "http://127.0.0.1:9080", "-internal-token", "tok"}, noEnv)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Worker.Concurrency <= 0 || cfg.Worker.ClaimInterval <= 0 || cfg.Worker.Lease <= cfg.Worker.DispatchTimeout {
		t.Fatalf("默认值非法: %+v", cfg.Worker)
	}
	if cfg.Worker.WorkerID == "" {
		t.Fatal("默认 worker-id 不应为空")
	}
}

func TestLoadConfigEnvFallback(t *testing.T) {
	env := baseEnv()
	env["FNX_WORKER_ID"] = "w-env"
	env["FNX_CONCURRENCY"] = "8"
	env["FNX_CLAIM_INTERVAL"] = "2s"
	env["FNX_LEASE"] = "90s"
	env["FNX_DISPATCH_TIMEOUT"] = "20s"
	env["FNX_MAX_ATTEMPTS"] = "7"
	env["FNX_RECLAIM_INTERVAL"] = "5s"
	cfg, err := loadConfig(nil, envFrom(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.DatabaseURL != "postgres://example/db" || cfg.Worker.WorkerID != "w-env" ||
		cfg.Worker.Concurrency != 8 || cfg.Worker.ClaimInterval != 2*time.Second ||
		cfg.Worker.Lease != 90*time.Second || cfg.Worker.DispatchTimeout != 20*time.Second ||
		cfg.Worker.MaxAttempts != 7 || cfg.Worker.ReclaimInterval != 5*time.Second ||
		cfg.ControllerInternalURL != "http://127.0.0.1:9080" || cfg.InternalToken != "tok" {
		t.Fatalf("环境变量未生效: %+v", cfg)
	}
}

func TestLoadConfigFlagOverridesEnv(t *testing.T) {
	env := baseEnv()
	env["FNX_CONCURRENCY"] = "8"
	cfg, err := loadConfig([]string{"-concurrency", "3"}, envFrom(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Worker.Concurrency != 3 {
		t.Fatalf("flag 应优先于环境变量: %d", cfg.Worker.Concurrency)
	}
}

func TestLoadConfigValidation(t *testing.T) {
	// withBase 在必需项基础上追加待测 flag。
	withBase := func(extra ...string) []string {
		return append([]string{"-database-url", "postgres://x/db",
			"-controller-internal-url", "http://127.0.0.1:9080", "-internal-token", "tok"}, extra...)
	}
	cases := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"缺数据库", nil, nil, "database-url"},
		{"缺内部端点地址", []string{"-database-url", "postgres://x/db", "-internal-token", "tok"}, nil, "controller-internal-url"},
		{"内部端点地址非法", []string{"-database-url", "postgres://x/db", "-controller-internal-url", "not-a-url", "-internal-token", "tok"}, nil, "controller-internal-url"},
		{"缺内部密钥", []string{"-database-url", "postgres://x/db", "-controller-internal-url", "http://127.0.0.1:9080"}, nil, "internal-token"},
		{"并发非正", withBase("-concurrency", "0"), nil, "concurrency"},
		{"租约不大于分发超时", withBase("-lease", "10s", "-dispatch-timeout", "20s"), nil, "lease"},
		{"尝试上限非正", withBase("-max-attempts", "0"), nil, "max-attempts"},
		{"间隔非正", withBase("-claim-interval", "0"), nil, "claim-interval"},
		{"环境变量非法", nil, map[string]string{"FNX_DATABASE_URL": "postgres://x/db", "FNX_CONTROLLER_INTERNAL_URL": "http://127.0.0.1:9080", "FNX_INTERNAL_TOKEN": "tok", "FNX_CONCURRENCY": "abc"}, "FNX_CONCURRENCY"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadConfig(c.args, envFrom(c.env))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("期望含 %q 的错误，得到 %v", c.want, err)
			}
			// 错误不得泄漏配置值（此处仅校验项名出现）。
		})
	}
}

func TestLoadConfigVersion(t *testing.T) {
	cfg, err := loadConfig([]string{"-version"}, noEnv)
	if err != nil {
		t.Fatalf("loadConfig -version: %v", err)
	}
	if !cfg.ShowVersion {
		t.Fatal("-version 应置 ShowVersion")
	}
}
