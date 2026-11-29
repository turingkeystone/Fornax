package main

import (
	"testing"
	"time"
)

// F10 复查 M4：-shutdown-timeout/FNX_GW_SHUTDOWN_TIMEOUT 须接线到
// agent.Config.ShutdownTimeout（修复前仅解析与校验，run() 不引用）。

func TestShutdownTimeoutWired(t *testing.T) {
	// 缺省 10s → 映射。
	cfg, err := loadConfig(minimalArgs(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Fatalf("缺省退出超时应 10s: %v", cfg.ShutdownTimeout)
	}
	if ac := cfg.agentConfig(genCAPEM(t)); ac.ShutdownTimeout != 10*time.Second {
		t.Fatalf("agentConfig 应映射退出超时: %v", ac.ShutdownTimeout)
	}
	// flag 优先。
	args := append(minimalArgs(), "-shutdown-timeout", "3s")
	cfg, err = loadConfig(args, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if ac := cfg.agentConfig(genCAPEM(t)); ac.ShutdownTimeout != 3*time.Second {
		t.Fatalf("flag 退出超时应映射: %v", ac.ShutdownTimeout)
	}
	// 环境变量回退。
	env := map[string]string{"FNX_GW_SHUTDOWN_TIMEOUT": "5s"}
	cfg, err = loadConfig(minimalArgs(), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if ac := cfg.agentConfig(genCAPEM(t)); ac.ShutdownTimeout != 5*time.Second {
		t.Fatalf("环境变量退出超时应映射: %v", ac.ShutdownTimeout)
	}
}
