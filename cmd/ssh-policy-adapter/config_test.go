package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func noEnv(string) string { return "" }

func tokenEnv(k string) string {
	if k == "FNX_AD_WARPGATE_TOKEN" {
		return "tok"
	}
	return ""
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(nil, tokenEnv)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.WarpgateAddr != "http://127.0.0.1:8888" {
		t.Fatalf("WarpgateAddr 缺省不符: %q", cfg.WarpgateAddr)
	}
	if cfg.SocketPath != "/run/ssh-policy-adapter/adapter.sock" {
		t.Fatalf("SocketPath 缺省不符: %q", cfg.SocketPath)
	}
	if cfg.StateDir != "state" || cfg.RequestTimeout != 30*time.Second || cfg.ShutdownTimeout != 10*time.Second {
		t.Fatalf("缺省值不符: %+v", cfg)
	}
}

func TestLoadConfigEnvFallbackAndFlagPriority(t *testing.T) {
	env := map[string]string{
		"FNX_AD_WARPGATE_ADDR":   "http://warpgate:8888",
		"FNX_AD_WARPGATE_TOKEN":  "secret",
		"FNX_AD_SOCKET":          "/run/gateway/adapter.sock",
		"FNX_AD_STATE_DIR":       "/var/lib/sc-adapter",
		"FNX_AD_REQUEST_TIMEOUT": "15s",
	}
	getenv := func(k string) string { return env[k] }
	cfg, err := loadConfig(nil, getenv)
	if err != nil {
		t.Fatalf("loadConfig 环境回退: %v", err)
	}
	if cfg.WarpgateAddr != "http://warpgate:8888" || cfg.SocketPath != "/run/gateway/adapter.sock" ||
		cfg.StateDir != "/var/lib/sc-adapter" || cfg.RequestTimeout != 15*time.Second || cfg.WarpgateToken != "secret" {
		t.Fatalf("环境回退不符: %+v", cfg)
	}
	// flag 优先于环境变量。
	cfg, err = loadConfig([]string{"-socket", "/custom.sock"}, getenv)
	if err != nil {
		t.Fatalf("loadConfig flag 优先: %v", err)
	}
	if cfg.SocketPath != "/custom.sock" {
		t.Fatalf("flag 应优先: %q", cfg.SocketPath)
	}
}

func TestLoadConfigValidation(t *testing.T) {
	// Token 必需（缺失拒绝，错误只引用配置项名，不含值）。
	_, err := loadConfig(nil, noEnv)
	if err == nil {
		t.Fatal("缺失 Token 应拒绝")
	}
	if !strings.Contains(err.Error(), "warpgate-token") {
		t.Fatalf("错误应引用配置项名: %v", err)
	}
	// 必需项为空拒绝。
	if _, err := loadConfig([]string{"-warpgate-token", "tok", "-warpgate-addr", ""}, noEnv); err == nil {
		t.Fatal("空 warpgate-addr 应拒绝")
	}
	if _, err := loadConfig([]string{"-warpgate-token", "tok", "-state-dir", ""}, noEnv); err == nil {
		t.Fatal("空 state-dir 应拒绝")
	}
	// 非正时长拒绝。
	if _, err := loadConfig([]string{"-warpgate-token", "tok", "-request-timeout", "0"}, noEnv); err == nil {
		t.Fatal("零 request-timeout 应拒绝")
	}
	// 非法环境值拒绝。
	getenv := func(k string) string {
		if k == "FNX_AD_REQUEST_TIMEOUT" {
			return "not-a-duration"
		}
		return tokenEnv(k)
	}
	if _, err := loadConfig(nil, getenv); err == nil {
		t.Fatal("非法环境时长应拒绝")
	}
	// -version 跳过校验。
	cfg, err := loadConfig([]string{"-version"}, noEnv)
	if err != nil || !cfg.ShowVersion {
		t.Fatalf("-version 应跳过校验: %+v %v", cfg, err)
	}
}

func TestSelfCheckStateDir(t *testing.T) {
	dir := t.TempDir()
	cfg := config{StateDir: filepath.Join(dir, "state")}
	if err := selfCheck(cfg); err != nil {
		t.Fatalf("selfCheck 新建目录: %v", err)
	}
	fi, err := os.Stat(cfg.StateDir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("目录权限应 0700: %v %v", fi, err)
	}
	wide := filepath.Join(dir, "wide")
	if err := os.MkdirAll(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := selfCheck(config{StateDir: wide}); err == nil {
		t.Fatal("0755 目录应拒绝")
	}
}
