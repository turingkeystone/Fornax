package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func noEnv(string) string { return "" }

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(nil, noEnv)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.IncusSocket != "/var/lib/incus/unix.socket" {
		t.Fatalf("IncusSocket 缺省不符: %q", cfg.IncusSocket)
	}
	if cfg.SocketPath != "/run/incus-executor/executor.sock" {
		t.Fatalf("SocketPath 缺省不符: %q", cfg.SocketPath)
	}
	if cfg.StateDir != "state" || cfg.InventoryInterval != 60*time.Second ||
		cfg.RequestTimeout != 30*time.Second || cfg.OperationTimeout != 5*time.Minute ||
		cfg.ShutdownTimeout != 10*time.Second {
		t.Fatalf("缺省值不符: %+v", cfg)
	}
	if cfg.NetworkBridge != "incusbr0" {
		t.Fatalf("NetworkBridge 缺省不符: %q", cfg.NetworkBridge)
	}
	if cfg.executorConfig().NetworkBridge != "incusbr0" {
		t.Fatalf("executorConfig 未传递 NetworkBridge")
	}
	if cfg.ProcRoot != "/proc" || cfg.NvidiaSmiPath != "nvidia-smi" || cfg.MetricsTimeout != 8*time.Second {
		t.Fatalf("监控采样缺省值不符: %+v", cfg)
	}
	ec := cfg.executorConfig()
	if ec.ProcRoot != "/proc" || ec.NvidiaSmiPath != "nvidia-smi" || ec.MetricsTimeout != 8*time.Second {
		t.Fatalf("executorConfig 未传递监控采样配置: %+v", ec)
	}
}

func TestLoadConfigMetricsSettings(t *testing.T) {
	// 环境回退。
	getenv := func(k string) string {
		switch k {
		case "FNX_EX_PROC_ROOT":
			return "/host/proc"
		case "FNX_EX_NVIDIA_SMI":
			return "/usr/bin/nvidia-smi"
		case "FNX_EX_METRICS_TIMEOUT":
			return "5s"
		}
		return ""
	}
	cfg, err := loadConfig(nil, getenv)
	if err != nil || cfg.ProcRoot != "/host/proc" || cfg.NvidiaSmiPath != "/usr/bin/nvidia-smi" || cfg.MetricsTimeout != 5*time.Second {
		t.Fatalf("环境回退不符: %+v %v", cfg, err)
	}
	// flag 优先。
	cfg, err = loadConfig([]string{"-proc-root", "/custom/proc", "-metrics-timeout", "3s"}, getenv)
	if err != nil || cfg.ProcRoot != "/custom/proc" || cfg.MetricsTimeout != 3*time.Second {
		t.Fatalf("flag 应优先: %+v %v", cfg, err)
	}
	// 空路径/非正时长拒绝。
	if _, err := loadConfig([]string{"-proc-root", ""}, noEnv); err == nil {
		t.Fatal("空 proc-root 应拒绝")
	}
	if _, err := loadConfig([]string{"-nvidia-smi", ""}, noEnv); err == nil {
		t.Fatal("空 nvidia-smi 应拒绝")
	}
	if _, err := loadConfig([]string{"-metrics-timeout", "0"}, noEnv); err == nil {
		t.Fatal("零 metrics-timeout 应拒绝")
	}
}

func TestLoadConfigNetworkBridge(t *testing.T) {
	// 环境回退。
	getenv := func(k string) string {
		if k == "FNX_EX_NETWORK_BRIDGE" {
			return "scbr0"
		}
		return ""
	}
	cfg, err := loadConfig(nil, getenv)
	if err != nil || cfg.NetworkBridge != "scbr0" {
		t.Fatalf("环境回退不符: %+v %v", cfg, err)
	}
	// flag 优先。
	cfg, err = loadConfig([]string{"-network-bridge", "br-test"}, getenv)
	if err != nil || cfg.NetworkBridge != "br-test" {
		t.Fatalf("flag 应优先: %+v %v", cfg, err)
	}
	// 非法接口名拒绝（空/超长/含分隔字符）。
	for _, bad := range []string{"", "a/br", "has space", "0123456789abcdef", ".."} {
		if _, err := loadConfig([]string{"-network-bridge", bad}, noEnv); err == nil {
			t.Fatalf("非法网桥名 %q 应拒绝", bad)
		}
	}
}

func TestLoadConfigEnvFallbackAndFlagPriority(t *testing.T) {
	env := map[string]string{
		"FNX_EX_INCUS_SOCKET":       "/run/incus/unix.socket",
		"FNX_EX_SOCKET":             "/run/gateway/executor.sock",
		"FNX_EX_STATE_DIR":          "/var/lib/sc-executor",
		"FNX_EX_INVENTORY_INTERVAL": "30s",
	}
	getenv := func(k string) string { return env[k] }
	cfg, err := loadConfig(nil, getenv)
	if err != nil {
		t.Fatalf("loadConfig 环境回退: %v", err)
	}
	if cfg.IncusSocket != "/run/incus/unix.socket" || cfg.SocketPath != "/run/gateway/executor.sock" ||
		cfg.StateDir != "/var/lib/sc-executor" || cfg.InventoryInterval != 30*time.Second {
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
	// 必需项为空拒绝。
	if _, err := loadConfig([]string{"-incus-socket", ""}, noEnv); err == nil {
		t.Fatal("空 incus-socket 应拒绝")
	}
	if _, err := loadConfig([]string{"-state-dir", ""}, noEnv); err == nil {
		t.Fatal("空 state-dir 应拒绝")
	}
	// 非正时长拒绝。
	if _, err := loadConfig([]string{"-inventory-interval", "0"}, noEnv); err == nil {
		t.Fatal("零 inventory-interval 应拒绝")
	}
	if _, err := loadConfig([]string{"-request-timeout", "-1s"}, noEnv); err == nil {
		t.Fatal("负 request-timeout 应拒绝")
	}
	// 非法环境值拒绝（只引用配置项名）。
	getenv := func(k string) string {
		if k == "FNX_EX_INVENTORY_INTERVAL" {
			return "not-a-duration"
		}
		return ""
	}
	if _, err := loadConfig(nil, getenv); err == nil {
		t.Fatal("非法环境时长应拒绝")
	}
	// -version 跳过校验。
	cfg, err := loadConfig([]string{"-version", "-incus-socket", ""}, noEnv)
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
	// 过宽拒绝。
	wide := filepath.Join(dir, "wide")
	if err := os.MkdirAll(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := selfCheck(config{StateDir: wide}); err == nil {
		t.Fatal("0755 目录应拒绝")
	}
}
