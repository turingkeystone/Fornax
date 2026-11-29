package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/turingkeystone/fornax/internal/adapter"
)

// config 是 ssh-policy-adapter 运行配置。来源优先级：flag > 环境变量 > 默认值
// （沿用 cmd/incus-executor 模式）。环境变量统一 FNX_AD_ 前缀。
// Warpgate 管理 Token 为凭据：只经配置注入，错误/日志只引用配置项名，绝不
// 输出其值（development-rules MUST-6）。
type config struct {
	ShowVersion     bool
	WarpgateAddr    string
	WarpgateToken   string
	SocketPath      string
	StateDir        string
	RequestTimeout  time.Duration
	ShutdownTimeout time.Duration
}

// envNames 与 flag 名的对应关系（环境变量统一 FNX_AD_ 前缀）。
var envNames = map[string]string{
	"warpgate-addr":    "FNX_AD_WARPGATE_ADDR",
	"warpgate-token":   "FNX_AD_WARPGATE_TOKEN",
	"socket":           "FNX_AD_SOCKET",
	"state-dir":        "FNX_AD_STATE_DIR",
	"request-timeout":  "FNX_AD_REQUEST_TIMEOUT",
	"shutdown-timeout": "FNX_AD_SHUTDOWN_TIMEOUT",
}

// loadConfig 解析 flag 与环境变量并校验。getenv 便于测试注入。
func loadConfig(args []string, getenv func(string) string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("ssh-policy-adapter", flag.ContinueOnError)
	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印构建版本信息并退出")
	fs.StringVar(&cfg.WarpgateAddr, "warpgate-addr", "http://127.0.0.1:8888", "Warpgate 服务基础地址（scheme://host:port，独立容器网络）")
	fs.StringVar(&cfg.WarpgateToken, "warpgate-token", "", "Warpgate 管理 API Token（必需，凭据不入日志）")
	fs.StringVar(&cfg.SocketPath, "socket", "/run/ssh-policy-adapter/adapter.sock", "本机 gRPC Unix Socket 路径（服务端创建，0600）")
	fs.StringVar(&cfg.StateDir, "state-dir", "state", "持久化目录（对象映射 + 配置版本 SQLite）")
	fs.DurationVar(&cfg.RequestTimeout, "request-timeout", 30*time.Second, "Warpgate 管理 API 单次调用超时")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", 10*time.Second, "优雅退出超时")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}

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
		return config{}, fmt.Errorf("ssh-policy-adapter: %s", strings.Join(envErrs, "; "))
	}

	if cfg.ShowVersion {
		return cfg, nil
	}
	if err := cfg.validate(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

func (c config) validate() error {
	var missing []string
	for _, item := range []struct{ flagName, value string }{
		{"warpgate-addr", c.WarpgateAddr},
		{"warpgate-token", c.WarpgateToken},
		{"socket", c.SocketPath},
		{"state-dir", c.StateDir},
	} {
		if item.value == "" {
			missing = append(missing, fmt.Sprintf("-%s（或 %s）", item.flagName, envNames[item.flagName]))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("ssh-policy-adapter: 缺少必需配置: %s", strings.Join(missing, ", "))
	}
	for _, item := range []struct {
		name  string
		value time.Duration
	}{
		{"request-timeout", c.RequestTimeout},
		{"shutdown-timeout", c.ShutdownTimeout},
	} {
		if item.value <= 0 {
			return fmt.Errorf("ssh-policy-adapter: -%s（%s）必须为正", item.name, envNames[item.name])
		}
	}
	return nil
}

// adapterConfig 转换为 internal/adapter 配置。
func (c config) adapterConfig() adapter.Config {
	return adapter.Config{
		WarpgateAddr:    c.WarpgateAddr,
		WarpgateToken:   c.WarpgateToken,
		SocketPath:      c.SocketPath,
		StateDir:        c.StateDir,
		RequestTimeout:  c.RequestTimeout,
		ShutdownTimeout: c.ShutdownTimeout,
	}
}
