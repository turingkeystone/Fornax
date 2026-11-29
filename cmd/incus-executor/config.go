package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/turingkeystone/fornax/internal/executor"
)

// config 是 incus-executor 运行配置。来源优先级：flag > 环境变量 > 默认值
// （沿用 cmd/gateway-agent 模式）。环境变量统一 FNX_EX_ 前缀。
type config struct {
	ShowVersion       bool
	IncusSocket       string
	SocketPath        string
	StateDir          string
	InventoryInterval time.Duration
	RequestTimeout    time.Duration
	OperationTimeout  time.Duration
	ShutdownTimeout   time.Duration
	NetworkBridge     string
	ProcRoot          string
	NvidiaSmiPath     string
	MetricsTimeout    time.Duration
}

// envNames 与 flag 名的对应关系（环境变量统一 FNX_EX_ 前缀）。
var envNames = map[string]string{
	"incus-socket":       "FNX_EX_INCUS_SOCKET",
	"socket":             "FNX_EX_SOCKET",
	"state-dir":          "FNX_EX_STATE_DIR",
	"inventory-interval": "FNX_EX_INVENTORY_INTERVAL",
	"request-timeout":    "FNX_EX_REQUEST_TIMEOUT",
	"operation-timeout":  "FNX_EX_OPERATION_TIMEOUT",
	"shutdown-timeout":   "FNX_EX_SHUTDOWN_TIMEOUT",
	"network-bridge":     "FNX_EX_NETWORK_BRIDGE",
	"proc-root":          "FNX_EX_PROC_ROOT",
	"nvidia-smi":         "FNX_EX_NVIDIA_SMI",
	"metrics-timeout":    "FNX_EX_METRICS_TIMEOUT",
}

// loadConfig 解析 flag 与环境变量并校验。getenv 便于测试注入。
func loadConfig(args []string, getenv func(string) string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("incus-executor", flag.ContinueOnError)
	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印构建版本信息并退出")
	fs.StringVar(&cfg.IncusSocket, "incus-socket", "/var/lib/incus/unix.socket", "宿主机 Incus 管理 Unix Socket 路径")
	fs.StringVar(&cfg.SocketPath, "socket", "/run/incus-executor/executor.sock", "本机 gRPC Unix Socket 路径（服务端创建，0600）")
	fs.StringVar(&cfg.StateDir, "state-dir", "state", "持久化目录（本地 SQLite）")
	fs.DurationVar(&cfg.InventoryInterval, "inventory-interval", 60*time.Second, "周期完整库存读取间隔")
	fs.DurationVar(&cfg.RequestTimeout, "request-timeout", 30*time.Second, "Incus REST 单次调用超时")
	fs.DurationVar(&cfg.OperationTimeout, "operation-timeout", 5*time.Minute, "Incus 操作等待超时")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", 10*time.Second, "优雅退出超时")
	fs.StringVar(&cfg.NetworkBridge, "network-bridge", executor.DefaultNetworkBridge, "受管网桥名（F17：创建实例 NIC network=，须与节点 Incus 网桥一致）")
	fs.StringVar(&cfg.ProcRoot, "proc-root", "/proc", "procfs 采集根路径（F18-fix：PSI/内存/OOM 采样）")
	fs.StringVar(&cfg.NvidiaSmiPath, "nvidia-smi", "nvidia-smi", "nvidia-smi 命令路径（F18-fix：GPU 显存只读查询，不可用时降级标注）")
	fs.DurationVar(&cfg.MetricsTimeout, "metrics-timeout", 8*time.Second, "单次监控采样预算（F18-fix：须小于 Agent 上报周期）")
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
		return config{}, fmt.Errorf("incus-executor: %s", strings.Join(envErrs, "; "))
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
		{"incus-socket", c.IncusSocket},
		{"socket", c.SocketPath},
		{"state-dir", c.StateDir},
		{"proc-root", c.ProcRoot},
		{"nvidia-smi", c.NvidiaSmiPath},
	} {
		if item.value == "" {
			missing = append(missing, fmt.Sprintf("-%s（或 %s）", item.flagName, envNames[item.flagName]))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("incus-executor: 缺少必需配置: %s", strings.Join(missing, ", "))
	}
	if !validIfName(c.NetworkBridge) {
		return fmt.Errorf("incus-executor: -network-bridge（%s）须为合法网络接口名（1-15 字符，不含空白与 / : 等）", envNames["network-bridge"])
	}
	for _, item := range []struct {
		name  string
		value time.Duration
	}{
		{"inventory-interval", c.InventoryInterval},
		{"request-timeout", c.RequestTimeout},
		{"operation-timeout", c.OperationTimeout},
		{"shutdown-timeout", c.ShutdownTimeout},
		{"metrics-timeout", c.MetricsTimeout},
	} {
		if item.value <= 0 {
			return fmt.Errorf("incus-executor: -%s（%s）必须为正", item.name, envNames[item.name])
		}
	}
	return nil
}

// validIfName 校验 Linux 网络接口名（IFNAMSIZ 16 含终止符；内核拒绝
// 空白与 / : 等字符，"."/".." 非法）。网桥名同时是宿主机接口名。
func validIfName(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, " \t\n\r/:*?\"<>|\\")
}

// executorConfig 转换为 internal/executor 配置。
func (c config) executorConfig() executor.Config {
	return executor.Config{
		IncusSocket:       c.IncusSocket,
		SocketPath:        c.SocketPath,
		StateDir:          c.StateDir,
		InventoryInterval: c.InventoryInterval,
		RequestTimeout:    c.RequestTimeout,
		OperationTimeout:  c.OperationTimeout,
		ShutdownTimeout:   c.ShutdownTimeout,
		NetworkBridge:     c.NetworkBridge,
		ProcRoot:          c.ProcRoot,
		NvidiaSmiPath:     c.NvidiaSmiPath,
		MetricsTimeout:    c.MetricsTimeout,
	}
}
