package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/agent"
)

// config 是 gateway-agent 运行配置。来源优先级：flag > 环境变量 > 默认值。
// 环境变量统一 FNX_GW_ 前缀。凭据（节点 JWT Key）只经配置注入，错误与日志
// 只引用配置项名，绝不输出其值。
type config struct {
	ShowVersion    bool
	NodeID         uuid.UUID
	ControllerAddr string
	EnrollmentAddr string
	CACertFile     string
	JWTKey         []byte
	StateDir       string
	SSHKeyDir      string
	ExecutorSocket string
	AdapterSocket  string
	ServerName     string

	HeartbeatInterval    time.Duration
	MetricsInterval      time.Duration
	RenewalCheckInterval time.Duration
	ShutdownTimeout      time.Duration
}

// envNames 与 flag 名的对应关系（环境变量统一 FNX_GW_ 前缀）。
var envNames = map[string]string{
	"node-id":                "FNX_GW_NODE_ID",
	"controller-addr":        "FNX_GW_CONTROLLER_ADDR",
	"enrollment-addr":        "FNX_GW_ENROLLMENT_ADDR",
	"ca-cert":                "FNX_GW_CA_CERT",
	"jwt-key":                "FNX_GW_JWT_KEY",
	"state-dir":              "FNX_GW_STATE_DIR",
	"ssh-key-dir":            "FNX_GW_SSH_KEY_DIR",
	"executor-socket":        "FNX_GW_EXECUTOR_SOCKET",
	"adapter-socket":         "FNX_GW_ADAPTER_SOCKET",
	"tls-server-name":        "FNX_GW_TLS_SERVER_NAME",
	"heartbeat-interval":     "FNX_GW_HEARTBEAT_INTERVAL",
	"metrics-interval":       "FNX_GW_METRICS_INTERVAL",
	"renewal-check-interval": "FNX_GW_RENEWAL_CHECK_INTERVAL",
	"shutdown-timeout":       "FNX_GW_SHUTDOWN_TIMEOUT",
}

// loadConfig 解析 flag 与环境变量并校验。getenv 便于测试注入。
func loadConfig(args []string, getenv func(string) string) (config, error) {
	var cfg config
	var nodeID, jwtKeyB64 string
	fs := flag.NewFlagSet("gateway-agent", flag.ContinueOnError)
	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印构建版本信息并退出")
	fs.StringVar(&nodeID, "node-id", "", "节点稳定标识 UUID（必需）")
	fs.StringVar(&cfg.ControllerAddr, "controller-addr", "", "Controller 管理 mTLS 入口地址 host:port（必需）")
	fs.StringVar(&cfg.EnrollmentAddr, "enrollment-addr", "", "注册/恢复 TLS 入口地址 host:port（注册/恢复引导必需）")
	fs.StringVar(&cfg.CACertFile, "ca-cert", "", "私有 CA 公共证书 PEM 文件路径（必需）")
	fs.StringVar(&jwtKeyB64, "jwt-key", "", "节点 JWT Key（32 字节标准 base64，注册/恢复用）")
	fs.StringVar(&cfg.StateDir, "state-dir", "state", "持久化目录（凭据 + 本地 SQLite）")
	fs.StringVar(&cfg.SSHKeyDir, "ssh-key-dir", "", "本节点 Warpgate SSH 密钥目录（共享卷，F20）；非空时引导生成/复用节点 SSH Client 密钥并登记公钥")
	fs.StringVar(&cfg.ExecutorSocket, "executor-socket", "/run/gateway/executor.sock", "Incus Executor 本机 Unix Socket 路径（F11）")
	fs.StringVar(&cfg.AdapterSocket, "adapter-socket", "/run/gateway/adapter.sock", "SSH Policy Adapter 本机 Unix Socket 路径（F14）")
	fs.StringVar(&cfg.ServerName, "tls-server-name", "localhost", "Controller 服务端证书核验名")
	fs.DurationVar(&cfg.HeartbeatInterval, "heartbeat-interval", 0, "应用心跳周期（缺省 15s）")
	fs.DurationVar(&cfg.MetricsInterval, "metrics-interval", 0, "监控上报周期（缺省 10s）")
	fs.DurationVar(&cfg.RenewalCheckInterval, "renewal-check-interval", 0, "证书续期检查周期（缺省 1h）")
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
		return config{}, fmt.Errorf("gateway-agent: %s", strings.Join(envErrs, "; "))
	}

	if cfg.ShowVersion {
		return cfg, nil
	}
	if nodeID != "" {
		id, err := uuid.Parse(nodeID)
		if err != nil || id == uuid.Nil {
			return config{}, fmt.Errorf("gateway-agent: -node-id（%s）必须为合法 UUID", envNames["node-id"])
		}
		cfg.NodeID = id
	}
	if jwtKeyB64 != "" {
		key, err := base64.StdEncoding.DecodeString(jwtKeyB64)
		if err != nil || len(key) != 32 {
			return config{}, fmt.Errorf("gateway-agent: -jwt-key（%s）必须为 32 字节的标准 base64", envNames["jwt-key"])
		}
		cfg.JWTKey = key
	}
	if err := cfg.validate(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

func (c config) validate() error {
	var missing []string
	for _, item := range []struct{ flagName, value string }{
		{"controller-addr", c.ControllerAddr},
		{"ca-cert", c.CACertFile},
		{"state-dir", c.StateDir},
	} {
		if item.value == "" {
			missing = append(missing, fmt.Sprintf("-%s（或 %s）", item.flagName, envNames[item.flagName]))
		}
	}
	if c.NodeID == uuid.Nil {
		missing = append(missing, fmt.Sprintf("-node-id（或 %s）", envNames["node-id"]))
	}
	if len(missing) > 0 {
		return fmt.Errorf("gateway-agent: 缺少必需配置: %s", strings.Join(missing, ", "))
	}
	for _, item := range []struct {
		name  string
		value time.Duration
	}{
		{"heartbeat-interval", c.HeartbeatInterval},
		{"metrics-interval", c.MetricsInterval},
		{"renewal-check-interval", c.RenewalCheckInterval},
		{"shutdown-timeout", c.ShutdownTimeout},
	} {
		if item.value < 0 {
			return fmt.Errorf("gateway-agent: -%s（%s）不能为负", item.name, envNames[item.name])
		}
	}
	return nil
}

// agentConfig 转换为 internal/agent 配置。
func (c config) agentConfig(caPEM []byte) agent.Config {
	return agent.Config{
		NodeID:               c.NodeID,
		ControllerAddr:       c.ControllerAddr,
		EnrollmentAddr:       c.EnrollmentAddr,
		CACertPEM:            caPEM,
		JWTKey:               c.JWTKey,
		StateDir:             c.StateDir,
		SSHKeyDir:            c.SSHKeyDir,
		ExecutorSocket:       c.ExecutorSocket,
		AdapterSocket:        c.AdapterSocket,
		ServerName:           c.ServerName,
		AgentVersion:         buildVersion(),
		HeartbeatInterval:    c.HeartbeatInterval,
		MetricsInterval:      c.MetricsInterval,
		RenewalCheckInterval: c.RenewalCheckInterval,
		ShutdownTimeout:      c.ShutdownTimeout,
	}
}
