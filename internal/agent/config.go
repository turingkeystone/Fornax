// Package agent 实现节点侧 Gateway Agent（设计 §3.2/§3.4/§4，任务 F10）：
// 维护对 Controller 的 mTLS 管理连接（internal/nodeconn，F08），协调本机
// 任务、状态与授权同步；本地 SQLite 保存节点协调状态、最后有效 SSH 配置、
// 未确认回执（保留至 Controller 持久化确认 ReceiptAck）与任务执行记录
// （job 身份 + 参数指纹 + 结果，幂等辨别）；离线重启加载持久化状态；重连按
// §3.4 顺序恢复（回执→核验→库存→授权→写入）；心跳 15s、监控上报 10s、
// 重连 1–60s 抖动退避；客户端证书过半自动续期（原子切换，失败回滚）。
//
// 本机 Executor/Adapter 经文件系统 Unix Socket 强类型 gRPC 调用，服务端
// Socket 由 F11/F14 创建；Executor 真实客户端 F12 接入（executor_client.go），
// Adapter 真实 proto 接入 F14。组件健康按 F09 裁定名称上报：
// executor / ssh-adapter / warpgate。
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	"github.com/turingkeystone/fornax/internal/nodeconn"
	"github.com/turingkeystone/fornax/internal/pki"
)

// 时序参数（设计 §3.3 联调初始值，F08 锁定）。
const (
	// DefaultMetricsInterval 为监控上报周期（独立 unary，10s）。
	DefaultMetricsInterval = 10 * time.Second
	// DefaultReconcileInterval 为完整对账周期（60s，由 Controller F09 编排
	// RequestReconcile 驱动；Agent 响应 ReconcileRequest 上报 ReconcileReport）。
	DefaultReconcileInterval = 60 * time.Second
	// DefaultRenewalCheckInterval 为客户端证书续期检查周期（过半阈值判定
	// 见 pki.NeedsRenewal；检查周期只影响触发延迟，不影响阈值语义）。
	DefaultRenewalCheckInterval = time.Hour
	// DefaultShutdownTimeout 为优雅退出等待在途协程落库的超时上限
	// （F10 规格 §10：-shutdown-timeout/FNX_GW_SHUTDOWN_TIMEOUT，缺省 10s）。
	DefaultShutdownTimeout = 10 * time.Second
)

// Config 为 Gateway Agent 运行配置。
type Config struct {
	// NodeID 为节点稳定标识（配置包，须与客户端证书身份一致）。
	NodeID uuid.UUID
	// ControllerAddr 为 Controller 管理 mTLS 入口地址（host:port，gRPC + 续期）。
	ControllerAddr string
	// EnrollmentAddr 为注册/恢复 TLS 入口地址（host:port，仅服务端 TLS）。
	// 注册/恢复引导时必需；直连（已有有效凭据）可不使用。
	EnrollmentAddr string
	// CACertPEM 为私有 CA 公共证书（配置包，核验 Controller 服务端身份）。
	CACertPEM []byte
	// JWTKey 为节点 JWT Key（配置包，32 字节，注册/恢复令牌自签）。
	JWTKey []byte
	// StateDir 为持久化目录（凭据 + 本地 SQLite）。
	StateDir string
	// SSHKeyDir 为本节点 Warpgate SSH 密钥目录（共享卷，F20）。非空时引导
	// 生成/复用节点 SSH Client 密钥对：私钥写入 <SSHKeyDir>/client-ed25519
	// （仅 Warpgate 持有，启动时导入其数据库），公钥经管理 mTLS 入口登记
	// Controller（node_ssh_material）。空则跳过（F10 既有行为/测试）。
	SSHKeyDir string
	// ExecutorSocket / AdapterSocket 为本机 Unix Socket 路径（F11/F14 服务端创建）。
	ExecutorSocket string
	AdapterSocket  string
	// ServerName 为 Controller 服务端证书核验名（缺省 localhost）。
	ServerName string
	// AgentVersion 为 Agent 版本标识（Hello 携带）。
	AgentVersion string
	// Capabilities 为节点能力 JSON（Hello 携带）。
	Capabilities json.RawMessage

	HeartbeatInterval    time.Duration
	MetricsInterval      time.Duration
	RenewalCheckInterval time.Duration
	// ShutdownTimeout 为优雅退出等待在途任务/SSH/对账协程落库的超时上限
	// （复查 M4：退出等待有界，超时未落库结果保留待重启核验）。
	ShutdownTimeout time.Duration

	// 以下为本机服务/测试注入项（缺省用 F10 占位或文件/HTTP 实现）。
	Executor       ExecutorClient
	Adapter        AdapterClient
	WarpgateHealth func(context.Context) ComponentHealth
	Enroll         EnrollClient
	Credentials    CredentialStore
	DialOptions    []grpc.DialOption
	BackoffRand    *rand.Rand
	Logger         *slog.Logger
}

func (c *Config) applyDefaults() error {
	if c.NodeID == uuid.Nil {
		return fmt.Errorf("agent: NodeID 不能为空")
	}
	if c.ControllerAddr == "" {
		return fmt.Errorf("agent: ControllerAddr 不能为空")
	}
	if len(c.CACertPEM) == 0 {
		return fmt.Errorf("agent: CACertPEM 不能为空")
	}
	if len(c.JWTKey) != 0 && len(c.JWTKey) != pki.MasterKeySize {
		return fmt.Errorf("agent: JWTKey 须为 %d 字节", pki.MasterKeySize)
	}
	if c.StateDir == "" {
		return fmt.Errorf("agent: StateDir 不能为空")
	}
	if c.ServerName == "" {
		c.ServerName = "localhost"
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = nodeconn.DefaultHeartbeatInterval
	}
	if c.MetricsInterval <= 0 {
		c.MetricsInterval = DefaultMetricsInterval
	}
	if c.RenewalCheckInterval <= 0 {
		c.RenewalCheckInterval = DefaultRenewalCheckInterval
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = DefaultShutdownTimeout
	}
	if c.Executor == nil {
		if c.ExecutorSocket != "" {
			// F12：真实本机 Executor gRPC 客户端（Unix Socket，F11 服务端
			// 创建）；连接不可达 fail-closed（健康不健康、执行报错）。
			exec, err := newUnixExecutorClient(c.ExecutorSocket)
			if err != nil {
				return err
			}
			c.Executor = exec
		} else {
			c.Executor = pendingExecutor{socket: c.ExecutorSocket}
		}
	}
	if c.Adapter == nil {
		if c.AdapterSocket != "" {
			// F14：真实本机 Adapter gRPC 客户端（Unix Socket，F14 服务端
			// 创建）；连接不可达 fail-closed（健康不健康、应用报错）。
			ad, err := newUnixAdapterClient(c.AdapterSocket)
			if err != nil {
				return err
			}
			c.Adapter = ad
			if c.WarpgateHealth == nil {
				// Warpgate 组件健康经 Adapter Health RPC 探测（F10 §8）。
				c.WarpgateHealth = ad.warpgateHealth
			}
		} else {
			c.Adapter = pendingAdapter{socket: c.AdapterSocket}
		}
	}
	if c.WarpgateHealth == nil {
		c.WarpgateHealth = pendingWarpgateHealth
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}
