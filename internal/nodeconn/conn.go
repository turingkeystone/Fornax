// Package nodeconn 提供 Gateway Agent 侧管理通道连接库（F08，设计 §3.3/§3.4；
// Agent 应用逻辑在 F10 接入）：mTLS 拨号（客户端证书热切换）、双向管理流
// 循环、连接代次处理、应用心跳发送、未确认回执保留至 ReceiptAck、断线重连
// 1–60s 抖动退避、gRPC Keepalive 60s/20s。
//
// 本机 Executor/Adapter 调用（F11/F14）与对账编排（F09）不在本包范围。
package nodeconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// DefaultHeartbeatInterval 为应用心跳发送周期（设计 §3.3 联调初始值 15s）。
const DefaultHeartbeatInterval = 15 * time.Second

// DefaultClientKeepalive 返回客户端 gRPC Keepalive 参数（设计 §3.3：
// 周期 60s、超时 20s；无活动流时也发送 ping，维持长连接探活）。
func DefaultClientKeepalive() keepalive.ClientParameters {
	return keepalive.ClientParameters{
		Time:                60 * time.Second,
		Timeout:             20 * time.Second,
		PermitWithoutStream: true,
	}
}

// HealthState 为心跳携带的健康与同步状态（F10 提供实际探测）。
type HealthState struct {
	AppHealthy bool
	Components []*nodev1.ComponentHealth
	SyncStatus nodev1.SyncStatus
}

// HealthProvider 返回当前应用与依赖组件健康、同步状态。
type HealthProvider func() HealthState

// Handlers 为 Controller→Agent 业务消息回调（F10 接入执行/同步逻辑）。
// 回调在接收循环内串行调用，不得长时间阻塞（耗时工作应另行派发）。
type Handlers struct {
	OnTaskDispatch     func(context.Context, *nodev1.TaskDispatch)
	OnSSHApply         func(context.Context, *nodev1.SSHApply)
	OnReconcileRequest func(context.Context, *nodev1.ReconcileRequest)
	OnTaskCancel       func(context.Context, *nodev1.TaskCancel)
}

// Config 为连接库配置。
type Config struct {
	// Addr 为 Controller 管理 mTLS 入口地址（host:port）。
	Addr string
	// NodeID 为节点稳定标识（须与客户端证书身份一致）。
	NodeID uuid.UUID
	// AgentVersion 为 Agent 版本标识（Hello 携带）。
	AgentVersion string
	// Capabilities 为节点能力 JSON（Hello 携带）。
	Capabilities json.RawMessage
	// RootCAs 为私有 CA 信任池（核验 Controller 服务端身份）。
	RootCAs *x509.CertPool
	// ServerName 为服务端证书核验名（缺省取 Addr 的主机部分）。
	ServerName string
	// ClientCert 为初始客户端证书；运行期经 SetClientCertificate 热切换。
	ClientCert *tls.Certificate
	// HeartbeatInterval 为心跳周期（缺省 15s）。
	HeartbeatInterval time.Duration
	// Receipts 为未确认回执库（缺省内存实现；F10 以 SQLite 实现）。
	Receipts ReceiptStore
	// Health 为心跳内容提供者（缺省报告应用健康、同步状态未知）。
	Health HealthProvider
	// Handlers 为业务消息回调。
	Handlers Handlers
	// BackoffRand 为退避抖动随机源（测试注入；缺省时间播种）。
	BackoffRand *rand.Rand
	// DialOptions 为附加 gRPC 拨号选项（测试用 bufconn 等）。
	DialOptions []grpc.DialOption
	// OnGeneration 为新会话代次生效回调（HelloAck 后、回执重发前同步调用；
	// F10 复查 M8：代次变化事件通知，替代轮询，须快速返回不得阻塞）。
	OnGeneration func(generation int64)
	Logger       *slog.Logger
}

func (c *Config) applyDefaults() error {
	if c.Addr == "" {
		return fmt.Errorf("nodeconn: Addr 不能为空")
	}
	if c.NodeID == uuid.Nil {
		return fmt.Errorf("nodeconn: NodeID 不能为空")
	}
	if c.RootCAs == nil {
		return fmt.Errorf("nodeconn: RootCAs 不能为空")
	}
	if c.ClientCert == nil {
		return fmt.Errorf("nodeconn: ClientCert 不能为空")
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if c.Receipts == nil {
		c.Receipts = NewMemoryReceiptStore()
	}
	if c.Health == nil {
		c.Health = func() HealthState {
			return HealthState{AppHealthy: true, SyncStatus: nodev1.SyncStatus_SYNC_STATUS_UNKNOWN}
		}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}

// Conn 为 Agent 侧管理通道连接。Run 运行流循环（断线自动重连）；
// SendReceipt/ReportMetrics 可在任意协程调用。
type Conn struct {
	cfg      Config
	log      *slog.Logger
	cert     atomic.Pointer[tls.Certificate]
	dialOpts []grpc.DialOption

	mu      sync.Mutex
	client  *grpc.ClientConn
	mgmt    nodev1.NodeManagementClient
	current *session
}

// session 为一次成功建立的管理流（HelloAck 后生效）。
// sendMu 为会话级发送锁：全部写入路径（重发/心跳/SendReceipt/Send）统一
// 经此串行，保证同一时刻至多一个 SendMsg（gRPC 单发送者契约）。
type session struct {
	stream     nodev1.NodeManagement_StreamClient
	generation int64
	sendMu     sync.Mutex
}

// New 构造连接库并创建 gRPC 客户端（惰性连接：首次 RPC 才拨号）。
// TLS 客户端证书经 GetClientCertificate 热读取，续期切换后新连接生效。
func New(cfg Config) (*Conn, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	c := &Conn{cfg: cfg, log: cfg.Logger}
	c.cert.Store(cfg.ClientCert)
	serverName := cfg.ServerName
	if serverName == "" {
		host, _, err := net.SplitHostPort(cfg.Addr)
		if err != nil {
			return nil, fmt.Errorf("nodeconn: Addr 非法: %w", err)
		}
		serverName = host
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    cfg.RootCAs,
		ServerName: serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return c.cert.Load(), nil
		},
	}
	c.dialOpts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithKeepaliveParams(DefaultClientKeepalive()),
	}, cfg.DialOptions...)
	return c, nil
}

// clientForRPC 惰性创建 gRPC 客户端（首次 RPC 才拨号）。
func (c *Conn) clientForRPC() (nodev1.NodeManagementClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		client, err := grpc.NewClient(c.cfg.Addr, c.dialOpts...)
		if err != nil {
			return nil, fmt.Errorf("nodeconn: 创建 gRPC 客户端: %w", err)
		}
		c.client = client
		c.mgmt = nodev1.NewNodeManagementClient(client)
	}
	return c.mgmt, nil
}

// resetClient 关闭并丢弃当前 gRPC 客户端：每次重连尝试新建传输，确保
// TLS 重新握手（证书热切换在重连后生效；避免复用携带旧凭据的现存连接）。
func (c *Conn) resetClient() {
	c.mu.Lock()
	client := c.client
	c.client = nil
	c.mgmt = nil
	c.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
}

// SetClientCertificate 热切换客户端证书（续期原子切换，F10 使用）：
// 现存流不受影响，下一次 TLS 握手（重连/新连接）使用新证书。
func (c *Conn) SetClientCertificate(cert *tls.Certificate) {
	if cert != nil {
		c.cert.Store(cert)
	}
}

// ClientCertificate 返回当前客户端证书（只读）。
func (c *Conn) ClientCertificate() *tls.Certificate { return c.cert.Load() }

// Close 关闭 gRPC 客户端（Run 退出后调用）。
func (c *Conn) Close() error {
	c.resetClient()
	return nil
}

// Run 运行管理流循环直到 ctx 取消：建立流 → Hello/HelloAck（代次）→
// 重发未确认回执 → 心跳 + 接收循环；断线经 1–60s 抖动退避重连。
func (c *Conn) Run(ctx context.Context) error {
	backoff := NewBackoff(c.cfg.BackoffRand)
	for {
		if ctx.Err() != nil {
			return nil
		}
		// 每次尝试新建传输（TLS 重新握手，证书热切换生效）。
		c.resetClient()
		err := c.runOnce(ctx, backoff)
		if ctx.Err() != nil {
			return nil
		}
		c.log.WarnContext(ctx, "管理流中断，退避重连", "error", err)
		delay := backoff.Next()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// runOnce 运行一次管理流会话。HelloAck 成功后重置退避。
func (c *Conn) runOnce(ctx context.Context, backoff *Backoff) error {
	mgmt, err := c.clientForRPC()
	if err != nil {
		return err
	}
	stream, err := mgmt.Stream(ctx)
	if err != nil {
		return fmt.Errorf("打开管理流: %w", err)
	}
	pending, err := c.cfg.Receipts.Pending()
	if err != nil {
		return fmt.Errorf("读取未确认回执: %w", err)
	}
	hello := &nodev1.Hello{
		NodeId:       c.cfg.NodeID.String(),
		AgentVersion: c.cfg.AgentVersion,
		Capabilities: c.cfg.Capabilities,
	}
	for _, r := range pending {
		hello.PendingReceipts = append(hello.PendingReceipts, &nodev1.PendingReceipt{
			JobId: r.GetJobId(), Generation: r.GetGeneration(),
		})
	}
	// Hello 在 current 生效前由本协程独占发送（无并发写入路径，单发送者契约安全）。
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Hello{Hello: hello}}); err != nil {
		return fmt.Errorf("发送 Hello: %w", err)
	}
	first, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("接收 HelloAck: %w", err)
	}
	ack := first.GetHelloAck()
	if ack == nil || ack.GetGeneration() <= 0 {
		return fmt.Errorf("首消息须为携带代次的 HelloAck")
	}
	sess := &session{stream: stream, generation: ack.GetGeneration()}
	c.mu.Lock()
	c.current = sess
	c.mu.Unlock()
	// 代次生效即通知（先于回执重发与接收循环，F10 复查 M8：同步状态重置
	// 不得滞后于新代次的对账完成）。
	if c.cfg.OnGeneration != nil {
		c.cfg.OnGeneration(sess.generation)
	}
	defer func() {
		c.mu.Lock()
		if c.current == sess {
			c.current = nil
		}
		c.mu.Unlock()
	}()
	backoff.Reset()
	c.log.InfoContext(ctx, "管理流建立", "generation", ack.GetGeneration(),
		"need_reconcile", ack.GetNeedReconcile(), "pending_receipts", len(pending))

	// 重连先恢复回执（设计 §3.4）：重发未确认回执，保留原执行代次
	//（已在 Hello 摘要声明，Controller 据此接受过期代次重发）。
	// 代次生效后取新快照（复查 R2）：握手窗口内（Hello 快照之后、代次生效
	// 之前）新入库的回执既未在 Hello 声明、SendReceipt 当时见无流也仅保留——
	// 当前代次者可直接补发；原代次者未声明会被对端按过期拒绝，须断线重连经
	// 下一次 Hello 声明后交付。全部写入经会话发送锁串行（复查 B1）。
	latest, err := c.cfg.Receipts.Pending()
	if err != nil {
		return fmt.Errorf("读取未确认回执: %w", err)
	}
	declared := make(map[receiptKey]struct{}, len(pending))
	for _, r := range pending {
		declared[receiptKey{jobID: r.GetJobId(), generation: r.GetGeneration()}] = struct{}{}
	}
	var redeclare bool
	for _, r := range latest {
		key := receiptKey{jobID: r.GetJobId(), generation: r.GetGeneration()}
		if _, ok := declared[key]; ok || r.GetGeneration() == sess.generation {
			if err := c.sendTo(ctx, sess, &nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: r}}); err != nil {
				return fmt.Errorf("重发未确认回执: %w", err)
			}
			continue
		}
		redeclare = true
	}
	if redeclare {
		return errReceiptsRedeclare
	}

	// 应用心跳发送（15s 期望周期）。
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	go c.heartbeatLoop(hbCtx, sess)

	for {
		msg, err := stream.Recv()
		if err != nil {
			return fmt.Errorf("接收管理消息: %w", err)
		}
		if err := c.handleControllerMessage(ctx, msg); err != nil {
			return err
		}
	}
}

// heartbeatLoop 周期发送应用心跳直到会话结束。
func (c *Conn) heartbeatLoop(ctx context.Context, sess *session) {
	ticker := time.NewTicker(c.cfg.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			state := c.cfg.Health()
			hb := &nodev1.Heartbeat{
				SentAt:     timestamppb.Now(),
				AppHealthy: state.AppHealthy,
				Components: state.Components,
				SyncStatus: state.SyncStatus,
			}
			if err := c.sendTo(ctx, sess, &nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: hb}}); err != nil {
				c.log.WarnContext(ctx, "发送心跳失败", "error", err)
				return
			}
		}
	}
}

// handleControllerMessage 分发处理 Controller→Agent 业务消息。
func (c *Conn) handleControllerMessage(ctx context.Context, msg *nodev1.ControllerMessage) error {
	switch body := msg.GetBody().(type) {
	case *nodev1.ControllerMessage_TaskDispatch:
		if c.cfg.Handlers.OnTaskDispatch != nil {
			c.cfg.Handlers.OnTaskDispatch(ctx, body.TaskDispatch)
		}
	case *nodev1.ControllerMessage_SshApply:
		if c.cfg.Handlers.OnSSHApply != nil {
			c.cfg.Handlers.OnSSHApply(ctx, body.SshApply)
		}
	case *nodev1.ControllerMessage_ReconcileRequest:
		if c.cfg.Handlers.OnReconcileRequest != nil {
			c.cfg.Handlers.OnReconcileRequest(ctx, body.ReconcileRequest)
		}
	case *nodev1.ControllerMessage_ReceiptAck:
		ack := body.ReceiptAck
		if ack.GetRejected() {
			c.log.WarnContext(ctx, "回执被拒绝（丢弃）", "job_id", ack.GetJobId(),
				"generation", ack.GetGeneration(), "reason", ack.GetRejectReason())
		}
		if err := c.cfg.Receipts.Remove(ack.GetJobId(), ack.GetGeneration()); err != nil {
			return fmt.Errorf("移除已确认回执: %w", err)
		}
	case *nodev1.ControllerMessage_TaskCancel:
		if c.cfg.Handlers.OnTaskCancel != nil {
			c.cfg.Handlers.OnTaskCancel(ctx, body.TaskCancel)
		}
	default:
		c.log.WarnContext(ctx, "未知管理消息（忽略）")
	}
	return nil
}

// sendTo 向指定会话串行写入（gRPC 流同一时刻至多一个 SendMsg，复查 B1）：
// 会话级 sendMu 统一全部写入路径；c.mu 仅用于 current 快照核验，不跨网络写
// 持有（复查 R1：拥塞流不得拖死代次查询/重连/关闭路径）。ctx 约束发送权等待
// 与写入等待：超时/取消即返回，实际 Send 在后台协程内完成（仍持会话发送锁，
// 单发送者契约不破），流断即退出，残留协程以流生命周期为上界。
func (c *Conn) sendTo(ctx context.Context, sess *session, msg *nodev1.AgentMessage) error {
	c.mu.Lock()
	ok := c.current == sess
	c.mu.Unlock()
	if !ok {
		return errNoStream
	}
	done := make(chan error, 1)
	go func() {
		sess.sendMu.Lock()
		defer sess.sendMu.Unlock()
		// 取得发送权后复核会话仍生效（等待期间可能已断连）。
		c.mu.Lock()
		current := c.current == sess
		c.mu.Unlock()
		if !current {
			done <- errNoStream
			return
		}
		done <- sess.stream.Send(msg)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

var errNoStream = errors.New("nodeconn: 管理流未建立")

// errStaleGeneration 表示当前会话代次与期望代次不符（F10 复查 M8：过期
// 代次触发的工作成果不得经新代次会话发出，调用方应丢弃）。
var errStaleGeneration = errors.New("nodeconn: 当前会话代次与期望不符")

// errReceiptsRedeclare 表示握手窗口内新入库的原代次回执须重连声明交付
// （复查 R2：未声明的过期代次重发会被对端拒绝，回执保留至下一次 Hello）。
var errReceiptsRedeclare = errors.New("nodeconn: 握手窗口新增原代次回执，重连声明交付")

// SendReceipt 保存并发送新产生的任务回执（非重发）：先入库保留（至
// ReceiptAck 确认），再经当前管理流发送。有会话时一律以当前会话代次 stamp
// （F10 复查 B2：跨代次的新回执未经 Hello 声明会被对端按过期拒绝丢弃——
// 分发代次已过期时改用当前代次；重发路径经 runOnce 保留原代次不变）。
// 无管理流时保留传入代次（分发代次，重连 Hello 声明后重发）；代次为 0 且
// 无流时返回 errNoStream。发送失败回执仍保留。ctx 约束发送等待（超时/取消
// 即返回，回执已保留；实际写入受流生命周期约束）。
func (c *Conn) SendReceipt(ctx context.Context, r *nodev1.TaskReceipt) error {
	for {
		c.mu.Lock()
		sess := c.current
		c.mu.Unlock()
		if sess == nil {
			if r.GetGeneration() == 0 {
				return errNoStream
			}
			// 无流：保留传入代次（重连 Hello 声明后按原代次重发）。
			if err := c.cfg.Receipts.Add(r); err != nil {
				return fmt.Errorf("保留回执: %w", err)
			}
			return nil
		}
		r.Generation = sess.generation
		if err := c.cfg.Receipts.Add(r); err != nil {
			return fmt.Errorf("保留回执: %w", err)
		}
		// 入库后复核当前会话（复查 R2）：入库期间管理流生效则走发送路径，
		// 避免仅凭入库前快照判定无流而长期滞留；仍无流则保留（重连重发）。
		c.mu.Lock()
		cur := c.current
		c.mu.Unlock()
		if cur != sess {
			// 入库期间会话变更：旧 stamp 行未在新会话 Hello 声明，直接发送
			// 会被按过期拒绝。移除后按新会话重新 stamp（无流则保留待声明）。
			if err := c.cfg.Receipts.Remove(r.GetJobId(), sess.generation); err != nil {
				return fmt.Errorf("移除过期 stamp 回执: %w", err)
			}
			continue
		}
		if err := c.sendTo(ctx, sess, &nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: r}}); err != nil {
			if errors.Is(err, errNoStream) {
				return nil
			}
			return err
		}
		return nil
	}
}

// Send 经当前管理流发送任意 AgentMessage（F10 接入：ReconcileReport /
// SSHApplyStatus / ResourceEvent）。无管理流时返回 errNoStream。回执发送
// 请用 SendReceipt（先入库保留再发送）；本方法不入库。ctx 约束发送等待
// （超时/取消即返回；实际写入受流生命周期约束）。
func (c *Conn) Send(ctx context.Context, msg *nodev1.AgentMessage) error {
	c.mu.Lock()
	sess := c.current
	c.mu.Unlock()
	if sess == nil {
		return errNoStream
	}
	return c.sendTo(ctx, sess, msg)
}

// SendAtGeneration 经指定代次的当前会话发送（F10 复查 M8：对账报告绑定
// 触发代次）。当前无会话或会话代次不符返回 errStaleGeneration（调用方丢弃
// 过期工作）；发送经会话发送锁串行，会话失效即失败——旧代次成果不会经新
// 代次会话发出（对端按到达连接归属代次，无法区分报告触发代次）。
func (c *Conn) SendAtGeneration(ctx context.Context, generation int64, msg *nodev1.AgentMessage) error {
	c.mu.Lock()
	sess := c.current
	c.mu.Unlock()
	if sess == nil || sess.generation != generation {
		return errStaleGeneration
	}
	return c.sendTo(ctx, sess, msg)
}

// ReportMetrics 经独立 unary RPC 上报监控指标（设计 §3.3：独立于管理流）。
func (c *Conn) ReportMetrics(ctx context.Context, report *nodev1.MetricsReport) (*nodev1.MetricsAck, error) {
	mgmt, err := c.clientForRPC()
	if err != nil {
		return nil, err
	}
	return mgmt.ReportMetrics(ctx, report)
}

// Generation 返回当前连接代次（未连接时为 0）。
func (c *Conn) Generation() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return 0
	}
	return c.current.generation
}
