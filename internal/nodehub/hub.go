// Package nodehub 实现 Controller 侧管理通道（F08，设计 §3.3/§3.4）：
// gRPC 双向管理流（心跳/能力/任务分发与回执/资源变化/SSH 快照）与独立
// unary 指标上报，挂载 F07 管理 mTLS 入口（internal/enroll.Gate 门控身份）。
//
// 连接代次：每节点单调递增（nodes.connection_generation），Hello 分配并随
// HelloAck 下发；回执代次不符拒绝（Hello 声明的未确认回执重发除外）。
// 心跳跟踪提供 15s 期望/45s 超时判定与超时事件（F09 状态机订阅）；
// 节点禁用/证书撤销/过期经 F07 事件钩子关断现存流。
//
// 对账编排（F09）、Agent 应用逻辑（F10）不在本包范围。
package nodehub

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	"github.com/turingkeystone/fornax/internal/enroll"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/store"
)

// 管理通道联调初始值（设计 §3.3；最终部署值按压测调整）。
const (
	// DefaultHeartbeatInterval 为应用心跳期望周期（Agent 侧发送）。
	DefaultHeartbeatInterval = 15 * time.Second
	// DefaultHeartbeatTimeout 为应用心跳超时判定阈值。
	DefaultHeartbeatTimeout = 45 * time.Second
	// DefaultReconcileInterval 为完整对账周期（F09 编排使用）。
	DefaultReconcileInterval = 60 * time.Second
	// DefaultMetricsInterval 为监控指标上报周期（Agent 侧发送）。
	DefaultMetricsInterval = 10 * time.Second
	// DefaultKeepaliveTime 为 gRPC Keepalive 周期（服务端经 HTTP/2 层落实，
	// 客户端经 keepalive.ClientParameters，见 nodeconn）。
	DefaultKeepaliveTime = 60 * time.Second
	// DefaultKeepaliveTimeout 为 gRPC Keepalive 超时。
	DefaultKeepaliveTimeout = 20 * time.Second
)

// HeartbeatExpired 按默认阈值（45s）判定应用心跳是否超时：
// 距最近一次心跳超过阈值即超时（供 F09 状态机与测试使用）。
func HeartbeatExpired(lastHeartbeat, now time.Time) bool {
	return now.Sub(lastHeartbeat) > DefaultHeartbeatTimeout
}

// ErrNoConnection 表示节点当前无管理连接（分发/下发不可用）。
var ErrNoConnection = errors.New("nodehub: 节点无管理连接")

// ReceiptConfirmer 为最终回执确认入口（F05 服务层 jobs.Service.ConfirmReceipt，
// 复查 B2/F15 B1 接线）：同事务登记回执、置最终态、推进资源（生命周期/GPU/
// 卷/Host Key/SSH 地址）、释放锁，并执行结果审计与 SSH 快照刷新通知。
// 真实回执路径不得绕过服务层直连 store 确认（apply=nil 资源永不推进）。
type ReceiptConfirmer func(ctx context.Context, p store.ConfirmReceiptParams) (*store.Receipt, error)

// Config 为 Hub 配置。
type Config struct {
	Store  *store.Store
	Gate   *enroll.Gate
	Events *enroll.Notifier
	// Confirmer 为最终回执确认入口（必填，生产注入 jobs.Service.ConfirmReceipt）。
	Confirmer ReceiptConfirmer
	// HeartbeatTimeout 为心跳超时阈值（缺省 45s）。
	HeartbeatTimeout time.Duration
	// HeartbeatCheckInterval 为超时检查周期（缺省 5s）。
	HeartbeatCheckInterval time.Duration
	// HelloTimeout 为连接建立后等待 Hello 的时限（缺省 15s）。
	HelloTimeout time.Duration
	Logger       *slog.Logger
}

func (c *Config) applyDefaults() {
	if c.HeartbeatTimeout <= 0 {
		c.HeartbeatTimeout = DefaultHeartbeatTimeout
	}
	if c.HeartbeatCheckInterval <= 0 {
		c.HeartbeatCheckInterval = 5 * time.Second
	}
	if c.HelloTimeout <= 0 {
		c.HelloTimeout = 15 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// StateEventKind 为连接状态事件种类（供 F09 状态机订阅）。
type StateEventKind string

const (
	// StateHeartbeatTimeout 应用心跳超时（连接被关断）。
	StateHeartbeatTimeout StateEventKind = "heartbeat_timeout"
	// StateDisconnected 管理流结束（断连/被替换/关断）。
	StateDisconnected StateEventKind = "disconnected"
	// StateConnected 管理流建立（HelloAck 发送成功，F09 对账编排启动）。
	StateConnected StateEventKind = "connected"
	// StateHeartbeat 应用心跳落库（F09 消费组件健康/同步进度）。
	StateHeartbeat StateEventKind = "heartbeat"
	// StateReconcileReport 对账报告落库（F09 核验与未决任务核对）。
	StateReconcileReport StateEventKind = "reconcile_report"
	// StateReceiptProcessed 回执接受/拒绝处理完毕（F09 回执恢复进度）。
	StateReceiptProcessed StateEventKind = "receipt_processed"
)

// ReceiptRef 为回执标识（job_id + 执行代次），供 F09 回执恢复跟踪。
type ReceiptRef struct {
	JobID      uuid.UUID
	Generation int64
}

// StateEvent 为连接状态事件。载荷字段按 Kind 携带（其余为 nil/零值）：
// connected → PendingReceipts；receipt_processed → Receipt；
// reconcile_report → Report；heartbeat → Heartbeat。
type StateEvent struct {
	Kind            StateEventKind
	NodeID          uuid.UUID
	Generation      int64
	At              time.Time
	PendingReceipts []ReceiptRef
	Receipt         *ReceiptRef
	Report          *nodev1.ReconcileReport
	Heartbeat       *nodev1.Heartbeat
}

// Hub 管理各节点的管理流连接与 gRPC 服务。
type Hub struct {
	st        *store.Store
	gate      *enroll.Gate
	cfg       Config
	log       *slog.Logger
	confirmer ReceiptConfirmer

	mu    sync.Mutex
	conns map[uuid.UUID]*nodeConn
	subs  []func(StateEvent)
	// destructiveGate 为破坏性任务分发前置门控（F15 注入，并发安全读写）。
	destructiveGate DestructiveGate
	// metricsHook 为指标入库后的告警评估钩子（F18 注入，并发安全读写）。
	metricsHook func(ctx context.Context, nodeID uuid.UUID) error

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// stateEvents 缓冲 F07 状态变化事件（Notifier 回调须非阻塞，入队异步处理）。
	stateEvents chan enroll.Event

	grpcServer *grpc.Server
}

// New 构建 Hub 并注册 gRPC 服务；订阅 F07 状态变化事件（禁用/撤销/过期
// 关断现存流）。调用方负责在退出时 Close。
func New(cfg Config) (*Hub, error) {
	if cfg.Store == nil || cfg.Gate == nil {
		return nil, fmt.Errorf("nodehub: 需要 Store 与 Gate")
	}
	if cfg.Confirmer == nil {
		return nil, fmt.Errorf("nodehub: 需要 Confirmer（最终回执经 F05 服务层确认，资源推进不可绕过）")
	}
	cfg.applyDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		st:          cfg.Store,
		gate:        cfg.Gate,
		cfg:         cfg,
		log:         cfg.Logger,
		confirmer:   cfg.Confirmer,
		conns:       make(map[uuid.UUID]*nodeConn),
		ctx:         ctx,
		cancel:      cancel,
		stateEvents: make(chan enroll.Event, 1024),
	}
	// ServeHTTP 挂载模式下 TLS 由管理入口 http.Server 终结，gRPC 层不再
	// 配置传输凭据；peer 证书经 r.TLS 注入（handler_server.go 核对记录见
	// docs/specs/F08-channel.md）。服务端 Keepalive 经 http.HTTP2Config
	//（SendPingTimeout/PingTimeout = 60s/20s）落实。
	h.grpcServer = grpc.NewServer(
		grpc.MaxRecvMsgSize(8<<20),
		grpc.MaxSendMsgSize(8<<20),
	)
	nodev1.RegisterNodeManagementServer(h.grpcServer, &streamService{hub: h})
	if cfg.Events != nil {
		cfg.Events.Subscribe(h.onStateEvent)
	}
	h.wg.Add(1)
	go h.runStateEvents()
	return h, nil
}

// GRPCServer 返回底层 gRPC 服务（测试与挂载使用）。
func (h *Hub) GRPCServer() *grpc.Server { return h.grpcServer }

// DestructiveGate 为破坏性任务（instance_delete/instance_rebuild）分发前置
// 门控（F15，设计 §7.4/§9.2）：分发前撤下目标 SSH 配置并等待节点确认应用。
// 返回错误时任务确定未提交（Send 以 jobs.ErrNotSubmitted 包装，按 §3.4 取消）。
type DestructiveGate interface {
	PrepareDestructive(ctx context.Context, job *store.Job) error
}

// SetDestructiveGate 注入破坏性前置门控（并发安全）；nil 关闭门控。
func (h *Hub) SetDestructiveGate(g DestructiveGate) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.destructiveGate = g
}

func (h *Hub) getDestructiveGate() DestructiveGate {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.destructiveGate
}

// SetMetricsHook 注入指标入库后的告警评估钩子（F18，并发安全）；nil 关闭。
// 钩子尽力执行（错误自行记录），不得阻塞指标上报。
func (h *Hub) SetMetricsHook(fn func(ctx context.Context, nodeID uuid.UUID) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.metricsHook = fn
}

func (h *Hub) getMetricsHook() func(ctx context.Context, nodeID uuid.UUID) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.metricsHook
}

// Subscribe 注册连接状态事件回调（并发安全）。回调必须非阻塞（建议入队）。
func (h *Hub) Subscribe(fn func(StateEvent)) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs = append(h.subs, fn)
}

func (h *Hub) emit(ev StateEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	h.mu.Lock()
	subs := make([]func(StateEvent), len(h.subs))
	copy(subs, h.subs)
	h.mu.Unlock()
	for _, fn := range subs {
		fn(ev)
	}
}

// onStateEvent 为 F07 Notifier 回调：非阻塞入队；队列满时丢弃并记录
// （门控每心跳复核仍会检出状态变化，事件丢失不造成永久漏关断）。
func (h *Hub) onStateEvent(ev enroll.Event) {
	select {
	case h.stateEvents <- ev:
	default:
		h.log.Warn("状态事件队列已满，丢弃事件", "kind", ev.Kind, "node_id", ev.NodeID)
	}
}

// runStateEvents 处理 F07 状态变化事件：节点禁用/证书过期关断该节点全部
// 现存流；证书撤销关断使用对应证书的连接（设计 §3.2）。
func (h *Hub) runStateEvents() {
	defer h.wg.Done()
	for {
		select {
		case <-h.ctx.Done():
			return
		case ev := <-h.stateEvents:
			h.closeForEvent(ev)
		}
	}
}

func (h *Hub) closeForEvent(ev enroll.Event) {
	h.mu.Lock()
	var targets []*nodeConn
	for _, c := range h.conns {
		if c.nodeID != ev.NodeID {
			continue
		}
		if ev.Kind == enroll.EventCertRevoked && ev.SerialNumber != "" &&
			c.leaf.SerialNumber.String() != ev.SerialNumber {
			continue
		}
		targets = append(targets, c)
	}
	h.mu.Unlock()
	for _, c := range targets {
		h.log.Info("状态变化关断管理流", "kind", ev.Kind, "node_id", ev.NodeID,
			"generation", c.generation, "serial", ev.SerialNumber)
		c.cancel()
	}
}

// Close 关断全部现存流并停止 gRPC 服务（优雅退出先于 http.Server.Shutdown）。
func (h *Hub) Close() {
	h.cancel()
	h.mu.Lock()
	conns := make([]*nodeConn, 0, len(h.conns))
	for _, c := range h.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	for _, c := range conns {
		c.cancel()
	}
	h.grpcServer.Stop()
	h.wg.Wait()
}

// getConn 返回节点当前管理流连接；无连接返回 nil。
func (h *Hub) getConn(nodeID uuid.UUID) *nodeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[nodeID]
}

// HasConnection 报告节点是否有存活管理流连接（F09 兜底巡检用，避免误杀存活连接）。
func (h *Hub) HasConnection(nodeID uuid.UUID) bool {
	c := h.getConn(nodeID)
	return c != nil && c.ctx.Err() == nil
}

// register 登记新连接；同节点旧连接被替换并关断（每节点至多一条管理流）。
func (h *Hub) register(c *nodeConn) {
	h.mu.Lock()
	old := h.conns[c.nodeID]
	h.conns[c.nodeID] = c
	h.mu.Unlock()
	if old != nil && old != c {
		h.log.Info("替换节点现存管理流", "node_id", c.nodeID,
			"old_generation", old.generation, "new_generation", c.generation)
		old.cancel()
	}
}

// unregister 注销连接（仅当仍为当前连接时生效，避免旧连接清理覆盖新连接）。
func (h *Hub) unregister(c *nodeConn) {
	h.mu.Lock()
	if h.conns[c.nodeID] == c {
		delete(h.conns, c.nodeID)
	}
	h.mu.Unlock()
}

// nodeConn 为一条管理流连接。
type nodeConn struct {
	hub        *Hub
	nodeID     uuid.UUID
	generation int64
	leaf       *x509.Certificate
	stream     nodev1.NodeManagement_StreamServer
	ctx        context.Context
	cancel     context.CancelFunc

	sendMu sync.Mutex
	// sendTimeout 为无截止上下文流写的写超时（零值取 defaultSendTimeout；
	// 测试注入短值）。F09 复查 M9。
	sendTimeout time.Duration
	// pendingWrites 为在途写计数（含等待发送权者，复查 R5）：处理器退出时
	// 仍有在途写说明写闭包可能被慢读对端钉住，须重置流解除。
	pendingWrites atomic.Int64
	// killWrite 重置本请求 HTTP/2 流（写截止置过去时刻 → RST_STREAM），
	// 解除流控钉住的写并交付关断（ServeHTTP 挂载注入；自有监听传输为 nil）。
	killWrite func()

	mu            sync.Mutex
	lastHeartbeat time.Time
	// pendingResends 为 Hello 声明的未确认回执（重连恢复路径，设计 §3.4）：
	// 键为 job_id + 原执行代次；接受后移除（一次性）。
	pendingResends map[receiptKey]struct{}
}

type receiptKey struct {
	jobID      uuid.UUID
	generation int64
}

// send 串行写入管理流（gRPC 流同一时刻至多一个 SendMsg）。
func (c *nodeConn) send(msg *nodev1.ControllerMessage) error {
	c.pendingWrites.Add(1)
	defer c.pendingWrites.Add(-1)
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return c.stream.Send(msg)
}

// defaultSendTimeout 为无截止上下文流写的缺省写超时（联调初始值，与分发
// DispatchTimeout 同量级；F09 复查 M9）：stuck 流（对端停止读取但心跳存活，
// 流控耗尽后 Send 永久阻塞）下，周期对账/回执确认/SSH 下发等无截止发送须有
// 上界，否则发送协程随发送次数无界累积、周期对账阻塞管理循环。超时经
// teardownStuckWrite 关断连接，节点重连恢复。
const defaultSendTimeout = 30 * time.Second

// sendCtx 在 ctx 约束下写入：等待发送权或写入期间 ctx 取消/超时即返回错误
// （提交情况不明，由调用方按语义处置）。ctx 无截止时施加缺省写超时（M9）。
// 超时/取消时关断连接（复查 R5）：ServeHTTP 传输写移交语义下，慢读对端可把
// 写闭包钉在流控上，abort 仅解除 Body 读取；重置流（RST_STREAM）才能解除
// 钉住的写、释放协程与缓冲，并把关断交付客户端（否则残留协程/缓冲随分发
// 尝试累积）。
func (c *nodeConn) sendCtx(ctx context.Context, msg *nodev1.ControllerMessage) error {
	if _, ok := ctx.Deadline(); !ok {
		timeout := c.sendTimeout
		if timeout <= 0 {
			timeout = defaultSendTimeout
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	done := make(chan error, 1)
	go func() { done <- c.send(msg) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		c.teardownStuckWrite()
		return ctx.Err()
	case <-c.ctx.Done():
		c.teardownStuckWrite()
		return c.ctx.Err()
	}
}

// teardownStuckWrite 关断连接并重置流（复查 R5）：取消连接上下文触发处理器
// 退出清理；写截止重置解除可能被流控钉住的写闭包。killWrite 未注入时仅取消。
func (c *nodeConn) teardownStuckWrite() {
	c.cancel()
	if c.killWrite != nil {
		c.killWrite()
	}
}

func (c *nodeConn) heartbeatExpired(now time.Time) bool {
	c.mu.Lock()
	last := c.lastHeartbeat
	c.mu.Unlock()
	return now.Sub(last) > c.hub.cfg.HeartbeatTimeout
}

func (c *nodeConn) touchHeartbeat(now time.Time) {
	c.mu.Lock()
	c.lastHeartbeat = now
	c.mu.Unlock()
}
