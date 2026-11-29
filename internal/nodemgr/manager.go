package nodemgr

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/store"
)

// ManagerConfig 为节点管理服务配置（联调初始值见设计 §3.3，最终部署值按压测调整）。
type ManagerConfig struct {
	Store *store.Store
	Hub   *nodehub.Hub
	Jobs  *jobs.Service
	// ReconcileInterval 为完整对账周期（缺省 60s）。
	ReconcileInterval time.Duration
	// ReceiptRecoveryTimeout 为回执恢复等待时限（缺省 30s）。
	ReceiptRecoveryTimeout time.Duration
	// ReconcileTimeout 为对账报告等待时限（缺省 30s）。
	ReconcileTimeout time.Duration
	// SweepInterval 为离线兜底巡检周期（缺省 15s）。
	SweepInterval time.Duration
	// HeartbeatTimeout 为心跳超时阈值（缺省 45s，与 nodehub 一致）。
	HeartbeatTimeout time.Duration
	// SSHRegenerate 为重连对账 ssh_apply 阶段的期望重生成入口（F15 复查
	// M2 注入 sshgen.Service.Regenerate）：先按当前授权重生成再下发，
	// 兜底提交后刷新钩子失败（ctx 取消/瞬态错误）与过期构建落库；
	// nil 时仅下发已落库期望（原行为，测试兼容）。
	SSHRegenerate func(ctx context.Context, nodeID uuid.UUID) (int64, error)
	Logger        *slog.Logger
}

func (c *ManagerConfig) applyDefaults() {
	if c.ReconcileInterval <= 0 {
		c.ReconcileInterval = nodehub.DefaultReconcileInterval
	}
	if c.ReceiptRecoveryTimeout <= 0 {
		c.ReceiptRecoveryTimeout = 30 * time.Second
	}
	if c.ReconcileTimeout <= 0 {
		c.ReconcileTimeout = 30 * time.Second
	}
	if c.SweepInterval <= 0 {
		c.SweepInterval = 15 * time.Second
	}
	if c.HeartbeatTimeout <= 0 {
		c.HeartbeatTimeout = nodehub.DefaultHeartbeatTimeout
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Manager 消费 F08 状态事件，驱动对账编排、离线处置与兜底巡检（设计 §3.3/§3.4）。
type Manager struct {
	st            *store.Store
	hub           *nodehub.Hub
	jobs          *jobs.Service
	cfg           ManagerConfig
	log           *slog.Logger
	sshRegenerate func(ctx context.Context, nodeID uuid.UUID) (int64, error)

	events chan nodehub.StateEvent

	mu       sync.Mutex
	sessions map[uuid.UUID]*session

	wg sync.WaitGroup
}

// NewManager 构建 Manager 并订阅 F08 状态事件（回调非阻塞入队）。调用方运行 Run。
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.Store == nil || cfg.Hub == nil || cfg.Jobs == nil {
		return nil, errors.New("nodemgr: 需要 Store、Hub 与 Jobs")
	}
	cfg.applyDefaults()
	m := &Manager{
		st:            cfg.Store,
		hub:           cfg.Hub,
		jobs:          cfg.Jobs,
		cfg:           cfg,
		log:           cfg.Logger,
		sshRegenerate: cfg.SSHRegenerate,
		events:        make(chan nodehub.StateEvent, 4096),
		sessions:      make(map[uuid.UUID]*session),
	}
	cfg.Hub.Subscribe(m.onEvent)
	return m, nil
}

// onEvent 为 hub.Subscribe 回调：非阻塞入队；队列满丢弃并记录（兜底巡检与
// 心跳补建覆盖丢失场景，不造成永久漏处置）。
func (m *Manager) onEvent(ev nodehub.StateEvent) {
	select {
	case m.events <- ev:
	default:
		m.log.Warn("节点状态事件队列已满，丢弃", "kind", ev.Kind, "node_id", ev.NodeID)
	}
}

// Run 运行事件消费、周期对账与兜底巡检直到 ctx 取消，随后关断会话并等待协程退出。
func (m *Manager) Run(ctx context.Context) error {
	m.sweep(ctx) // 启动即巡检（覆盖 Controller 重启残留 online）
	reconcileTicker := time.NewTicker(m.cfg.ReconcileInterval)
	sweepTicker := time.NewTicker(m.cfg.SweepInterval)
	defer reconcileTicker.Stop()
	defer sweepTicker.Stop()

	m.wg.Add(1)
	go m.consume(ctx)

	m.log.Info("节点管理服务启动", "reconcile_interval", m.cfg.ReconcileInterval, "sweep_interval", m.cfg.SweepInterval)
	for {
		select {
		case <-ctx.Done():
			m.cancelSessions()
			m.wg.Wait()
			return nil
		case <-reconcileTicker.C:
			m.periodicReconcile(ctx)
		case <-sweepTicker.C:
			m.sweep(ctx)
		}
	}
}

func (m *Manager) consume(ctx context.Context) {
	defer m.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-m.events:
			m.handleEvent(ctx, ev)
		}
	}
}

func (m *Manager) handleEvent(ctx context.Context, ev nodehub.StateEvent) {
	switch ev.Kind {
	case nodehub.StateConnected:
		m.startSession(ev.NodeID, ev.Generation, ev.PendingReceipts)
	case nodehub.StateReceiptProcessed:
		if s := m.matchSession(ev.NodeID, ev.Generation); s != nil && ev.Receipt != nil {
			s.receiptDone(*ev.Receipt)
		}
	case nodehub.StateReconcileReport:
		s := m.matchSession(ev.NodeID, ev.Generation)
		if s != nil {
			s.feedReport(ev.Report, ev.At)
		}
		// 编排核验阶段由 orchestrate 同步核对；其余（周期报告/无会话）异步核对。
		if s == nil || (s.getPhase() != "receipts" && s.getPhase() != "verify") {
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				m.verifyReport(ctx, ev)
			}()
		}
	case nodehub.StateHeartbeat:
		s := m.matchSession(ev.NodeID, ev.Generation)
		if s == nil {
			m.maybeBootstrap(ev)
		} else if s.getPhase() == "failed" {
			s.signalRetry()
		}
	case nodehub.StateHeartbeatTimeout, nodehub.StateDisconnected:
		m.cancelSession(ev.NodeID, ev.Generation)
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.handleOffline(ctx, ev.NodeID, ev.Generation)
		}()
	}
}

// session 为一条连接的对账编排会话（按 nodeID+generation 标识）。
type session struct {
	nodeID     uuid.UUID
	generation int64
	ctx        context.Context
	cancel     context.CancelFunc

	mu           sync.Mutex
	pending      map[nodehub.ReceiptRef]struct{}
	receiptsDone chan struct{}
	doneOnce     sync.Once
	reportCh     chan sessionReport
	retryCh      chan struct{}
	phase        string
}

// sessionReport 为缓冲的对账报告及其控制面接收时刻（F09 复查 M3：核对时间
// 比较以接收时刻钳制节点 sent_at 上界，须携带接收时钟）。
type sessionReport struct {
	report     *nodev1.ReconcileReport
	receivedAt time.Time
}

func newSession(ctx context.Context, nodeID uuid.UUID, generation int64, pending []nodehub.ReceiptRef) *session {
	sctx, cancel := context.WithCancel(ctx)
	s := &session{
		nodeID:       nodeID,
		generation:   generation,
		ctx:          sctx,
		cancel:       cancel,
		pending:      make(map[nodehub.ReceiptRef]struct{}, len(pending)),
		receiptsDone: make(chan struct{}),
		reportCh:     make(chan sessionReport, 1),
		retryCh:      make(chan struct{}, 1),
		phase:        "receipts",
	}
	for _, ref := range pending {
		s.pending[ref] = struct{}{}
	}
	if len(s.pending) == 0 {
		s.doneOnce.Do(func() { close(s.receiptsDone) })
	}
	return s
}

func (s *session) receiptDone(ref nodehub.ReceiptRef) {
	s.mu.Lock()
	delete(s.pending, ref)
	empty := len(s.pending) == 0
	s.mu.Unlock()
	if empty {
		s.doneOnce.Do(func() { close(s.receiptsDone) })
	}
}

func (s *session) pendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

func (s *session) feedReport(rr *nodev1.ReconcileReport, receivedAt time.Time) {
	if rr == nil {
		return
	}
	select {
	case s.reportCh <- sessionReport{report: rr, receivedAt: receivedAt}:
	default: // 已有待消费报告，丢弃旧报告保留最新等待
	}
}

func (s *session) signalRetry() {
	select {
	case s.retryCh <- struct{}{}:
	default:
	}
}

func (s *session) setPhase(p string) {
	s.mu.Lock()
	s.phase = p
	s.mu.Unlock()
}

func (s *session) getPhase() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase
}

func (m *Manager) startSession(nodeID uuid.UUID, generation int64, pending []nodehub.ReceiptRef) {
	m.mu.Lock()
	old := m.sessions[nodeID]
	s := newSession(context.Background(), nodeID, generation, pending)
	m.sessions[nodeID] = s
	m.mu.Unlock()
	if old != nil {
		old.cancel()
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.orchestrate(s)
	}()
}

func (m *Manager) matchSession(nodeID uuid.UUID, generation int64) *session {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[nodeID]
	if s != nil && s.generation == generation {
		return s
	}
	return nil
}

func (m *Manager) cancelSession(nodeID uuid.UUID, generation int64) {
	m.mu.Lock()
	s := m.sessions[nodeID]
	if s != nil && s.generation == generation {
		delete(m.sessions, nodeID)
	}
	m.mu.Unlock()
	if s != nil && s.generation == generation {
		s.cancel()
	}
}

func (m *Manager) cancelSessions() {
	m.mu.Lock()
	ss := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		ss = append(ss, s)
	}
	m.sessions = make(map[uuid.UUID]*session)
	m.mu.Unlock()
	for _, s := range ss {
		s.cancel()
	}
}

// maybeBootstrap 在错过 connected 事件（Manager 启动晚于连接建立）时按库内
// 中间阶段补建会话；声明回执摘要不可知，按无声明处理（回执仍由 F08 正常处理）。
func (m *Manager) maybeBootstrap(ev nodehub.StateEvent) {
	node, err := m.st.NodeByID(context.Background(), ev.NodeID)
	if err != nil {
		return
	}
	if node.ConnectionGeneration != ev.Generation || node.ConnectionStatus != "online" {
		return
	}
	switch node.ReconcileStatus {
	case "receipts", "verify", "ssh_apply":
		m.startSession(ev.NodeID, ev.Generation, nil)
	}
}

// orchestrate 按序执行对账编排（规格 §4），失败重试至多 3 次（心跳触发或 5s 兜底）。
func (m *Manager) orchestrate(s *session) {
	for attempt := 0; attempt < 3; attempt++ {
		if m.runOnce(s) {
			return
		}
		if attempt == 2 {
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.retryCh:
		case <-time.After(5 * time.Second):
		}
	}
}

// runOnce 执行一轮编排：回执恢复→核验→授权应用→恢复写入。成功返回 true。
func (m *Manager) runOnce(s *session) bool {
	ctx := s.ctx
	// ① 回执恢复（Hello 声明的未确认回执由 F08 落库确认，编排等待全部处理完毕）。
	if !m.setPhase(ctx, s, "receipts") {
		return false
	}
	if s.pendingCount() > 0 {
		select {
		case <-s.receiptsDone:
		case <-ctx.Done():
			return false
		case <-time.After(m.cfg.ReceiptRecoveryTimeout):
			m.log.Warn("回执恢复等待超时", "node_id", s.nodeID, "generation", s.generation)
			m.setPhase(ctx, s, "failed")
			return false
		}
	}
	// ② 库存/未决任务/SSH 核验（RequestReconcile → ReconcileReport）。
	if !m.setPhase(ctx, s, "verify") {
		return false
	}
	select {
	case <-s.reportCh: // 清除上一轮残留报告
	default:
	}
	if err := m.hub.RequestReconcile(ctx, s.nodeID, "reconnect"); err != nil {
		m.log.Warn("请求对账失败", "node_id", s.nodeID, "error", err)
		m.setPhase(ctx, s, "failed")
		return false
	}
	var item sessionReport
	select {
	case item = <-s.reportCh:
	case <-ctx.Done():
		return false
	case <-time.After(m.cfg.ReconcileTimeout):
		m.log.Warn("对账报告等待超时", "node_id", s.nodeID, "generation", s.generation)
		m.setPhase(ctx, s, "failed")
		return false
	}
	m.verifyReport(ctx, nodehub.StateEvent{NodeID: s.nodeID, Generation: s.generation, At: item.receivedAt, Report: item.report})
	// ③ 应用当前 SSH 期望快照（无登记跳过；应用版本核验属 F14）。
	if !m.setPhase(ctx, s, "ssh_apply") {
		return false
	}
	// 先按当前授权重生成期望（复查 M2：提交后刷新钩子随请求 ctx 取消/
	// 瞬态失败时期望未推进，重连对账兜底收敛；亦缓解过期构建的持久后果）。
	// 重生成失败不阻断：下发已落库期望（原行为），失败仅记录。
	if m.sshRegenerate != nil {
		if _, err := m.sshRegenerate(ctx, s.nodeID); err != nil {
			m.log.Warn("重连重生成 SSH 期望失败（下发已落库期望）", "node_id", s.nodeID, "error", err)
		}
	}
	if err := m.hub.SendSSHApply(ctx, s.nodeID); err != nil && !errors.Is(err, store.ErrNotFound) {
		m.log.Warn("下发 SSH 快照失败", "node_id", s.nodeID, "error", err)
		m.setPhase(ctx, s, "failed")
		return false
	}
	// ④ 恢复管理写入（sync_status=synced 时判定放开，由心跳/报告持续更新）。
	return m.setPhase(ctx, s, "ready")
}

// setPhase 落库对账阶段（代次守卫），成功返回 true。代次不符（旧连接）或
// 落库错误时关断并移除会话（F09 复查 M4）：瞬时 DB 错误不得留下阻塞补建的
// 死会话——移除后心跳经 maybeBootstrap 按库内中间阶段重建会话接管重试。
func (m *Manager) setPhase(ctx context.Context, s *session, phase string) bool {
	ok, err := m.st.SetNodeReconcilePhase(ctx, s.nodeID, s.generation, phase)
	if err != nil {
		m.log.Error("落库对账阶段失败", "node_id", s.nodeID, "phase", phase, "error", err)
	}
	if err != nil || !ok {
		m.dropSession(s)
		s.cancel()
		return false
	}
	s.setPhase(phase)
	return true
}

// dropSession 从会话表移除本会话（仅当仍为当前会话，避免误删新代次会话）。
func (m *Manager) dropSession(s *session) {
	m.mu.Lock()
	if m.sessions[s.nodeID] == s {
		delete(m.sessions, s.nodeID)
	}
	m.mu.Unlock()
}

// verifyReport 消费对账报告核对未决任务（规格 §4.1）：节点权威报告（synced）+
// 无执行回执 + 报告快照早于任务最后更新 → 核实从未执行，取消并撤销未提交登记。
func (m *Manager) verifyReport(ctx context.Context, ev nodehub.StateEvent) {
	if ev.Report == nil {
		return
	}
	node, err := m.st.NodeByID(ctx, ev.NodeID)
	if err != nil {
		return
	}
	if node.ConnectionGeneration != ev.Generation || node.ConnectionStatus != "online" {
		return // 过期代次报告不处置
	}
	rr := ev.Report
	if rr.GetSyncStatus() != nodev1.SyncStatus_SYNC_STATUS_SYNCED {
		return // 节点尚未完成同步，报告不具权威（fail-closed）
	}
	// 快照时点以控制面接收时刻钳制上界（F09 复查 M3）：sent_at 为节点时钟，
	// updated_at 为 DB 时钟，节点时钟偏快会收缩「快照后新分发」保护窗；
	// 取 min(sent_at, 接收时刻) 把偏移影响限制在报告交付延迟内（fail-closed 方向）。
	sentAt := rr.GetSentAt().AsTime()
	receivedAt := ev.At
	if receivedAt.IsZero() {
		receivedAt = time.Now()
	}
	if receivedAt.Before(sentAt) {
		sentAt = receivedAt
	}
	pending := make(map[string]struct{}, len(rr.GetPendingJobIds()))
	for _, id := range rr.GetPendingJobIds() {
		pending[id] = struct{}{}
	}
	list, err := m.st.ListReconcileJobsByNode(ctx, ev.NodeID)
	if err != nil {
		m.log.Error("查询核对任务失败", "node_id", ev.NodeID, "error", err)
		return
	}
	for _, job := range list {
		if _, ok := pending[job.ID.String()]; ok {
			continue // 节点仍在执行
		}
		receipts, err := m.st.ListJobReceipts(ctx, job.ID)
		if err != nil {
			m.log.Error("查询执行记录失败", "job_id", job.ID, "error", err)
			continue
		}
		if len(receipts) > 0 {
			continue // 回执路径处置
		}
		if job.UpdatedAt.After(sentAt) {
			continue // 报告快照后新分发，本轮不判定
		}
		m.resolveNeverExecuted(ctx, job)
	}
}

func (m *Manager) resolveNeverExecuted(ctx context.Context, job *store.Job) {
	const reason = "对账核验：节点无此任务记录且无执行回执"
	var err error
	if job.Status == store.JobPendingVerification {
		err = m.jobs.ResolvePendingVerification(ctx, job.ID, store.JobCancelled, nil, reason)
	} else {
		// 核实证据（节点权威报告无记录且无回执）强于分发状态：经核实取消
		// 入口处置，不走快照提交情况复核（F05 复查 R5 区分两类取消）；取消
		// 事务内复核回执（M1），命中转待核对保留。
		var status store.JobStatus
		status, err = m.jobs.CancelVerifiedNeverExecuted(ctx, job.ID, reason)
		if err == nil && status == store.JobPendingVerification {
			m.log.Info("核对取消发现执行回执，转待核对保留", "job_id", job.ID, "node_id", job.NodeID)
			return
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrInvalidTransition) || errors.Is(err, store.ErrNotFound) {
			return // 并发已处置（含回执守卫拒绝取消，M1）
		}
		m.log.Error("核对取消任务失败", "job_id", job.ID, "error", err)
		return
	}
	m.log.Info("核对取消未执行任务", "job_id", job.ID, "node_id", job.NodeID)
}

// handleOffline 节点离线处置（规格 §5）：代次守卫后按实际提交情况分流未决任务。
func (m *Manager) handleOffline(ctx context.Context, nodeID uuid.UUID, generation int64) {
	node, err := m.st.NodeByID(ctx, nodeID)
	if err != nil {
		m.log.Error("离线处置读取节点失败", "node_id", nodeID, "error", err)
		return
	}
	if node.ConnectionGeneration != generation {
		return // 旧连接事件，节点已重连
	}
	cancelled, pending, err := m.jobs.HandleNodeOffline(ctx, nodeID, generation)
	if err != nil {
		m.log.Error("离线处置失败", "node_id", nodeID, "error", err)
		return
	}
	if cancelled > 0 || pending > 0 {
		m.log.Info("节点离线处置", "node_id", nodeID, "cancelled", cancelled, "pending_verification", pending)
	}
}

// sweep 兜底巡检（规格 §5）：库内残留在线但观测过期且 Hub 无存活连接的节点 →
// 置 offline 并离线处置（覆盖 Controller 重启与事件丢失）。
func (m *Manager) sweep(ctx context.Context) {
	cutoff := time.Now().Add(-m.cfg.HeartbeatTimeout)
	nodes, err := m.st.ListStaleOnlineNodes(ctx, cutoff)
	if err != nil {
		m.log.Error("兜底巡检查询失败", "error", err)
		return
	}
	for _, n := range nodes {
		if m.hub.HasConnection(n.ID) {
			continue // 存活连接，由 hub 心跳监视处置
		}
		if err := m.st.NodeDisconnected(ctx, n.ID, n.ConnectionGeneration); err != nil {
			m.log.Error("巡检置离线失败", "node_id", n.ID, "error", err)
			continue
		}
		m.cancelSession(n.ID, n.ConnectionGeneration)
		m.handleOffline(ctx, n.ID, n.ConnectionGeneration)
	}
}

// periodicReconcile 周期对账（设计 §3.3：每 60s 完整对账）：在线且 ready 节点。
func (m *Manager) periodicReconcile(ctx context.Context) {
	ids, err := m.st.ListOnlineReadyNodeIDs(ctx)
	if err != nil {
		m.log.Error("周期对账查询失败", "error", err)
		return
	}
	for _, id := range ids {
		if err := m.hub.RequestReconcile(ctx, id, "periodic"); err != nil && !errors.Is(err, nodehub.ErrNoConnection) {
			m.log.Warn("周期对账请求失败", "node_id", id, "error", err)
		}
	}
}
