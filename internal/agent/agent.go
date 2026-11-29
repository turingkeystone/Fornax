package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/nodeconn"
	"github.com/turingkeystone/fornax/internal/pki"
)

// Agent 为节点侧 Gateway Agent：维护对 Controller 的管理连接，协调本机
// 任务、状态与授权同步（设计 §3.4/§4）。
type Agent struct {
	cfg            Config
	log            *slog.Logger
	caPool         *x509.CertPool
	creds          CredentialStore
	enroll         EnrollClient
	executor       ExecutorClient
	adapter        AdapterClient
	warpgateHealth func(context.Context) ComponentHealth
	store          *Store
	conn           *nodeconn.Conn

	cert       atomic.Pointer[tls.Certificate]
	syncStatus atomic.Int32

	execCtx    context.Context
	execCancel context.CancelFunc

	mu      sync.Mutex
	cancels map[string]context.CancelFunc

	// 在途协程治理（复查 M4）：任务/SSH/对账协程纳入 WaitGroup，退出按
	// ShutdownTimeout 有界等待落库；stopping 后不再派发新协程。
	taskMu   sync.Mutex
	taskWg   sync.WaitGroup
	stopping bool
	waitMu   sync.Mutex
	waited   bool

	applyMu     sync.Mutex  // SSH 应用串行（复查 M9）
	reconciling atomic.Bool // 对账单飞（复查 M8）
	syncMu      sync.Mutex  // 同步状态与代次事件互斥（复查 M8）
}

// New 构造 Agent：解析 CA → 引导凭据（注册/恢复/直连）→ 打开本地 SQLite →
// 建立管理连接（nodeconn）。本机 Executor/Adapter 缺省为 F10 占位（F11/F14 接入）。
func New(cfg Config) (*Agent, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(cfg.CACertPEM) {
		return nil, fmt.Errorf("agent: 非法 CA 证书 PEM")
	}
	creds := cfg.Credentials
	if creds == nil {
		creds = newFileCredentialStore(cfg.StateDir)
	}
	a := &Agent{
		cfg: cfg, log: cfg.Logger, caPool: caPool, creds: creds,
		executor: cfg.Executor, adapter: cfg.Adapter, warpgateHealth: cfg.WarpgateHealth,
		cancels: make(map[string]context.CancelFunc),
	}
	a.execCtx, a.execCancel = context.WithCancel(context.Background())
	a.syncStatus.Store(int32(nodev1.SyncStatus_SYNC_STATUS_SYNCING))

	a.enroll = cfg.Enroll
	if a.enroll == nil {
		a.enroll = newHTTPEnrollClient(cfg.EnrollmentAddr, cfg.ControllerAddr, cfg.ServerName, caPool,
			func() *tls.Certificate { return a.cert.Load() })
	}

	cert, err := bootstrap(a.execCtx, cfg, creds, a.enroll, caPool)
	if err != nil {
		a.execCancel()
		return nil, fmt.Errorf("agent: 凭据引导: %w", err)
	}
	a.cert.Store(cert)

	// 节点 SSH Client Key 引导（F20，设计 §9.1）：凭据就绪后生成/复用密钥对，
	// 私钥写入 Warpgate 密钥目录，公钥经管理 mTLS 入口登记（须客户端证书）。
	registrar, _ := a.enroll.(SSHMaterialRegistrar)
	if err := provisionSSHClientKey(a.execCtx, cfg, registrar); err != nil {
		a.execCancel()
		return nil, fmt.Errorf("agent: 节点 SSH Client Key 引导: %w", err)
	}

	st, err := openStore(filepath.Join(cfg.StateDir, "agent.db"))
	if err != nil {
		a.execCancel()
		return nil, err
	}
	a.store = st

	conn, err := nodeconn.New(nodeconn.Config{
		Addr:              cfg.ControllerAddr,
		NodeID:            cfg.NodeID,
		AgentVersion:      cfg.AgentVersion,
		Capabilities:      cfg.Capabilities,
		RootCAs:           caPool,
		ServerName:        cfg.ServerName,
		ClientCert:        cert,
		HeartbeatInterval: cfg.HeartbeatInterval,
		Receipts:          st,
		Health:            a.health,
		Handlers: nodeconn.Handlers{
			OnTaskDispatch:     a.handleTaskDispatch,
			OnSSHApply:         a.handleSSHApply,
			OnReconcileRequest: a.handleReconcileRequest,
			OnTaskCancel:       a.handleTaskCancel,
		},
		BackoffRand:  cfg.BackoffRand,
		DialOptions:  cfg.DialOptions,
		OnGeneration: a.onGeneration,
		Logger:       cfg.Logger,
	})
	if err != nil {
		st.Close()
		a.execCancel()
		return nil, err
	}
	a.conn = conn
	return a, nil
}

// Run 运行管理连接循环与监控/续期定时，直到 ctx 取消。启动时先对非终态
// 记录发起再核验（设计 §4.3：重启后先读持久化记录再核验实际结果，复查 M5）
// 并清理超期终态记录（复查 M11）；退出按 ShutdownTimeout 有界等待在途协程
// 落库（复查 M4）。代次变化经 nodeconn OnGeneration 事件通知（复查 M8）。
func (a *Agent) Run(ctx context.Context) error {
	go func() {
		select {
		case <-ctx.Done():
			a.execCancel()
		case <-a.execCtx.Done():
		}
	}()
	a.startupReverify()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = a.conn.Run(a.execCtx) }()
	go func() { defer wg.Done(); a.metricsLoop(a.execCtx) }()
	go func() { defer wg.Done(); a.renewalLoop(a.execCtx) }()
	<-a.execCtx.Done()
	_ = a.conn.Close()
	wg.Wait()
	a.waitInFlight()
	return nil
}

// Close 释放本地资源（取消执行上下文、按超时等待在途落库、关闭连接与本地
// 库；真实本机 Executor/Adapter 客户端连接一并关闭，F12/F14）。
func (a *Agent) Close() error {
	a.execCancel()
	a.waitInFlight()
	if a.conn != nil {
		_ = a.conn.Close()
	}
	if closer, ok := a.executor.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	if closer, ok := a.adapter.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
	if a.store != nil {
		return a.store.Close()
	}
	return nil
}

// goTask 派发在途协程（任务/SSH/对账，纳入退出等待，复查 M4）。退出等待
// 开始后（stopping）拒绝新派发：未执行的分发由 Controller 重连后重发。
func (a *Agent) goTask(fn func()) bool {
	a.taskMu.Lock()
	defer a.taskMu.Unlock()
	if a.stopping {
		return false
	}
	a.taskWg.Add(1)
	go func() {
		defer a.taskWg.Done()
		fn()
	}()
	return true
}

// waitInFlight 按 ShutdownTimeout 有界等待在途协程完成落库（复查 M4）。
// 首次调用执行等待（waitMu 串行，总预算单一）；超时记警告，未落库结果
// 保留待重启再核验。
func (a *Agent) waitInFlight() {
	a.taskMu.Lock()
	a.stopping = true
	a.taskMu.Unlock()
	a.waitMu.Lock()
	defer a.waitMu.Unlock()
	if a.waited {
		return
	}
	done := make(chan struct{})
	go func() {
		a.taskWg.Wait()
		close(done)
	}()
	timer := time.NewTimer(a.cfg.ShutdownTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		a.log.WarnContext(a.execCtx, "优雅退出等待在途任务超时（未落库结果保留待重启核验）",
			"timeout", a.cfg.ShutdownTimeout)
	}
	a.waited = true
}

// startupReverify 启动再核验（复查 M5/M11）：清理超期终态记录；对非终态
// 记录经 Execute 幂等重放核验实际结果（Executor 终态重放、未终态回 RUNNING，
// 不重新提交）。
func (a *Agent) startupReverify() {
	if n, err := a.store.cleanupJobRecords(time.Now()); err != nil {
		a.log.WarnContext(a.execCtx, "清理超期任务记录失败", "error", err)
	} else if n > 0 {
		a.log.InfoContext(a.execCtx, "清理超期终态任务记录", "count", n)
	}
	ids, err := a.store.pendingJobIDs()
	if err != nil {
		a.log.ErrorContext(a.execCtx, "启动读取未决任务失败", "error", err)
		return
	}
	for _, id := range ids {
		rec, err := a.store.jobRecord(id)
		if err != nil || rec == nil || rec.terminal() {
			continue
		}
		a.launchTask(dispatchFromRecord(rec), rec, rec.Generation)
	}
}

// dispatchFromRecord 由持久化记录重建分发（再核验用原始参数，复查 M5）。
func dispatchFromRecord(rec *jobRecord) *nodev1.TaskDispatch {
	return &nodev1.TaskDispatch{
		JobId: rec.JobID, Kind: rec.Kind, Params: rec.Params,
		DesiredChanges: rec.DesiredChanges, ConfigVersion: rec.ConfigVersion,
	}
}

// --- 心跳健康（F09 组件名约定：executor / ssh-adapter / warpgate）---

func (a *Agent) health() nodeconn.HealthState {
	ctx, cancel := context.WithTimeout(a.execCtx, 5*time.Second)
	defer cancel()
	exec := a.executor.Health(ctx)
	adapter := a.adapter.Health(ctx)
	wg := a.warpgateHealth(ctx)
	return nodeconn.HealthState{
		AppHealthy: true,
		Components: []*nodev1.ComponentHealth{
			{Name: ComponentExecutor, Healthy: exec.Healthy, Detail: exec.Detail},
			{Name: ComponentSSHAdapter, Healthy: adapter.Healthy, Detail: adapter.Detail},
			{Name: ComponentWarpgate, Healthy: wg.Healthy, Detail: wg.Detail},
		},
		SyncStatus: nodev1.SyncStatus(a.syncStatus.Load()),
	}
}

// onGeneration 为 nodeconn 代次生效事件回调（复查 M8：替代 200ms 轮询，
// 消除滞后重置）：新代次（重连）重置同步状态为 SYNCING，待本代次对账报告
// 完成后置 SYNCED（设计 §3.4：重连先对账再恢复写入）。与对账完成的状态
// 写入经 syncMu 互斥，保证代次事件与状态写入的顺序一致。
func (a *Agent) onGeneration(gen int64) {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if gen > 0 {
		a.syncStatus.Store(int32(nodev1.SyncStatus_SYNC_STATUS_SYNCING))
	}
}

// --- 任务协调（幂等辨别，设计 §2.4/§3.4）---

func (a *Agent) handleTaskDispatch(_ context.Context, d *nodev1.TaskDispatch) {
	jobID := d.GetJobId()
	fingerprint := paramsFingerprint(d.GetParams())
	gen := a.conn.Generation()
	rec, err := a.store.jobRecord(jobID)
	if err != nil {
		a.log.WarnContext(a.execCtx, "读取任务记录失败", "job_id", jobID, "error", err)
		return
	}
	if rec != nil {
		// 重复分发：查本地记录辨别，不重复提交（结果未明时不重新提交
		// 删除/重建/重启类，设计 §2.4）。
		if rec.ParamsFingerprint != fingerprint {
			a.log.WarnContext(a.execCtx, "重复分发参数指纹不符（以任务身份为准）", "job_id", jobID)
		}
		if rec.terminal() {
			a.sendReceipt(&nodev1.TaskReceipt{
				JobId: jobID, Status: rec.Status, Result: rec.Result, Error: rec.Error, Submitted: rec.Submitted,
			})
			return
		}
		a.sendReceipt(&nodev1.TaskReceipt{
			JobId: jobID, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: rec.Submitted,
		})
		// 非终态且无在途执行（重启/结果未明后协程已退出）：再次调用 Execute
		// 幂等核验（Executor 终态重放、未终态回 RUNNING，不重新提交；复查 M5）。
		a.mu.Lock()
		_, inflight := a.cancels[jobID]
		a.mu.Unlock()
		if !inflight {
			a.launchTask(dispatchFromRecord(rec), rec, rec.Generation)
		}
		return
	}
	// 新任务：同步落记录（running，含原始参数供再核验），使后续重复分发可
	// 辨别；执行另行派发（断线时已提交操作继续，结果落本地待重连上报）。
	rec = &jobRecord{
		JobID: jobID, Kind: d.GetKind(), ParamsFingerprint: fingerprint,
		Params: d.GetParams(), DesiredChanges: d.GetDesiredChanges(), ConfigVersion: d.GetConfigVersion(),
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true,
		Generation: gen, StartedAt: time.Now(),
	}
	if err := a.store.upsertJobRecord(rec); err != nil {
		a.log.WarnContext(a.execCtx, "保存任务记录失败", "job_id", jobID, "error", err)
		return
	}
	a.launchTask(d, rec, gen)
}

// launchTask 同步注册取消上下文后派发执行（复查 M6：取消注册先于派发，
// 闭合取消先到的窗口；复查 M4：协程纳入退出等待）。同 job 已在途则跳过。
func (a *Agent) launchTask(d *nodev1.TaskDispatch, rec *jobRecord, gen int64) {
	execCtx, cancel := context.WithCancel(a.execCtx)
	a.mu.Lock()
	if _, ok := a.cancels[rec.JobID]; ok {
		a.mu.Unlock()
		cancel()
		return
	}
	a.cancels[rec.JobID] = cancel
	a.mu.Unlock()
	if !a.goTask(func() { a.executeTask(execCtx, d, rec, gen, cancel) }) {
		cancel()
		a.mu.Lock()
		delete(a.cancels, rec.JobID)
		a.mu.Unlock()
	}
}

// maxResultBytes 为本地结果落库上限（复查 M11：单行 result 无界防护）。
// 超限结果省略并标注（状态不变），详情见 Executor 侧记录。
const maxResultBytes = 1 << 20

// errUnknownKind 为未知任务种类哨兵（明确失败，非传输错误）。
var errUnknownKind = errors.New("agent: 未知任务种类")

// executeTask 路由执行并落结果 + 回执。使用 Agent 生命周期上下文（断线继续）。
// 取消上下文由 launchTask 同步注册（复查 M6）；传输错误经幂等重放核验，
// 核验不可达保留非终态（复查 M10）；终态写入经条件写（复查 M6）。
func (a *Agent) executeTask(ctx context.Context, d *nodev1.TaskDispatch, rec *jobRecord, gen int64, cancel context.CancelFunc) {
	defer func() {
		cancel()
		a.mu.Lock()
		delete(a.cancels, rec.JobID)
		a.mu.Unlock()
	}()
	// route 前复核（复查 M6）：已取消等终态处置的记录不再执行底层操作。
	if current, rerr := a.store.jobRecord(rec.JobID); rerr == nil && current != nil && current.terminal() {
		return
	}
	result, err := a.route(ctx, d)
	if err != nil && !errors.Is(err, errUnknownKind) && ctx.Err() == nil {
		// 传输错误提交情况不明（设计 §2.4/§3.4）：经 Execute 幂等重放核验
		//（同 job 再调用，Executor 终态重放/未终态回 RUNNING，不重新提交）。
		a.log.WarnContext(ctx, "执行传输错误（提交情况不明），幂等重放核验", "job_id", rec.JobID, "error", err)
		result, err = a.route(ctx, d)
	}
	// 完成前复核记录：若已被取消等终态处置，不覆盖。
	if current, rerr := a.store.jobRecord(rec.JobID); rerr == nil && current != nil && current.terminal() {
		return
	}
	finished := time.Now()
	if err != nil {
		if errors.Is(err, errUnknownKind) {
			// 明确失败（未提交）：落终态 + 回执。
			rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED
			rec.Error = err.Error()
			rec.Submitted = false
			rec.FinishedAt = finished
			a.finishAndReport(rec, gen, finished)
			return
		}
		// 核验不可达/取消：结果未明，保留非终态待再核验（复查 M10），
		// 不得断言 Submitted=false。落库失败仅记日志（记录仍为分发时 RUNNING）。
		a.log.ErrorContext(ctx, "执行结果未明（保留非终态待再核验）", "job_id", rec.JobID, "error", err)
		rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING
		rec.Error = "执行结果未明（保留待再核验）: " + err.Error()
		rec.FinishedAt = time.Time{}
		applied, ferr := a.store.finishJobRecord(rec)
		if ferr != nil {
			a.log.ErrorContext(ctx, "保存任务记录失败", "job_id", rec.JobID, "error", ferr)
			return
		}
		if applied {
			a.sendReceipt(&nodev1.TaskReceipt{
				JobId: rec.JobID, Status: rec.Status, Submitted: rec.Submitted, Error: rec.Error,
			})
		}
		return
	}
	rec.Status = result.Status
	rec.Result = result.Result
	rec.Error = result.Error
	rec.Submitted = result.Submitted
	rec.FinishedAt = finished
	if len(rec.Result) > maxResultBytes {
		a.log.WarnContext(ctx, "执行结果超出本地上限（省略落库）", "job_id", rec.JobID, "bytes", len(rec.Result))
		rec.Result = nil
		rec.Error = strings.TrimSpace(rec.Error + " 结果超出本地上限（1 MiB），已省略（详见 Executor 记录）")
	}
	a.finishAndReport(rec, gen, finished)
}

// finishAndReport 条件落库终态/进度并回执（复查 M6：条件写未应用=已终态，
// 不覆盖不重发；复查 M4：落库失败 Error 级日志，回执仍尝试独立入库交付）。
func (a *Agent) finishAndReport(rec *jobRecord, gen int64, finished time.Time) {
	applied, err := a.store.finishJobRecord(rec)
	if err != nil {
		a.log.ErrorContext(a.execCtx, "保存任务记录失败（回执仍尝试交付）", "job_id", rec.JobID, "error", err)
	} else if !applied {
		return
	}
	a.sendReceipt(&nodev1.TaskReceipt{
		JobId: rec.JobID, Generation: gen, Status: rec.Status, Result: rec.Result, Error: rec.Error,
		Submitted: rec.Submitted, StartedAt: timestamppb.New(rec.StartedAt), FinishedAt: timestamppb.New(finished),
	})
}

// route 按任务种类路由到本机客户端（实例/卷/GPU/漂移恢复/Project 开通 →
// Executor；SSH 快照经 SSHApply 消息 → Adapter）。未知种类拒绝（fail-closed）。
func (a *Agent) route(ctx context.Context, d *nodev1.TaskDispatch) (*TaskResult, error) {
	switch d.GetKind() {
	case "instance_create", "instance_delete", "instance_power", "instance_rebuild", "instance_resize",
		"volume_create", "volume_delete", "volume_resize", "gpu_assign", "gpu_unassign", "drift_restore",
		"project_provision":
		return a.executor.Execute(ctx, &Task{
			JobID: d.GetJobId(), Kind: d.GetKind(), Params: d.GetParams(),
			DesiredChanges: d.GetDesiredChanges(), ConfigVersion: d.GetConfigVersion(),
		})
	default:
		return nil, fmt.Errorf("%w %q", errUnknownKind, d.GetKind())
	}
}

func (a *Agent) handleTaskCancel(_ context.Context, c *nodev1.TaskCancel) {
	jobID := c.GetJobId()
	rec, err := a.store.jobRecord(jobID)
	if err != nil || rec == nil || rec.terminal() {
		return
	}
	// 取消执行上下文（已提交底层的操作由 Executor 核验实际状态，F11）。
	a.mu.Lock()
	if cancel, ok := a.cancels[jobID]; ok {
		cancel()
	}
	a.mu.Unlock()
	rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED
	rec.FinishedAt = time.Now()
	// 条件写（复查 M6）：完成先落终态时不覆盖、不发取消回执。
	applied, err := a.store.finishJobRecord(rec)
	if err != nil {
		a.log.ErrorContext(a.execCtx, "保存取消记录失败", "job_id", jobID, "error", err)
		return
	}
	if !applied {
		return
	}
	a.sendReceipt(&nodev1.TaskReceipt{
		JobId: jobID, Status: rec.Status, Submitted: rec.Submitted, Error: c.GetReason(),
	})
}

func (a *Agent) sendReceipt(r *nodev1.TaskReceipt) {
	if err := a.conn.SendReceipt(a.execCtx, r); err != nil {
		a.log.WarnContext(a.execCtx, "发送回执失败（保留待重连）", "job_id", r.GetJobId(), "error", err)
	}
}

func paramsFingerprint(params []byte) string {
	sum := sha256.Sum256(params)
	return hex.EncodeToString(sum[:])
}

// --- SSH 快照应用（设计 §9.2）---

func (a *Agent) handleSSHApply(_ context.Context, s *nodev1.SSHApply) {
	a.goTask(func() { a.applySSH(a.execCtx, s) })
}

func (a *Agent) applySSH(ctx context.Context, s *nodev1.SSHApply) {
	// Agent 层串行（复查 M9，设计 §4.3/§9.2）：本地版本/快照登记不得因
	// 并发应用乱序回退（saveSSHConfig 另有单调守卫兜底）。
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	status := &nodev1.SSHApplyStatus{AppliedAt: timestamppb.Now()}
	ssh, _ := a.store.sshConfig()
	result, err := a.adapter.ApplySSH(ctx, s.GetVersion(), s.GetSnapshot())
	if err != nil {
		status.Error = err.Error()
		status.AppliedVersion = ssh.AppliedVersion
		status.LastValidVersion = ssh.LastValidVersion
	} else {
		status.AppliedVersion = result.AppliedVersion
		status.LastValidVersion = result.LastValidVersion
		status.Error = result.Error
		if result.Error == "" {
			// 实际核验通过：登记已应用版本并保存为最后有效授权。
			_ = a.store.saveSSHConfig(result.LastValidVersion, s.GetSnapshot())
			// 跟踪首次有效授权生效（新节点开放 SSH 的前置，核验在 Adapter/Warpgate）。
			_ = a.store.setState("ssh_ever_valid", "1")
		}
	}
	if err := a.conn.Send(ctx, &nodev1.AgentMessage{Body: &nodev1.AgentMessage_SshStatus{SshStatus: status}}); err != nil {
		a.log.WarnContext(ctx, "发送 SSH 应用状态失败", "error", err)
	}
}

// --- 对账（设计 §3.4：核对实际状态、更新库存；响应 Controller 编排）---

func (a *Agent) handleReconcileRequest(_ context.Context, _ *nodev1.ReconcileRequest) {
	// 绑定触发代次 + 单飞（复查 M8）：旧代次触发的对账成果不得经新代次
	// 会话权威化；Inventory 慢于请求周期时不累积协程。
	gen := a.conn.Generation()
	if !a.reconciling.CompareAndSwap(false, true) {
		return
	}
	if !a.goTask(func() {
		defer a.reconciling.Store(false)
		a.reconcile(a.execCtx, gen)
	}) {
		a.reconciling.Store(false)
	}
}

func (a *Agent) reconcile(ctx context.Context, boundGen int64) {
	syncStatus := nodev1.SyncStatus_SYNC_STATUS_SYNCED
	inventory, err := a.executor.Inventory(ctx)
	if err != nil {
		syncStatus = nodev1.SyncStatus_SYNC_STATUS_FAILED
		a.log.WarnContext(ctx, "库存核验失败", "error", err)
	}
	// 本地读失败即降级 FAILED（复查 M7：不得发 SYNCED 致 Controller 误判
	//「从未执行」取消在跑任务；报告无错误字段，失败经 sync_status 承载）。
	pending, perr := a.store.pendingJobIDs()
	if perr != nil {
		syncStatus = nodev1.SyncStatus_SYNC_STATUS_FAILED
		a.log.WarnContext(ctx, "读取未决任务失败（对账降级）", "error", perr)
	}
	ssh, serr := a.store.sshConfig()
	if serr != nil {
		syncStatus = nodev1.SyncStatus_SYNC_STATUS_FAILED
		a.log.WarnContext(ctx, "读取 SSH 配置失败（对账降级）", "error", serr)
	}
	// 未决且无在途执行的任务经 Execute 幂等再核验（复查 M5/M10：结果未明
	// 记录的对账兜底，Executor 不重新提交）。
	if perr == nil {
		for _, id := range pending {
			a.mu.Lock()
			_, inflight := a.cancels[id]
			a.mu.Unlock()
			if inflight {
				continue
			}
			rec, rerr := a.store.jobRecord(id)
			if rerr != nil || rec == nil || rec.terminal() {
				continue
			}
			a.launchTask(dispatchFromRecord(rec), rec, rec.Generation)
		}
	}
	report := &nodev1.ReconcileReport{
		SentAt:              timestamppb.Now(),
		InventorySummary:    inventory,
		PendingJobIds:       pending,
		SshAppliedVersion:   ssh.AppliedVersion,
		SshLastValidVersion: ssh.LastValidVersion,
		SyncStatus:          syncStatus,
	}
	// 代次绑定发送（复查 M8）：会话代次已变即丢弃，不经新代次会话发出。
	if err := a.conn.SendAtGeneration(ctx, boundGen, &nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: report}}); err != nil {
		a.log.WarnContext(ctx, "发送对账报告失败（过期代次弃发或无流）", "error", err, "generation", boundGen)
		return
	}
	// 与代次事件互斥（复查 M8）：发送后若已跨代次，不得以旧代次成果置 SYNCED。
	a.syncMu.Lock()
	if a.conn.Generation() == boundGen {
		a.syncStatus.Store(int32(syncStatus))
	}
	a.syncMu.Unlock()
}

// --- 监控上报（独立 unary，10s，设计 §3.3/§10.1）---

func (a *Agent) metricsLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.MetricsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		report, err := a.executor.Metrics(ctx)
		if err != nil {
			a.log.WarnContext(ctx, "监控采样失败", "error", err)
			continue
		}
		report.NodeId = a.cfg.NodeID.String()
		if report.SampledAt == nil {
			report.SampledAt = timestamppb.Now()
		}
		if degraded := report.GetDegradedSources(); len(degraded) > 0 {
			// 缺失采集来源降级标注（不伪造）；周期上报避免刷屏用 Debug。
			a.log.DebugContext(ctx, "监控采样来源降级", "sources", degraded)
		}
		if _, err := a.conn.ReportMetrics(ctx, report); err != nil {
			a.log.WarnContext(ctx, "监控上报失败", "error", err)
		}
	}
}

// --- 客户端证书续期（过半阈值，原子切换，设计 §3.1/§3.2，F06 规则）---

func (a *Agent) renewalLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.RenewalCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		a.renewIfDue(ctx)
		// 超期终态记录周期清理（复查 M11：长运行节点无界增长治理）。
		if n, err := a.store.cleanupJobRecords(time.Now()); err != nil {
			a.log.WarnContext(ctx, "清理超期任务记录失败", "error", err)
		} else if n > 0 {
			a.log.InfoContext(ctx, "清理超期终态任务记录", "count", n)
		}
	}
}

func (a *Agent) renewIfDue(ctx context.Context) {
	cert := a.cert.Load()
	if cert == nil || cert.Leaf == nil {
		return
	}
	if certExpired(cert, time.Now()) {
		// 运行期证书已过期（复查 M1）：管理 mTLS 续期门控必然拒绝（F07 §4.2），
		// 改走 JWT 恢复（设计 §3.2：仍获授权的节点过期后自动恢复；F07 过期
		// 恢复无需批准）。失败保留旧凭据待下一周期重试。
		newCert, err := enrollAndSwap(ctx, a.cfg, a.creds, a.enroll, a.caPool, "recover")
		if err != nil {
			a.log.WarnContext(ctx, "过期证书恢复失败（待下一周期重试）", "error", err)
			return
		}
		a.cert.Store(newCert)
		a.conn.SetClientCertificate(newCert)
		a.log.InfoContext(ctx, "过期证书已经 JWT 恢复切换", "serial", newCert.Leaf.SerialNumber.String())
		return
	}
	if !pki.NeedsRenewal(cert.Leaf.NotBefore, cert.Leaf.NotAfter, time.Now()) {
		return
	}
	newCert, err := renewCredentials(ctx, a.cfg, a.creds, a.enroll, a.caPool)
	if err != nil {
		// 切换失败保留旧凭据（文件回滚 + 内存态不变），等待下一周期重试。
		a.log.WarnContext(ctx, "客户端证书续期失败（保留旧凭据）", "error", err)
		return
	}
	a.cert.Store(newCert)
	a.conn.SetClientCertificate(newCert)
	a.log.InfoContext(ctx, "客户端证书已续期切换", "serial", newCert.Leaf.SerialNumber.String())
}
