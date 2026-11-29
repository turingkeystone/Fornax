package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// Dispatcher 为任务分发接口（设计 §2.4：Worker 短事务领取并分发，远程执行由状态跟踪）。
// 真实 gRPC 管理通道分发在 F08/F09 接入；本功能以接口 + 测试 fake 解耦。
//
// Send 回执语义：
//   - 返回 nil 错误：节点已确认接收任务（已提交给节点），receipt 为接收回执
//     （连接代次/接收时间/载荷），Worker 据此置 dispatched 并登记回执；
//   - ErrNotSubmitted：确定未提交（如节点无管理连接），任务按 §3.4 取消；
//   - ErrDispatchDeferred：分发能力暂不可用（占位分发器），任务退回队列，不计尝试；
//   - 其他错误（超时/连接中断等）：提交情况不明，任务转 pending_verification 保留锁。
type Dispatcher interface {
	Send(ctx context.Context, job *store.Job) (*SendReceipt, error)
}

// SendReceipt 为节点接收回执。
type SendReceipt struct {
	ConnectionGeneration int64
	ReceivedAt           time.Time
	Payload              json.RawMessage
}

var (
	// ErrNotSubmitted 表示任务确定未提交给节点（可安全取消）。
	ErrNotSubmitted = errors.New("jobs: 任务未提交")
	// ErrDispatchDeferred 表示分发能力暂不可用，任务退回队列等待（不取消、不计尝试）。
	ErrDispatchDeferred = errors.New("jobs: 分发暂缓")
)

// WorkerConfig 为领取循环参数。
type WorkerConfig struct {
	WorkerID        string        // 领取者标识（claimed_by）
	Concurrency     int           // 并发处理上限
	ClaimInterval   time.Duration // 领取轮询间隔
	Lease           time.Duration // 领取租约（须大于 DispatchTimeout）
	DispatchTimeout time.Duration // 单次分发超时
	MaxAttempts     int           // 分发尝试上限（超过按未提交取消）
	ReclaimInterval time.Duration // 租约到期回收间隔
}

// DefaultWorkerConfig 返回联调默认值（最终部署值按压测调整，设计 §3.3）。
func DefaultWorkerConfig() WorkerConfig {
	return WorkerConfig{
		WorkerID:        "worker-" + uuid.NewString()[:8],
		Concurrency:     4,
		ClaimInterval:   time.Second,
		Lease:           2 * time.Minute,
		DispatchTimeout: 30 * time.Second,
		MaxAttempts:     5,
		ReclaimInterval: 10 * time.Second,
	}
}

func (c WorkerConfig) validate() error {
	if c.WorkerID == "" {
		return fmt.Errorf("jobs: WorkerID 不能为空")
	}
	if c.Concurrency <= 0 {
		return fmt.Errorf("jobs: Concurrency 必须为正")
	}
	if c.ClaimInterval <= 0 || c.ReclaimInterval <= 0 {
		return fmt.Errorf("jobs: 领取/回收间隔必须为正")
	}
	if c.DispatchTimeout <= 0 {
		return fmt.Errorf("jobs: DispatchTimeout 必须为正")
	}
	if c.Lease <= c.DispatchTimeout {
		return fmt.Errorf("jobs: Lease 必须大于 DispatchTimeout")
	}
	if c.MaxAttempts <= 0 {
		return fmt.Errorf("jobs: MaxAttempts 必须为正")
	}
	return nil
}

// Worker 领取 queued 任务并经 Dispatcher 分发，跟踪状态与租约。
type Worker struct {
	svc  *Service
	disp Dispatcher
	cfg  WorkerConfig
	log  *slog.Logger
}

// NewWorker 构建 Worker。
func NewWorker(svc *Service, disp Dispatcher, cfg WorkerConfig) (*Worker, error) {
	if svc == nil {
		return nil, fmt.Errorf("jobs: service 不能为空")
	}
	if disp == nil {
		return nil, fmt.Errorf("jobs: dispatcher 不能为空")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &Worker{svc: svc, disp: disp, cfg: cfg, log: slog.Default()}, nil
}

// Run 运行领取循环直到 ctx 取消，随后等待在途任务处理完成（优雅退出）。
// 在途处理使用不受取消影响的上下文（单次分发仍受 DispatchTimeout 约束），
// 避免退出信号把已领取任务打成结果不明。
func (w *Worker) Run(ctx context.Context) error {
	sem := make(chan struct{}, w.cfg.Concurrency)
	var wg sync.WaitGroup
	claimTicker := time.NewTicker(w.cfg.ClaimInterval)
	reclaimTicker := time.NewTicker(w.cfg.ReclaimInterval)
	defer claimTicker.Stop()
	defer reclaimTicker.Stop()

	w.log.Info("worker 领取循环启动", "worker_id", w.cfg.WorkerID, "concurrency", w.cfg.Concurrency)
	for {
		select {
		case <-ctx.Done():
			w.log.Info("worker 停止领取，等待在途任务")
			wg.Wait()
			return nil
		case <-reclaimTicker.C:
			w.reclaim(ctx)
		case <-claimTicker.C:
			w.claimBatch(ctx, sem, &wg)
		}
	}
}

// reclaim 回收租约到期任务：claimed 退回队列；dispatched/running 转待核对（保留锁）。
func (w *Worker) reclaim(ctx context.Context) {
	requeued, pending, err := w.svc.st.ReclaimExpiredLeases(ctx)
	if err != nil {
		w.log.ErrorContext(ctx, "租约回收失败", "error", err)
		return
	}
	if requeued > 0 || pending > 0 {
		w.log.InfoContext(ctx, "租约到期回收", "requeued", requeued, "pending_verification", pending)
	}
}

// claimBatch 按空闲并发额度短事务领取并派发处理协程。
func (w *Worker) claimBatch(ctx context.Context, sem chan struct{}, wg *sync.WaitGroup) {
	free := cap(sem) - len(sem)
	if free <= 0 {
		return
	}
	jobs, err := w.svc.st.ClaimJobs(ctx, w.cfg.WorkerID, free, w.cfg.Lease)
	if err != nil {
		w.log.ErrorContext(ctx, "领取任务失败", "error", err)
		return
	}
	for _, job := range jobs {
		sem <- struct{}{}
		wg.Add(1)
		go func(job *store.Job) {
			defer wg.Done()
			defer func() { <-sem }()
			w.processJob(context.WithoutCancel(ctx), job)
		}(job)
	}
}

// processJob 处理单个已领取任务：重试辨别 → 节点可用性 → 分发 → 状态推进。
func (w *Worker) processJob(ctx context.Context, job *store.Job) {
	log := w.log.With("job_id", job.ID, "kind", job.Kind, "attempt", job.Attempts)

	// 尝试上限：未分发成功的领取重试耗尽，按未提交取消（释放锁）。
	if job.Attempts > w.cfg.MaxAttempts {
		if _, err := w.svc.CancelOrVerify(ctx, job.ID, false, "分发尝试次数耗尽"); err != nil {
			log.ErrorContext(ctx, "取消超限任务失败", "error", err)
		}
		return
	}

	// 重试辨别（设计 §2.4）：任务身份 + 原始参数 + 实际执行记录。
	// 已有回执说明节点曾接收/执行本任务（如上次分发后 Worker 中断），
	// 不重复提交结果未明的操作，转待核对保留冲突控制。
	receipts, err := w.svc.st.ListJobReceipts(ctx, job.ID)
	if err != nil {
		log.ErrorContext(ctx, "查询执行记录失败", "error", err)
		return
	}
	if len(receipts) > 0 {
		if err := w.svc.st.MarkJobPendingVerification(ctx, job.ID, w.cfg.WorkerID, "已有执行回执，重试不重复分发，待核对"); err != nil {
			log.ErrorContext(ctx, "转待核对失败", "error", err)
		}
		return
	}

	if job.NodeID == nil {
		if _, err := w.svc.CancelOrVerify(ctx, job.ID, false, "任务缺少目标节点"); err != nil {
			log.ErrorContext(ctx, "取消无节点任务失败", "error", err)
		}
		return
	}
	// 节点可用性按库内状态判定（F09 WriteGate 注入后细化）；离线拒绝分发，未提交任务取消。
	node, err := w.svc.st.NodeByID(ctx, *job.NodeID)
	if err != nil {
		log.ErrorContext(ctx, "读取节点失败", "error", err)
		return
	}
	if e := w.svc.nodeWritable(node, job.Kind); e != nil {
		if transientNodeRejection(e.Reason) {
			// 瞬态不可用（重连/同步/对账/心跳窗口，复查 R6）：退回队列
			// 不计尝试，留待下轮领取；永久离线处置由 HandleNodeOffline
			// 编排（F09 连接状态变化触发），不在此静默销毁已受理任务。
			if rerr := w.svc.st.ReleaseJobClaim(ctx, job.ID, w.cfg.WorkerID); rerr != nil {
				log.ErrorContext(ctx, "退回领取失败", "error", rerr)
			}
			return
		}
		if _, err := w.svc.CancelOrVerify(ctx, job.ID, false, "节点不可用，未提交任务取消: "+e.Reason); err != nil {
			log.ErrorContext(ctx, "取消离线节点任务失败", "error", err)
		}
		return
	}

	sendCtx, cancel := context.WithTimeout(ctx, w.cfg.DispatchTimeout)
	receipt, err := w.disp.Send(sendCtx, job)
	cancel()
	switch {
	case errors.Is(err, ErrDispatchDeferred):
		// 分发能力暂不可用（占位分发器）：退回队列，不计尝试。
		if rerr := w.svc.st.ReleaseJobClaim(ctx, job.ID, w.cfg.WorkerID); rerr != nil {
			log.ErrorContext(ctx, "退回领取失败", "error", rerr)
		}
		return
	case errors.Is(err, ErrNotSubmitted):
		if _, cerr := w.svc.CancelOrVerify(ctx, job.ID, false, "确定未提交: "+err.Error()); cerr != nil {
			log.ErrorContext(ctx, "取消未提交任务失败", "error", cerr)
		}
		return
	case err != nil:
		// 分发超时/连接中断：提交情况不明 → 待核对，保留锁（设计 §2.4/§3.4）。
		if perr := w.svc.st.MarkJobPendingVerification(ctx, job.ID, w.cfg.WorkerID, "分发结果不明: "+err.Error()); perr != nil {
			log.ErrorContext(ctx, "转待核对失败", "error", perr)
		}
		return
	}

	// 节点确认接收：先登记接收回执（提交证据，重试辨别用），再置 dispatched
	// （复查 R4：RecordReceipt 无状态前置；置 dispatched 失败——如在途租约
	// 到期被回收——时提交证据仍保留，下次领取经重试辨别转待核对，不重复
	// 分发结果未明的操作）。
	rp := store.ReceiptParams{
		JobID:                job.ID,
		NodeID:               *job.NodeID,
		ConnectionGeneration: node.ConnectionGeneration,
		Payload:              json.RawMessage(`{"phase":"accepted"}`),
		ReceivedAt:           time.Now(),
	}
	if receipt != nil {
		if receipt.ConnectionGeneration != 0 {
			rp.ConnectionGeneration = receipt.ConnectionGeneration
		}
		if !receipt.ReceivedAt.IsZero() {
			rp.ReceivedAt = receipt.ReceivedAt
		}
		if len(receipt.Payload) > 0 {
			rp.Payload = receipt.Payload
		}
	}
	if _, err := w.svc.st.RecordReceipt(ctx, rp); err != nil {
		log.ErrorContext(ctx, "登记接收回执失败", "error", err)
	}
	if err := w.svc.st.MarkJobDispatched(ctx, job.ID, w.cfg.WorkerID); err != nil {
		log.ErrorContext(ctx, "置 dispatched 失败（提交证据已保留）", "error", err)
	}
}

// transientNodeRejection 判定 gate 拒绝是否为瞬态不可用（复查 R6）：
// 连接中/同步中/对账未完成/心跳超时/组件健康未知或不健康属重连/同步窗口，
// 任务退回队列等待，不按永久离线取消。永久离线/禁用（node_offline/
// node_disabled）与未细化判定（node_unavailable，三字段回退）仍按离线取消；
// 其余原因码（sync_failed/unknown_operation 等）保持既有取消语义。
func transientNodeRejection(reason string) bool {
	switch reason {
	case "node_connecting", "node_syncing", "reconcile_pending",
		"heartbeat_expired", "component_unhealthy", "component_unknown":
		return true
	}
	return false
}
