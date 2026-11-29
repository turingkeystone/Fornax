package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// fakeDispatcher 为测试分发器（真实 gRPC 分发待 F08/F09）。
type fakeDispatcher struct {
	mu   sync.Mutex
	fn   func(ctx context.Context, job *store.Job) (*SendReceipt, error)
	sent []uuid.UUID
}

func (d *fakeDispatcher) Send(ctx context.Context, job *store.Job) (*SendReceipt, error) {
	d.mu.Lock()
	d.sent = append(d.sent, job.ID)
	d.mu.Unlock()
	if d.fn != nil {
		return d.fn(ctx, job)
	}
	return &SendReceipt{ConnectionGeneration: 1, ReceivedAt: time.Now()}, nil
}

func (d *fakeDispatcher) calls() []uuid.UUID {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]uuid.UUID(nil), d.sent...)
}

func testWorkerConfig() WorkerConfig {
	return WorkerConfig{
		WorkerID:        "w-test",
		Concurrency:     2,
		ClaimInterval:   10 * time.Millisecond,
		Lease:           5 * time.Second,
		DispatchTimeout: 2 * time.Second,
		MaxAttempts:     3,
		ReclaimInterval: 10 * time.Millisecond,
	}
}

func newTestWorker(t *testing.T, svc *Service, disp Dispatcher) *Worker {
	t.Helper()
	w, err := NewWorker(svc, disp, testWorkerConfig())
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	return w
}

// claimOne 短事务领取一个任务（确定性测试用）。
func claimOne(t *testing.T, st *store.Store, workerID string, lease time.Duration) *store.Job {
	t.Helper()
	jobs, err := st.ClaimJobs(context.Background(), workerID, 1, lease)
	if err != nil {
		t.Fatalf("领取任务: %v", err)
	}
	if len(jobs) != 1 {
		t.Fatalf("期望领取 1 个任务，得到 %d", len(jobs))
	}
	return jobs[0]
}

func confirmParams(job *store.Job, final store.JobStatus) store.ConfirmReceiptParams {
	return store.ConfirmReceiptParams{
		ReceiptParams: store.ReceiptParams{
			JobID:                job.ID,
			NodeID:               *job.NodeID,
			ConnectionGeneration: 1,
			Payload:              json.RawMessage(`{"phase":"final"}`),
			ReceivedAt:           time.Now(),
		},
		FinalStatus: final,
		Result:      json.RawMessage(`{"ok":true}`),
	}
}

// 状态机：queued→claimed→dispatched→running→succeeded，回执确认释放锁并推进资源。
func TestWorkerHappyPathCreate(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol
	res, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("受理: %v", err)
	}
	instID := *res.Job.TargetID
	assertJobStatus(t, st, res.Job.ID, store.JobQueued)

	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	assertJobStatus(t, st, job.ID, store.JobClaimed)

	w.processJob(ctx, job)
	assertJobStatus(t, st, job.ID, store.JobDispatched)
	if len(disp.calls()) != 1 {
		t.Fatalf("应分发一次，得到 %d", len(disp.calls()))
	}
	// 接收回执已登记（提交证据）。
	receipts, _ := st.ListJobReceipts(ctx, job.ID)
	if len(receipts) != 1 {
		t.Fatalf("应登记接收回执，得到 %d", len(receipts))
	}
	assertLocksPending(t, st, job.ID, true)

	// 进度回执 → running（不释放锁）。
	if err := svc.RecordProgress(ctx, store.ReceiptParams{
		JobID: job.ID, NodeID: f.node, ConnectionGeneration: 1,
		Payload: json.RawMessage(`{"phase":"creating"}`), ReceivedAt: time.Now(),
	}); err != nil {
		t.Fatalf("进度回执: %v", err)
	}
	assertJobStatus(t, st, job.ID, store.JobRunning)
	assertLocksPending(t, st, job.ID, true)

	// 最终回执确认 → succeeded，释放锁，实例 running、卷 attached。
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
		t.Fatalf("确认回执: %v", err)
	}
	assertJobStatus(t, st, job.ID, store.JobSucceeded)
	assertLocksPending(t, st, job.ID, false)
	if got := instanceLifecycle(t, st, instID); got != "running" {
		t.Fatalf("创建成功后实例应 running，得到 %s", got)
	}
	state, attached := volumeState(t, st, vol)
	if state != "attached" || attached == nil || *attached != instID {
		t.Fatalf("创建成功后卷应 attached: %s %v", state, attached)
	}
}

func TestWorkerFailedReceipt(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol
	res, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatal(err)
	}
	instID := *res.Job.TargetID
	w := newTestWorker(t, svc, &fakeDispatcher{})
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)

	// 失败确认（初始化失败已清理，设计 §7.3）：实例 deleted、卷保留并解除关联。
	cp := confirmParams(job, store.JobFailed)
	cp.Error = "初始化失败"
	if _, err := svc.ConfirmReceipt(ctx, cp); err != nil {
		t.Fatalf("确认失败回执: %v", err)
	}
	assertJobStatus(t, st, job.ID, store.JobFailed)
	assertLocksPending(t, st, job.ID, false)
	if got := instanceLifecycle(t, st, instID); got != "deleted" {
		t.Fatalf("失败清理后实例应 deleted，得到 %s", got)
	}
	state, attached := volumeState(t, st, vol)
	if state != "available" || attached != nil {
		t.Fatalf("失败后卷应保留并解除关联: %s %v", state, attached)
	}
}

// 分发超时/连接中断 → pending_verification 保留锁；核对后释放。
func TestWorkerDispatchUncertainThenResolve(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "stopped")
	grantInstance(t, st, user, inst, store.PermissionPower)
	_, err := svc.AcceptInstancePower(ctx, user, inst, "start", "")
	if err != nil {
		t.Fatal(err)
	}

	disp := &fakeDispatcher{fn: func(context.Context, *store.Job) (*SendReceipt, error) {
		return nil, context.DeadlineExceeded
	}}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)
	assertJobStatus(t, st, job.ID, store.JobPendingVerification)
	assertLocksPending(t, st, job.ID, true)
	// 生命周期未推进（结果不明）。
	if got := instanceLifecycle(t, st, inst); got != "stopped" {
		t.Fatalf("结果不明不应推进生命周期: %s", got)
	}

	// 核对明确为成功 → 释放锁并推进。
	if err := svc.ResolvePendingVerification(ctx, job.ID, store.JobSucceeded, json.RawMessage(`{"verified":true}`), ""); err != nil {
		t.Fatalf("核对: %v", err)
	}
	assertJobStatus(t, st, job.ID, store.JobSucceeded)
	assertLocksPending(t, st, job.ID, false)
	if got := instanceLifecycle(t, st, inst); got != "running" {
		t.Fatalf("核对成功后应 running，得到 %s", got)
	}
}

// 确定未提交（ErrNotSubmitted）→ 取消并释放锁；创建任务撤销登记、恢复卷。
func TestWorkerNotSubmittedCancelsCreate(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol
	_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatal(err)
	}
	disp := &fakeDispatcher{fn: func(context.Context, *store.Job) (*SendReceipt, error) {
		return nil, fmt.Errorf("%w: 节点无管理连接", ErrNotSubmitted)
	}}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)
	assertJobStatus(t, st, job.ID, store.JobCancelled)
	assertLocksPending(t, st, job.ID, false)
	// 未提交的创建：登记行撤销，卷恢复 available。
	if n := countRows(t, st, "instances"); n != 0 {
		t.Fatalf("未提交创建取消后实例登记应撤销，得到 %d", n)
	}
	state, attached := volumeState(t, st, vol)
	if state != "available" || attached != nil {
		t.Fatalf("卷应恢复 available: %s %v", state, attached)
	}
}

// 占位分发器（ErrDispatchDeferred）→ 退回队列，不计尝试。
func TestWorkerDeferredRequeues(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	if err != nil {
		t.Fatal(err)
	}
	disp := &fakeDispatcher{fn: func(context.Context, *store.Job) (*SendReceipt, error) {
		return nil, ErrDispatchDeferred
	}}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	if job.Attempts != 1 {
		t.Fatalf("领取后 attempts 应为 1，得到 %d", job.Attempts)
	}
	w.processJob(ctx, job)
	assertJobStatus(t, st, res.Job.ID, store.JobQueued)
	after, _ := st.GetJob(ctx, res.Job.ID)
	if after.Attempts != 0 || after.ClaimedBy != nil || after.LeaseExpiresAt != nil {
		t.Fatalf("退回应清除领取并不计尝试: %+v", after)
	}
	assertLocksPending(t, st, res.Job.ID, true)
}

// 重试辨别：已有执行回执的任务不重复分发，转待核对保留锁。
func TestWorkerRetryDiscrimination(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")
	grantInstance(t, st, user, inst, store.PermissionPower)
	res, err := svc.AcceptInstancePower(ctx, user, inst, "restart", "")
	if err != nil {
		t.Fatal(err)
	}

	// 模拟上次分发后 Worker 中断：节点已接收（有回执），任务被租约回收退回队列。
	if _, err := st.RecordReceipt(ctx, store.ReceiptParams{
		JobID: res.Job.ID, NodeID: node, ConnectionGeneration: 1,
		Payload: json.RawMessage(`{"phase":"accepted"}`), ReceivedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)
	assertJobStatus(t, st, res.Job.ID, store.JobPendingVerification)
	assertLocksPending(t, st, res.Job.ID, true)
	if len(disp.calls()) != 0 {
		t.Fatal("结果未明的重启不应重复分发")
	}

	// 迟到最终回执仍可确认（pending_verification → 最终态，释放锁）。
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(res.Job, store.JobSucceeded)); err != nil {
		t.Fatalf("迟到回执确认: %v", err)
	}
	assertJobStatus(t, st, res.Job.ID, store.JobSucceeded)
	assertLocksPending(t, st, res.Job.ID, false)
}

// 尝试上限：超过 MaxAttempts 按未提交取消。
func TestWorkerMaxAttempts(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, "UPDATE jobs SET attempts = 4 WHERE id = $1", res.Job.ID); err != nil {
		t.Fatal(err)
	}
	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp) // MaxAttempts=3
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)
	assertJobStatus(t, st, res.Job.ID, store.JobCancelled)
	assertLocksPending(t, st, res.Job.ID, false)
	if len(disp.calls()) != 0 {
		t.Fatal("超限任务不应分发")
	}
	if n := countRows(t, st, "instances"); n != 0 {
		t.Fatal("未提交创建取消应撤销登记")
	}
}

// 分发时节点离线：未提交任务取消（设计 §3.4）。
func TestWorkerNodeOfflineAtDispatch(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	if err != nil {
		t.Fatal(err)
	}
	setNodeField(t, st, f.node, "connection_status", "offline")
	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)
	assertJobStatus(t, st, res.Job.ID, store.JobCancelled)
	assertLocksPending(t, st, res.Job.ID, false)
	if len(disp.calls()) != 0 {
		t.Fatal("离线节点不应分发")
	}
}

// 租约到期回收：claimed 退回队列；dispatched/running 转待核对保留锁。
func TestReclaimExpiredLeases(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	instA := mustInstance(t, st, proj, node, "stopped")
	instB := mustInstance(t, st, proj, node, "running")
	grantInstance(t, st, user, instA, store.PermissionPower)
	grantInstance(t, st, user, instB, store.PermissionPower)
	resA, err := svc.AcceptInstancePower(ctx, user, instA, "start", "")
	if err != nil {
		t.Fatal(err)
	}
	resB, err := svc.AcceptInstancePower(ctx, user, instB, "stop", "")
	if err != nil {
		t.Fatal(err)
	}

	// A 领取后未分发（claimed）；B 由 w-test 领取并分发。租约置为已到期。
	claimOne(t, st, "w-dead", time.Minute) // A（先创建）
	jobsB, err := st.ClaimJobs(ctx, "w-test", 1, time.Minute)
	if err != nil || len(jobsB) != 1 {
		t.Fatalf("领取 B: %v", err)
	}
	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp)
	w.processJob(ctx, jobsB[0])
	assertJobStatus(t, st, resB.Job.ID, store.JobDispatched)
	if _, err := st.Pool().Exec(ctx,
		"UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = ANY($1)",
		[]uuid.UUID{resA.Job.ID, resB.Job.ID}); err != nil {
		t.Fatal(err)
	}

	requeued, pending, err := st.ReclaimExpiredLeases(ctx)
	if err != nil {
		t.Fatalf("租约回收: %v", err)
	}
	if requeued != 1 || pending != 1 {
		t.Fatalf("回收计数期望 1/1，得到 %d/%d", requeued, pending)
	}
	assertJobStatus(t, st, resA.Job.ID, store.JobQueued)
	assertJobStatus(t, st, resB.Job.ID, store.JobPendingVerification)
	assertLocksPending(t, st, resB.Job.ID, true)
	// 未到期任务不受影响（此处无）。再次回收无命中。
	r2, p2, err := st.ReclaimExpiredLeases(ctx)
	if err != nil || r2 != 0 || p2 != 0 {
		t.Fatalf("重复回收应无命中: %d %d %v", r2, p2, err)
	}
}

// 并发领取不重复（沿用 F02 模式：8 worker × 60 任务）。
func TestConcurrentClaimNoDuplicates(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	// 60 个独立实例的 stop 任务（各自实例锁，互不冲突）。
	grantProject(t, st, f.user, f.project, store.PermissionView)
	const total = 60
	ids := make(map[uuid.UUID]bool)
	for i := 0; i < total; i++ {
		inst := mustInstance(t, st, f.project, f.node, "running")
		grantInstance(t, st, f.user, inst, store.PermissionPower)
		res, err := svc.AcceptInstancePower(ctx, f.user, inst, "stop", "")
		if err != nil {
			t.Fatalf("受理 %d: %v", i, err)
		}
		ids[res.Job.ID] = true
	}

	const workers = 8
	var mu sync.Mutex
	claimed := make(map[uuid.UUID]string)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			wid := fmt.Sprintf("w-%d", n)
			for {
				jobs, err := st.ClaimJobs(ctx, wid, 10, time.Minute)
				if err != nil {
					t.Errorf("领取: %v", err)
					return
				}
				if len(jobs) == 0 {
					return
				}
				mu.Lock()
				for _, j := range jobs {
					if prev, dup := claimed[j.ID]; dup {
						t.Errorf("任务 %s 被重复领取: %s / %s", j.ID, prev, wid)
					}
					claimed[j.ID] = wid
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if len(claimed) != total {
		t.Fatalf("应领取 %d 个任务，得到 %d", total, len(claimed))
	}
	for id := range ids {
		if _, ok := claimed[id]; !ok {
			t.Fatalf("任务 %s 未被领取", id)
		}
	}
}

// Run 领取循环集成：fake 分发器下任务推进到 dispatched；取消后优雅退出。
func TestWorkerRunLoop(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	var jobIDs []uuid.UUID
	for i := 0; i < 5; i++ {
		inst := mustInstance(t, st, f.project, f.node, "running")
		grantInstance(t, st, f.user, inst, store.PermissionPower)
		res, err := svc.AcceptInstancePower(ctx, f.user, inst, "stop", "")
		if err != nil {
			t.Fatal(err)
		}
		jobIDs = append(jobIDs, res.Job.ID)
	}
	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- w.Run(runCtx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		allDispatched := true
		for _, id := range jobIDs {
			j, err := st.GetJob(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if j.Status != store.JobDispatched {
				allDispatched = false
				break
			}
		}
		if allDispatched {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run 未在取消后退出")
	}
	if len(disp.calls()) != 5 {
		t.Fatalf("应分发 5 次，得到 %d", len(disp.calls()))
	}
	for _, id := range jobIDs {
		assertJobStatus(t, st, id, store.JobDispatched)
	}
}

// 离线处置编排：无回执（未确认提交）取消；有回执（已提交）转核对保留锁。
func TestHandleNodeOffline(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol
	createRes, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatal(err)
	}
	inst := mustInstance(t, st, f.project, f.node, "running")
	grantInstance(t, st, f.user, inst, store.PermissionPower)
	powerRes, err := svc.AcceptInstancePower(ctx, f.user, inst, "stop", "")
	if err != nil {
		t.Fatal(err)
	}
	// 第三个任务：已置 dispatched 但回执未登记（模拟分发后 Worker 中断窗口）。
	inst2 := mustInstance(t, st, f.project, f.node, "running")
	grantInstance(t, st, f.user, inst2, store.PermissionPower)
	powerRes2, err := svc.AcceptInstancePower(ctx, f.user, inst2, "stop", "")
	if err != nil {
		t.Fatal(err)
	}

	// stop 任务已分发（有接收回执）；创建任务仍在队列（无回执）。
	disp := &fakeDispatcher{}
	w := newTestWorker(t, svc, disp)
	jobs, err := st.ClaimJobs(ctx, "w-test", 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		switch j.ID {
		case powerRes.Job.ID:
			w.processJob(ctx, j)
		case powerRes2.Job.ID:
			if err := st.MarkJobDispatched(ctx, j.ID, "w-test"); err != nil {
				t.Fatal(err)
			}
		default:
			// 创建任务退回队列，模拟未分发。
			if err := st.ReleaseJobClaim(ctx, j.ID, "w-test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	assertJobStatus(t, st, powerRes.Job.ID, store.JobDispatched)

	cancelled, pending, err := svc.HandleNodeOffline(ctx, f.node, 0)
	if err != nil {
		t.Fatalf("离线处置: %v", err)
	}
	if cancelled != 1 || pending != 2 {
		t.Fatalf("处置计数期望 1/2，得到 %d/%d", cancelled, pending)
	}
	assertJobStatus(t, st, powerRes2.Job.ID, store.JobPendingVerification)
	assertLocksPending(t, st, powerRes2.Job.ID, true)
	assertJobStatus(t, st, createRes.Job.ID, store.JobCancelled)
	assertLocksPending(t, st, createRes.Job.ID, false)
	assertJobStatus(t, st, powerRes.Job.ID, store.JobPendingVerification)
	assertLocksPending(t, st, powerRes.Job.ID, true)
	// 未提交创建撤销登记、卷恢复。
	if n := countRows(t, st, "instances"); n != 2 {
		t.Fatalf("创建登记应撤销，仅剩两个既有实例，得到 %d", n)
	}
	state, attached := volumeState(t, st, vol)
	if state != "available" || attached != nil {
		t.Fatalf("卷应恢复: %s %v", state, attached)
	}
}

// 各任务种类确认后的资源推进。
func TestConfirmResourceTransitions(t *testing.T) {
	ctx := context.Background()

	t.Run("删除解除卷关联并释放GPU", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		pool := mustPool(t, st, node)
		inst := mustInstance(t, st, proj, node, "stopped")
		grantInstance(t, st, user, inst, store.PermissionInstanceDelete)
		vol := mustVolume(t, st, proj, node, pool)
		attachVolume(t, st, vol, inst)
		g := mustGPU(t, st, node, false)
		if _, err := st.CreateGPUAssignment(ctx, g, inst); err != nil {
			t.Fatal(err)
		}
		res, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
		if err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if got := instanceLifecycle(t, st, inst); got != "deleted" {
			t.Fatalf("删除确认后应 deleted: %s", got)
		}
		state, attached := volumeState(t, st, vol)
		if state != "available" || attached != nil {
			t.Fatalf("卷应解除关联: %s %v", state, attached)
		}
		if n, _ := st.CountActiveGPUAssignments(ctx, g); n != 0 {
			t.Fatal("实例删除应释放 GPU 分配")
		}
		assertLocksPending(t, st, res.Job.ID, false)
	})

	t.Run("重建成功保持停止", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "stopped")
		grantInstance(t, st, user, inst, store.PermissionPower)
		if _, err := svc.AcceptInstanceRebuild(ctx, user, inst, ""); err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if got := instanceLifecycle(t, st, inst); got != "stopped" {
			t.Fatalf("重建后应保持 stopped: %s", got)
		}
	})

	t.Run("卷创建与删除确认", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		res, err := svc.AcceptVolumeCreate(ctx, f.user, VolumeCreateParams{
			ProjectID: f.project, Name: "vol-" + uuid.NewString()[:8], PoolID: f.pool, SizeBytes: 1073741824,
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		volID := *res.Job.TargetID
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if state, _ := volumeState(t, st, volID); state != "available" {
			t.Fatalf("建卷确认后应 available: %s", state)
		}
		// 删除确认 → deleted。
		if _, err := svc.AcceptVolumeDelete(ctx, f.user, volID, ""); err != nil {
			t.Fatal(err)
		}
		job2 := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job2)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job2, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if state, _ := volumeState(t, st, volID); state != "deleted" {
			t.Fatalf("删卷确认后应 deleted: %s", state)
		}
	})

	t.Run("GPU附加与移除确认", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "running")
		grantInstance(t, st, user, inst, store.PermissionResize)
		g := mustGPU(t, st, node, true)
		if _, err := svc.AcceptGPUAttach(ctx, user, inst, g, ""); err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if n, _ := st.CountActiveGPUAssignments(ctx, g); n != 1 {
			t.Fatal("附加确认后应登记独占分配")
		}
		// 独占 GPU 再附加到其他实例被拒（分配已生效）。
		other := mustInstance(t, st, proj, node, "running")
		grantInstance(t, st, user, other, store.PermissionResize)
		_, err := svc.AcceptGPUAttach(ctx, user, other, g, "")
		assertErrKind(t, err, ErrConflict, "gpu_exclusive")
		// 移除确认 → 分配释放。
		if _, err := svc.AcceptGPUDetach(ctx, user, inst, g, ""); err != nil {
			t.Fatal(err)
		}
		job2 := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job2)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job2, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if n, _ := st.CountActiveGPUAssignments(ctx, g); n != 0 {
			t.Fatal("移除确认后应释放分配")
		}
	})

	t.Run("回执节点不匹配拒绝", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		if _, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), ""); err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		cp := confirmParams(job, store.JobSucceeded)
		cp.NodeID = uuid.New()
		_, err := svc.ConfirmReceipt(ctx, cp)
		assertErrKind(t, err, ErrInvalid, "receipt_node_mismatch")
		assertJobStatus(t, st, job.ID, store.JobDispatched)
	})

	t.Run("核对取消撤销未提交创建", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		p := f.createParams()
		p.VolumeID = &vol
		res, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		if err != nil {
			t.Fatal(err)
		}
		// 分发结果不明 → 待核对；核对确认底层从未创建 → cancelled。
		disp := &fakeDispatcher{fn: func(context.Context, *store.Job) (*SendReceipt, error) {
			return nil, errors.New("连接中断")
		}}
		w := newTestWorker(t, svc, disp)
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		assertJobStatus(t, st, res.Job.ID, store.JobPendingVerification)
		if err := svc.ResolvePendingVerification(ctx, res.Job.ID, store.JobCancelled, nil, "核实未创建"); err != nil {
			t.Fatal(err)
		}
		assertJobStatus(t, st, res.Job.ID, store.JobCancelled)
		assertLocksPending(t, st, res.Job.ID, false)
		if n := countRows(t, st, "instances"); n != 0 {
			t.Fatal("核实未创建应撤销登记")
		}
		if state, attached := volumeState(t, st, vol); state != "available" || attached != nil {
			t.Fatalf("卷应恢复: %s %v", state, attached)
		}
	})
}
