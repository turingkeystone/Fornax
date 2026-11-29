package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// jsonEqual 按语义比较 JSON（jsonb 会规范化空白与键序）。
func jsonEqual(t *testing.T, raw json.RawMessage, want string) bool {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatalf("解析实际 JSON %q: %v", raw, err)
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		t.Fatalf("解析期望 JSON %q: %v", want, err)
	}
	return reflect.DeepEqual(a, b)
}

func TestEnqueueJobWritesJobChangesLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, replayed, err := s.EnqueueJob(ctx, EnqueueJobParams{
		Kind:           "instance_create",
		NodeID:         &nodeID,
		TargetKind:     "instance",
		Params:         json.RawMessage(`{"image":"debian/13"}`),
		DesiredChanges: json.RawMessage(`{"cpu":2}`),
		ResourceKeys:   []string{"volume:v1", "instance:i1"},
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	if replayed {
		t.Fatal("首次受理不应为幂等重放")
	}
	if job.Status != JobQueued {
		t.Fatalf("期望 queued，得到 %s", job.Status)
	}
	if !jsonEqual(t, job.DesiredChanges, `{"cpu":2}`) {
		t.Fatalf("期望变更未持久化: %s", job.DesiredChanges)
	}
	locks, err := s.ListJobLocks(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(locks) != 2 {
		t.Fatalf("期望 2 条资源锁，得到 %d", len(locks))
	}
	// 字典序写入。
	if locks[0].ResourceKey != "instance:i1" || locks[1].ResourceKey != "volume:v1" {
		t.Fatalf("资源锁顺序异常: %+v", locks)
	}
	for _, l := range locks {
		if l.ReleasedAt != nil {
			t.Fatal("新锁不应已释放")
		}
	}
}

func TestEnqueueJobConflictRejected(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	first, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:shared"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.EnqueueJob(ctx, enqueueParams("instance_rebuild", nodeID, "instance:shared"))
	if !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("期望 ErrResourceConflict，得到 %v", err)
	}
	keys := ConflictKeys(err)
	if len(keys) != 1 || keys[0] != "instance:shared" {
		t.Fatalf("冲突键异常: %v", keys)
	}
	holder, err := s.PendingLockHolder(ctx, "instance:shared")
	if err != nil || holder != first.ID {
		t.Fatalf("持有者应为原任务: %v %v", holder, err)
	}
}

func TestEnqueueJobAtomicRollbackLeavesNoLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	// 先占用第二个键。
	if _, _, err := s.EnqueueJob(ctx, enqueueParams("volume_resize", nodeID, "volume:busy")); err != nil {
		t.Fatal(err)
	}
	var jobsBefore int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs`).Scan(&jobsBefore); err != nil {
		t.Fatal(err)
	}

	// 受理多键任务，第二个键冲突 → 整个事务回滚。
	_, _, err := s.EnqueueJob(ctx, enqueueParams("instance_create", nodeID, "instance:fresh", "volume:busy"))
	if !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("期望冲突，得到 %v", err)
	}

	var jobsAfter int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs`).Scan(&jobsAfter); err != nil {
		t.Fatal(err)
	}
	if jobsAfter != jobsBefore {
		t.Fatalf("失败受理不应留下任务: %d → %d", jobsBefore, jobsAfter)
	}
	// 第一个键不得留下部分锁。
	if _, err := s.PendingLockHolder(ctx, "instance:fresh"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("失败受理不应留下 instance:fresh 锁: %v", err)
	}
	// 随后可成功受理同一键。
	if _, _, err := s.EnqueueJob(ctx, enqueueParams("instance_create", nodeID, "instance:fresh")); err != nil {
		t.Fatalf("回滚后应可受理: %v", err)
	}
}

func TestEnqueueJobIdempotentReplay(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	p := enqueueParams("instance_create", nodeID, "instance:idem")
	p.IdempotencyKey = "caller-key-1"
	first, replayed, err := s.EnqueueJob(ctx, p)
	if err != nil || replayed {
		t.Fatalf("首次受理: %v %v", replayed, err)
	}
	second, replayed, err := s.EnqueueJob(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !replayed || second.ID != first.ID {
		t.Fatalf("幂等重放应返回原任务: replayed=%v id=%v", replayed, second.ID)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("幂等重放不应新建任务，共 %d", n)
	}
}

func TestEnqueueJobConcurrentIdempotency(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	const workers = 12
	ids := make([]uuid.UUID, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := enqueueParams("instance_create", nodeID)
			p.IdempotencyKey = "race-key"
			job, _, err := s.EnqueueJob(ctx, p)
			if err == nil {
				ids[i] = job.ID
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("并发幂等受理返回了不同任务: %v", ids)
		}
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE idempotency_key = 'race-key'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("并发幂等受理应只有 1 个任务，得到 %d", n)
	}
}

func TestClaimJobsConcurrentNoDuplicates(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	const total = 60
	for i := range total {
		if _, _, err := s.EnqueueJob(ctx, enqueueParams(fmt.Sprintf("kind-%d", i), nodeID)); err != nil {
			t.Fatal(err)
		}
	}

	const workers = 8
	var mu sync.Mutex
	claimed := make(map[uuid.UUID]string)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			workerID := fmt.Sprintf("worker-%d", w)
			for {
				jobs, err := s.ClaimJobs(ctx, workerID, 5, 30*time.Second)
				if err != nil {
					t.Errorf("ClaimJobs: %v", err)
					return
				}
				if len(jobs) == 0 {
					return
				}
				mu.Lock()
				for _, j := range jobs {
					if prev, dup := claimed[j.ID]; dup {
						t.Errorf("任务 %s 被重复领取: %s 与 %s", j.ID, prev, workerID)
					}
					claimed[j.ID] = workerID
					if j.Status != JobClaimed {
						t.Errorf("期望 claimed，得到 %s", j.Status)
					}
					if j.ClaimedBy == nil || *j.ClaimedBy != workerID {
						t.Errorf("worker 标识未记录: %+v", j.ClaimedBy)
					}
					if j.LeaseExpiresAt == nil || !j.LeaseExpiresAt.After(time.Now()) {
						t.Errorf("租约未设置: %+v", j.LeaseExpiresAt)
					}
					if j.Attempts != 1 {
						t.Errorf("期望 attempts=1，得到 %d", j.Attempts)
					}
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	if len(claimed) != total {
		t.Fatalf("期望领取 %d 个任务，得到 %d", total, len(claimed))
	}
	var remaining int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE status = 'queued'`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("仍有 %d 个 queued 任务", remaining)
	}
}

func TestClaimJobsSkipLocked(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	first, _, err := s.EnqueueJob(ctx, enqueueParams("a", nodeID))
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := s.EnqueueJob(ctx, enqueueParams("b", nodeID))
	if err != nil {
		t.Fatal(err)
	}

	// 另一事务持有第一行的行锁，领取应跳过而非阻塞。
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var lockedID uuid.UUID
	if err := tx.QueryRow(ctx, `
		SELECT id FROM jobs WHERE status = 'queued' ORDER BY created_at, id LIMIT 1 FOR UPDATE`).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}

	done := make(chan []*Job, 1)
	go func() {
		jobs, err := s.ClaimJobs(ctx, "skip-worker", 10, 30*time.Second)
		if err != nil {
			t.Errorf("ClaimJobs: %v", err)
		}
		done <- jobs
	}()
	select {
	case jobs := <-done:
		if len(jobs) != 1 || jobs[0].ID != second.ID {
			t.Fatalf("应只领取未被锁定的第二行: %+v", jobs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ClaimJobs 被行锁阻塞（SKIP LOCKED 未生效）")
	}
	_ = first
}

func TestJobStateTransitionsAndFinishReleasesLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:trans"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}

	// 错误 worker 被拒绝。
	if err := s.MarkJobDispatched(ctx, job.ID, "w2"); !errors.Is(err, ErrWorkerMismatch) {
		t.Fatalf("期望 ErrWorkerMismatch，得到 %v", err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	// 重复推进被拒绝。
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("期望 ErrInvalidTransition，得到 %v", err)
	}
	if err := s.MarkJobRunning(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobRunning || got.StartedAt == nil {
		t.Fatalf("running 状态或 started_at 异常: %+v", got)
	}

	if err := s.FinishJob(ctx, job.ID, "w1", JobSucceeded, json.RawMessage(`{"ok":true}`), ""); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobSucceeded || got.FinishedAt == nil || !jsonEqual(t, got.Result, `{"ok":true}`) {
		t.Fatalf("结果未持久化: %+v", got)
	}
	if _, err := s.PendingLockHolder(ctx, "instance:trans"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("完成后锁应释放: %v", err)
	}
	// 锁释放后可再次受理同一资源。
	if _, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:trans")); err != nil {
		t.Fatalf("锁释放后应可受理: %v", err)
	}
}

func TestConfirmReceiptReleasesLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("volume_create", nodeID, "volume:rcpt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}

	receivedAt := time.Now().Add(-time.Second).Truncate(time.Microsecond)
	receipt, err := s.ConfirmReceipt(ctx, ConfirmReceiptParams{
		ReceiptParams: ReceiptParams{
			JobID:                job.ID,
			NodeID:               nodeID,
			ConnectionGeneration: 7,
			Payload:              json.RawMessage(`{"state":"created"}`),
			ReceivedAt:           receivedAt,
		},
		FinalStatus: JobSucceeded,
		Result:      json.RawMessage(`{"volume":"created"}`),
	})
	if err != nil {
		t.Fatalf("ConfirmReceipt: %v", err)
	}
	if receipt.PersistedAt.IsZero() || receipt.ConnectionGeneration != 7 {
		t.Fatalf("回执确认字段异常: %+v", receipt)
	}
	if !receipt.ReceivedAt.Equal(receivedAt) {
		t.Fatalf("received_at 未保留: %v", receipt.ReceivedAt)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobSucceeded {
		t.Fatalf("期望 succeeded，得到 %s", got.Status)
	}
	if _, err := s.PendingLockHolder(ctx, "volume:rcpt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("回执确认后锁应释放: %v", err)
	}
}

func TestRecordReceiptKeepsLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_create", nodeID, "instance:progress"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordReceipt(ctx, ReceiptParams{
		JobID: job.ID, NodeID: nodeID, ConnectionGeneration: 1,
		Payload: json.RawMessage(`{"progress":50}`), ReceivedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobDispatched {
		t.Fatalf("进度回执不应改变状态: %s", got.Status)
	}
	if holder, err := s.PendingLockHolder(ctx, "instance:progress"); err != nil || holder != job.ID {
		t.Fatalf("进度回执不应释放锁: %v %v", holder, err)
	}
}

func TestPendingVerificationKeepsLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_rebuild", nodeID, "instance:pv"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "连接中断，结果不明"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobPendingVerification {
		t.Fatalf("期望 pending_verification，得到 %s", got.Status)
	}
	if holder, err := s.PendingLockHolder(ctx, "instance:pv"); err != nil || holder != job.ID {
		t.Fatalf("待核对期间锁应保留: %v %v", holder, err)
	}
	// 待核对期间同一资源拒绝新任务。
	if _, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:pv")); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("待核对期间应拒绝冲突受理: %v", err)
	}

	// 核对明确后释放锁。
	if err := s.ResolvePendingVerification(ctx, job.ID, JobFailed, nil, "重建实际失败"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PendingLockHolder(ctx, "instance:pv"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("核对后锁应释放: %v", err)
	}
}

func TestConfirmReceiptFromPendingVerification(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_delete", nodeID, "instance:pv2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "结果不明"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmReceipt(ctx, ConfirmReceiptParams{
		ReceiptParams: ReceiptParams{
			JobID: job.ID, NodeID: nodeID, ConnectionGeneration: 2,
			Payload: json.RawMessage(`{"deleted":true}`), ReceivedAt: time.Now(),
		},
		FinalStatus: JobSucceeded,
	}); err != nil {
		t.Fatalf("待核对后回执确认: %v", err)
	}
	if _, err := s.PendingLockHolder(ctx, "instance:pv2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("确认后锁应释放: %v", err)
	}
}

func TestCancelOrVerifyJob(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	t.Run("unsubmitted_cancel_releases_locks", func(t *testing.T) {
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:cancel"))
		if err != nil {
			t.Fatal(err)
		}
		st, err := s.CancelOrVerifyJob(ctx, job.ID, false, "节点离线，未确认提交")
		if err != nil {
			t.Fatal(err)
		}
		if st != JobCancelled {
			t.Fatalf("期望 cancelled，得到 %s", st)
		}
		if _, err := s.PendingLockHolder(ctx, "instance:cancel"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("取消后锁应释放: %v", err)
		}
	})

	t.Run("submitted_unknown_moves_to_verification_keeps_locks", func(t *testing.T) {
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_rebuild", nodeID, "instance:verify"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkJobRunning(ctx, job.ID, "w1"); err != nil {
			t.Fatal(err)
		}
		st, err := s.CancelOrVerifyJob(ctx, job.ID, true, "已提交但连接中断")
		if err != nil {
			t.Fatal(err)
		}
		if st != JobPendingVerification {
			t.Fatalf("期望 pending_verification，得到 %s", st)
		}
		if holder, err := s.PendingLockHolder(ctx, "instance:verify"); err != nil || holder != job.ID {
			t.Fatalf("待核对锁应保留: %v %v", holder, err)
		}
	})

	t.Run("terminal_rejected", func(t *testing.T) {
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishJob(ctx, job.ID, "w1", JobSucceeded, nil, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CancelOrVerifyJob(ctx, job.ID, false, "x"); !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("期望 ErrInvalidTransition，得到 %v", err)
		}
	})

	t.Run("not_found", func(t *testing.T) {
		if _, err := s.CancelOrVerifyJob(ctx, uuid.New(), false, "x"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("期望 ErrNotFound，得到 %v", err)
		}
	})
}

func TestFinishJobRejectsNonFinalStatus(t *testing.T) {
	s := newTestStore(t)
	nodeID := mustNode(t, s)
	job, _, err := s.EnqueueJob(context.Background(), enqueueParams("x", nodeID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishJob(context.Background(), job.ID, "w1", JobCancelled, nil, ""); err == nil {
		t.Fatal("FinishJob 不应接受 cancelled")
	}
}

func TestClaimJobsValidation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.ClaimJobs(ctx, "", 1, time.Second); err == nil {
		t.Fatal("空 worker 应报错")
	}
	if _, err := s.ClaimJobs(ctx, "w", 0, time.Second); err == nil {
		t.Fatal("limit=0 应报错")
	}
	if _, err := s.ClaimJobs(ctx, "w", 1, 0); err == nil {
		t.Fatal("lease=0 应报错")
	}
	jobs, err := s.ClaimJobs(ctx, "w", 5, time.Second)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("空队列应返回空: %v %v", jobs, err)
	}
}

func TestGetJobNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetJob(context.Background(), uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望 ErrNotFound，得到 %v", err)
	}
}

// TestLeaseReclaimRejectsStaleWorker 复查应修项 1（R1/R2）回归：
// 租约到期回收 → 另一 worker 再领取后，旧 worker 的 MarkJobPendingVerification /
// FinishJob 必须被拒绝（ErrWorkerMismatch），不得翻转/终结新持有者的任务。
// 租约到期以回拨 lease_expires_at 模拟（机制级测试，避免真实等待）。
func TestLeaseReclaimRejectsStaleWorker(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	// setup 受理任务 → workerA 领取 → 租约到期回收 → workerB 再领取。
	setup := func(t *testing.T, key string) uuid.UUID {
		t.Helper()
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, key))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "workerA", 1, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `
			UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1`, job.ID); err != nil {
			t.Fatal(err)
		}
		requeued, _, err := s.ReclaimExpiredLeases(ctx)
		if err != nil || requeued != 1 {
			t.Fatalf("租约回收: requeued=%d err=%v", requeued, err)
		}
		jobs, err := s.ClaimJobs(ctx, "workerB", 1, 30*time.Second)
		if err != nil || len(jobs) != 1 || jobs[0].ID != job.ID {
			t.Fatalf("workerB 再领取: %+v %v", jobs, err)
		}
		return job.ID
	}
	assertStillHeldByB := func(t *testing.T, jobID uuid.UUID, key string) {
		t.Helper()
		got, err := s.GetJob(ctx, jobID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != JobClaimed || got.ClaimedBy == nil || *got.ClaimedBy != "workerB" {
			t.Fatalf("任务应仍为 workerB 持有（claimed），得到 %s / %v", got.Status, got.ClaimedBy)
		}
		holder, err := s.PendingLockHolder(ctx, key)
		if err != nil || holder != jobID {
			t.Fatalf("资源锁应仍由该任务持有: %v %v", holder, err)
		}
	}

	t.Run("stale_mark_pending_verification_rejected", func(t *testing.T) {
		jobID := setup(t, "instance:stale-pv")
		err := s.MarkJobPendingVerification(ctx, jobID, "workerA", "旧 worker 迟到错误")
		if !errors.Is(err, ErrWorkerMismatch) {
			t.Fatalf("期望 ErrWorkerMismatch，得到 %v", err)
		}
		assertStillHeldByB(t, jobID, "instance:stale-pv")
		// 当前持有者 workerB 的正常路径不受影响。
		if err := s.MarkJobPendingVerification(ctx, jobID, "workerB", "结果不明"); err != nil {
			t.Fatalf("持有者转待核对应成功: %v", err)
		}
	})

	t.Run("stale_finish_rejected", func(t *testing.T) {
		jobID := setup(t, "instance:stale-fin")
		err := s.FinishJob(ctx, jobID, "workerA", JobSucceeded, nil, "")
		if !errors.Is(err, ErrWorkerMismatch) {
			t.Fatalf("期望 ErrWorkerMismatch，得到 %v", err)
		}
		assertStillHeldByB(t, jobID, "instance:stale-fin")
	})
}

// TestConfirmReceiptJobNotFound 复查应修项 3 回归：任务不存在时
// ConfirmReceipt 应返回统一哨兵 ErrNotFound（而非包装的外键错误）。
func TestConfirmReceiptJobNotFound(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	_, err := s.ConfirmReceipt(ctx, ConfirmReceiptParams{
		ReceiptParams: ReceiptParams{
			JobID: uuid.New(), NodeID: nodeID, ConnectionGeneration: 1,
			Payload: json.RawMessage(`{}`), ReceivedAt: time.Now(),
		},
		FinalStatus: JobSucceeded,
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望 ErrNotFound，得到 %v（code=%s constraint=%s）",
			err, pgCode(err), pgConstraintName(err))
	}
}

// 确认领取事务确实使用 FOR UPDATE SKIP LOCKED：并发领取在行锁竞争下不阻塞、不重复。
func TestClaimJobsUsesSkipLocked(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	for i := range 10 {
		if _, _, err := s.EnqueueJob(ctx, enqueueParams(fmt.Sprintf("k%d", i), nodeID)); err != nil {
			t.Fatal(err)
		}
	}
	// 两个并发领取者各取 5 个，合计应恰好覆盖全部且不重复。
	type result struct {
		jobs []*Job
		err  error
	}
	ch := make(chan result, 2)
	for w := range 2 {
		go func(w int) {
			jobs, err := s.ClaimJobs(ctx, fmt.Sprintf("w%d", w), 5, 30*time.Second)
			ch <- result{jobs, err}
		}(w)
	}
	seen := map[uuid.UUID]bool{}
	for range 2 {
		r := <-ch
		if r.err != nil {
			t.Fatal(r.err)
		}
		for _, j := range r.jobs {
			if seen[j.ID] {
				t.Fatalf("重复领取 %s", j.ID)
			}
			seen[j.ID] = true
		}
	}
	if len(seen) != 10 {
		t.Fatalf("期望 10 个不重复任务，得到 %d", len(seen))
	}
}

// TestEnqueueJobCrossKeysConcurrent 交叉资源键并发受理（{a,b} vs {b,a} 反序输入）：
// 字典序加锁避免死锁；每轮恰一个成功、一个冲突，败者不留部分锁（复查应修项 5）。
func TestEnqueueJobCrossKeysConcurrent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	const rounds = 10
	for r := range rounds {
		a := fmt.Sprintf("instance:cross-%d", r)
		b := fmt.Sprintf("volume:cross-%d", r)
		start := make(chan struct{})
		type result struct {
			job *Job
			err error
		}
		ch := make(chan result, 2)
		for _, keys := range [][]string{{a, b}, {b, a}} {
			go func(keys []string) {
				<-start
				j, _, err := s.EnqueueJob(ctx, enqueueParams("instance_create", nodeID, keys...))
				ch <- result{j, err}
			}(keys)
		}
		close(start)
		var wins, conflicts int
		var winner *Job
		for range 2 {
			select {
			case res := <-ch:
				switch {
				case res.err == nil:
					wins++
					winner = res.job
				case errors.Is(res.err, ErrResourceConflict):
					conflicts++
				default:
					t.Fatalf("round %d 非预期错误: %v", r, res.err)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("round %d 并发受理超时（疑似死锁）", r)
			}
		}
		if wins != 1 || conflicts != 1 {
			t.Fatalf("round %d: 期望 1 成功 1 冲突，得到 wins=%d conflicts=%d", r, wins, conflicts)
		}
		for _, k := range []string{a, b} {
			holder, err := s.PendingLockHolder(ctx, k)
			if err != nil || holder != winner.ID {
				t.Fatalf("round %d 键 %s 应由胜者持有: %v %v", r, k, holder, err)
			}
		}
	}
}

// TestClaimJobsVsCancelOrVerifyRace 领取与取消竞争同一 queued 行：行锁串行化，
// 无论交错如何，最终 cancelled 且锁释放，无丢失更新（复查应修项 5）。
func TestClaimJobsVsCancelOrVerifyRace(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	const rounds = 10
	for r := range rounds {
		key := fmt.Sprintf("instance:claim-cancel-%d", r)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, key))
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var claimed []*Job
		var claimErr error
		var cancelStatus JobStatus
		var cancelErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			claimed, claimErr = s.ClaimJobs(ctx, "w1", 1, 30*time.Second)
		}()
		go func() {
			defer wg.Done()
			<-start
			cancelStatus, cancelErr = s.CancelOrVerifyJob(ctx, job.ID, false, "节点离线取消")
		}()
		close(start)
		wg.Wait()
		if claimErr != nil {
			t.Fatalf("round %d ClaimJobs: %v", r, claimErr)
		}
		// queued 与 claimed 均允许取消：取消在任何交错下都应成功。
		if cancelErr != nil {
			t.Fatalf("round %d CancelOrVerifyJob: %v", r, cancelErr)
		}
		if len(claimed) > 1 || cancelStatus != JobCancelled {
			t.Fatalf("round %d: claimed=%d cancelStatus=%s", r, len(claimed), cancelStatus)
		}
		got, err := s.GetJob(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != JobCancelled || got.FinishedAt == nil {
			t.Fatalf("round %d 最终应为 cancelled: %+v", r, got)
		}
		if _, err := s.PendingLockHolder(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("round %d 取消后锁应释放: %v", r, err)
		}
	}
}

// TestConfirmReceiptVsFinishJobConcurrent 回执确认与 FinishJob 并发双终结：
// 恰一个成功，另一个 ErrInvalidTransition；锁释放、回执与胜者一致（复查应修项 5）。
func TestConfirmReceiptVsFinishJobConcurrent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:double-fin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var confirmErr, finishErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, confirmErr = s.ConfirmReceipt(ctx, ConfirmReceiptParams{
			ReceiptParams: ReceiptParams{
				JobID: job.ID, NodeID: nodeID, ConnectionGeneration: 1,
				Payload: json.RawMessage(`{}`), ReceivedAt: time.Now(),
			},
			FinalStatus: JobSucceeded,
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		finishErr = s.FinishJob(ctx, job.ID, "w1", JobFailed, nil, "执行失败")
	}()
	close(start)
	wg.Wait()

	wins := 0
	if confirmErr == nil {
		wins++
	} else if !errors.Is(confirmErr, ErrInvalidTransition) {
		t.Fatalf("ConfirmReceipt 非预期错误: %v", confirmErr)
	}
	if finishErr == nil {
		wins++
	} else if !errors.Is(finishErr, ErrInvalidTransition) {
		t.Fatalf("FinishJob 非预期错误: %v", finishErr)
	}
	if wins != 1 {
		t.Fatalf("应恰好一个终结成功: confirm=%v finish=%v", confirmErr, finishErr)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Status.Terminal() || got.FinishedAt == nil {
		t.Fatalf("最终态异常: %+v", got)
	}
	locks, err := s.ListJobLocks(ctx, job.ID)
	if err != nil || len(locks) != 1 {
		t.Fatalf("锁列表异常: %v %v", locks, err)
	}
	if locks[0].ReleasedAt == nil {
		t.Fatal("终结后锁应释放")
	}
	// 回执仅在 ConfirmReceipt 成功时存在（败者事务整体回滚）。
	var receipts int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM job_receipts WHERE job_id = $1`, job.ID).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	want := 0
	if confirmErr == nil {
		want = 1
	}
	if receipts != want {
		t.Fatalf("回执数应为 %d，得到 %d", want, receipts)
	}
}

// TestConfirmReceiptTerminalRollback 终态任务重复回执确认：拒绝且回执插入
// 随事务回滚，原结果不被改写（复查应修项 5）。
func TestConfirmReceiptTerminalRollback(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:term-rcpt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishJob(ctx, job.ID, "w1", JobSucceeded, json.RawMessage(`{"ok":true}`), ""); err != nil {
		t.Fatal(err)
	}
	before, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.ConfirmReceipt(ctx, ConfirmReceiptParams{
		ReceiptParams: ReceiptParams{
			JobID: job.ID, NodeID: nodeID, ConnectionGeneration: 1,
			Payload: json.RawMessage(`{"late":true}`), ReceivedAt: time.Now(),
		},
		FinalStatus: JobSucceeded,
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("终态重复确认应 ErrInvalidTransition，得到 %v", err)
	}
	var receipts int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM job_receipts WHERE job_id = $1`, job.ID).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if receipts != 0 {
		t.Fatalf("失败确认的回执应随事务回滚，得到 %d 条", receipts)
	}
	after, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != JobSucceeded || !after.FinishedAt.Equal(*before.FinishedAt) || !jsonEqual(t, after.Result, `{"ok":true}`) {
		t.Fatalf("原结果不应被改写: %+v", after)
	}
}

// TestTransitionInvalidPriorState 非法前置状态拒绝：MarkJobPendingVerification /
// ResolvePendingVerification / FinishJob（复查应修项 5）。
func TestTransitionInvalidPriorState(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	// claimed 不允许直接核对明确。
	if err := s.ResolvePendingVerification(ctx, job.ID, JobSucceeded, nil, ""); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("claimed 核对明确应拒绝，得到 %v", err)
	}
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "结果不明"); err != nil {
		t.Fatal(err)
	}
	// 重复转待核对拒绝（pv 不在前置集合）。
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "再次不明"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("重复转待核对应拒绝，得到 %v", err)
	}
	// pv 不允许 FinishJob（须走核对明确或回执确认）。
	if err := s.FinishJob(ctx, job.ID, "w1", JobSucceeded, nil, ""); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("pv FinishJob 应拒绝，得到 %v", err)
	}
	if err := s.ResolvePendingVerification(ctx, job.ID, JobCancelled, nil, "核实从未执行"); err != nil {
		t.Fatal(err)
	}
	// 终态拒绝一切推进。
	if err := s.FinishJob(ctx, job.ID, "w1", JobFailed, nil, ""); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("终态 FinishJob 应拒绝，得到 %v", err)
	}
	if err := s.ResolvePendingVerification(ctx, job.ID, JobSucceeded, nil, ""); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("终态核对明确应拒绝，得到 %v", err)
	}
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "x"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("终态转待核对应拒绝，得到 %v", err)
	}
}

// TestResolvePendingVerificationCancelled 核对明确 cancelled 分支：置终态并释放锁。
func TestResolvePendingVerificationCancelled(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_delete", nodeID, "instance:resolve-cancel"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimJobs(ctx, "w1", 1, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "结果不明"); err != nil {
		t.Fatal(err)
	}
	if err := s.ResolvePendingVerification(ctx, job.ID, JobCancelled, nil, "核实从未执行"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobCancelled || got.FinishedAt == nil {
		t.Fatalf("期望 cancelled 终态: %+v", got)
	}
	if _, err := s.PendingLockHolder(ctx, "instance:resolve-cancel"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("核对明确后锁应释放: %v", err)
	}
	if _, _, err := s.EnqueueJob(ctx, enqueueParams("instance_delete", nodeID, "instance:resolve-cancel")); err != nil {
		t.Fatalf("锁释放后应可受理: %v", err)
	}
}

// TestEnqueueJobEmptyResourceKey 记录当前语义（复查建议项 6，行为收紧不在本次
// 修复范围）：空字符串键不被过滤，作为全局共享互斥键参与冲突控制。
func TestEnqueueJobEmptyResourceKey(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	first, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, ""))
	if err != nil {
		t.Fatalf("空键当前被接受: %v", err)
	}
	locks, err := s.ListJobLocks(ctx, first.ID)
	if err != nil || len(locks) != 1 || locks[0].ResourceKey != "" {
		t.Fatalf("空键锁异常: %+v %v", locks, err)
	}
	// 无关任务带空键互相冲突（当前语义）。
	_, _, err = s.EnqueueJob(ctx, enqueueParams("volume_create", nodeID, ""))
	if !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("空键全局互斥（当前语义），得到 %v", err)
	}
	if keys := ConflictKeys(err); len(keys) != 1 || keys[0] != "" {
		t.Fatalf("冲突键应为空串: %v", keys)
	}
	// 重复键去重（含空串）。
	if out := normalizeResourceKeys([]string{"", "", "a", "a"}); !reflect.DeepEqual(out, []string{"", "a"}) {
		t.Fatalf("去重异常: %v", out)
	}
}

// TestEnqueueJobConcurrentIdempotencyWithLocks 带资源锁的并发幂等：同一幂等键
// 并发受理恰一个任务、一条未决锁，重放不重复写锁（复查应修项 5）。
func TestEnqueueJobConcurrentIdempotencyWithLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)

	const workers = 12
	ids := make([]uuid.UUID, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			p := enqueueParams("instance_create", nodeID, "instance:idem-locks")
			p.IdempotencyKey = "race-key-locks"
			job, _, err := s.EnqueueJob(ctx, p)
			if err == nil {
				ids[i] = job.ID
			}
			errs[i] = err
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("并发幂等受理返回了不同任务: %v", ids)
		}
	}
	var jobs int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM jobs WHERE idempotency_key = 'race-key-locks'`).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if jobs != 1 {
		t.Fatalf("应只有 1 个任务，得到 %d", jobs)
	}
	var locks int
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM job_resource_locks WHERE resource_key = 'instance:idem-locks'`).Scan(&locks); err != nil {
		t.Fatal(err)
	}
	if locks != 1 {
		t.Fatalf("应只有 1 条资源锁（重放不重复写锁），得到 %d", locks)
	}
}

// TestEnqueueJobContextCancellation ctx 取消：预先取消与事务中途取消均整体
// 回滚，不留任务/锁（复查应修项 5）。
func TestEnqueueJobContextCancellation(t *testing.T) {
	s := newTestStore(t)
	nodeID := mustNode(t, s)

	assertNothingPersisted := func(t *testing.T) {
		t.Helper()
		var jobs, locks int
		if err := s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM jobs`).Scan(&jobs); err != nil {
			t.Fatal(err)
		}
		if err := s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM job_resource_locks`).Scan(&locks); err != nil {
			t.Fatal(err)
		}
		if jobs != 0 || locks != 0 {
			t.Fatalf("取消后不应残留任务/锁: jobs=%d locks=%d", jobs, locks)
		}
	}

	t.Run("pre_cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := s.EnqueueJob(ctx, enqueueParams("instance_create", nodeID, "instance:pre-cancel")); err == nil {
			t.Fatal("预先取消的 ctx 应报错")
		}
		assertNothingPersisted(t)
	})

	t.Run("cancelled_in_apply", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// apply 在任务与锁写入之后、提交之前取消 ctx → 提交失败整体回滚。
		_, _, err := s.EnqueueJobWithApply(ctx, enqueueParams("instance_create", nodeID, "instance:mid-cancel"),
			func(ctx context.Context, tx pgx.Tx, job *Job) error {
				cancel()
				return nil
			})
		if err == nil {
			t.Fatal("事务中途取消应报错")
		}
		assertNothingPersisted(t)
	})
}
