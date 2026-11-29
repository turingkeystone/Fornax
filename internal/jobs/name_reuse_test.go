package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// F05-fix 名称复用（迁移 00009）：删除确认（deleted）后同名再创建受理成功；
// 活跃重名仍被受理事务拒绝；并发同名创建恰好一个成功（-race 覆盖）。

// dispatchQueued 领取并分发当前唯一未决任务（fake 分发器），使其可确认回执。
func dispatchQueued(t *testing.T, svc *Service, st *store.Store, jobID uuid.UUID) *store.Job {
	t.Helper()
	job := claimOne(t, st, "w-test", time.Minute)
	if job.ID != jobID {
		t.Fatalf("领取到非预期任务: %s != %s", job.ID, jobID)
	}
	w := newTestWorker(t, svc, &fakeDispatcher{})
	w.processJob(context.Background(), job)
	assertJobStatus(t, st, job.ID, store.JobDispatched)
	return job
}

func instanceName(t *testing.T, st *store.Store, instanceID uuid.UUID) string {
	t.Helper()
	var name string
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT name FROM instances WHERE id = $1`, instanceID).Scan(&name); err != nil {
		t.Fatalf("读取实例名称: %v", err)
	}
	return name
}

func TestNameReuseInstanceAfterDelete(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	p := f.createParams()

	// 创建 → 确认成功（running）。
	first, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("首次创建受理: %v", err)
	}
	oldID := *first.Job.TargetID
	job := dispatchQueued(t, svc, st, first.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
		t.Fatalf("创建确认: %v", err)
	}

	// 删除 → 确认成功（deleted），资源锁释放。
	grantInstance(t, st, f.user, oldID, store.PermissionInstanceDelete)
	del, err := svc.AcceptInstanceDelete(ctx, f.user, oldID, "")
	if err != nil {
		t.Fatalf("删除受理: %v", err)
	}
	job = dispatchQueued(t, svc, st, del.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
		t.Fatalf("删除确认: %v", err)
	}
	if got := instanceLifecycle(t, st, oldID); got != "deleted" {
		t.Fatalf("删除确认后应 deleted，得到 %s", got)
	}
	assertNoPendingLocks(t, st)

	// 同名再创建受理成功：新稳定标识，旧 deleted 记录保留。
	second, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("删除后同名再创建应受理成功: %v", err)
	}
	newID := *second.Job.TargetID
	if newID == oldID {
		t.Fatal("同名重建应为新实例标识")
	}
	if got := instanceName(t, st, newID); got != p.Name {
		t.Fatalf("新实例名称应沿用 %q，得到 %q", p.Name, got)
	}
	if got := instanceLifecycle(t, st, oldID); got != "deleted" {
		t.Fatalf("旧记录应保持 deleted，得到 %s", got)
	}

	// 活跃重名仍拒绝（新创建未决，project:create 锁与名称唯一共同兜底）。
	_, err = svc.AcceptInstanceCreate(ctx, f.user, p, "")
	assertErrKind(t, err, ErrConflict, "")
	if n := countRows(t, st, "instances"); n != 2 {
		t.Fatalf("应共 2 条实例记录（1 deleted + 1 pending），得到 %d", n)
	}
}

func TestNameReuseInstanceAfterFailedCreate(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	p := f.createParams()

	// 创建确认失败：实例置 deleted（设计 §7.3，底层清理核验为前提）。
	first, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("首次创建受理: %v", err)
	}
	job := dispatchQueued(t, svc, st, first.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobFailed)); err != nil {
		t.Fatalf("失败确认: %v", err)
	}
	if got := instanceLifecycle(t, st, *first.Job.TargetID); got != "deleted" {
		t.Fatalf("失败确认后应 deleted，得到 %s", got)
	}

	// 同名再创建受理成功。
	if _, err := svc.AcceptInstanceCreate(ctx, f.user, p, ""); err != nil {
		t.Fatalf("失败确认后同名再创建应受理成功: %v", err)
	}
}

func TestNameReuseVolumeAfterDelete(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vp := VolumeCreateParams{
		ProjectID: f.project, Name: "vol-" + uuid.NewString()[:8],
		PoolID: f.pool, SizeBytes: 1073741824,
	}

	// 建卷 → 确认成功（available）。
	first, err := svc.AcceptVolumeCreate(ctx, f.user, vp, "")
	if err != nil {
		t.Fatalf("首次建卷受理: %v", err)
	}
	oldID := *first.Job.TargetID
	job := dispatchQueued(t, svc, st, first.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
		t.Fatalf("建卷确认: %v", err)
	}

	// 删卷 → 确认成功（deleted）。
	del, err := svc.AcceptVolumeDelete(ctx, f.user, oldID, "")
	if err != nil {
		t.Fatalf("删卷受理: %v", err)
	}
	job = dispatchQueued(t, svc, st, del.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
		t.Fatalf("删卷确认: %v", err)
	}
	if state, _ := volumeState(t, st, oldID); state != "deleted" {
		t.Fatalf("删卷确认后应 deleted，得到 %s", state)
	}
	assertNoPendingLocks(t, st)

	// 同名再建卷受理成功。
	second, err := svc.AcceptVolumeCreate(ctx, f.user, vp, "")
	if err != nil {
		t.Fatalf("删除后同名再建卷应受理成功: %v", err)
	}
	if *second.Job.TargetID == oldID {
		t.Fatal("同名重建应为新卷标识")
	}

	// 活跃重名仍拒绝（锁键为新卷 ID，受理事务内部分唯一索引兜底）。
	_, err = svc.AcceptVolumeCreate(ctx, f.user, vp, "")
	assertErrKind(t, err, ErrConflict, "")
	if n := countRows(t, st, "volumes"); n != 2 {
		t.Fatalf("应共 2 条卷记录（1 deleted + 1 pending），得到 %d", n)
	}
}

// TestConcurrentSameNameCreate 并发同名创建受理：恰好一个成功，
// 其余冲突拒绝，不留多余任务/登记/锁。
func TestConcurrentSameNameCreate(t *testing.T) {
	ctx := context.Background()
	const workers = 8

	t.Run("volumes", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		vp := VolumeCreateParams{
			ProjectID: f.project, Name: "vol-" + uuid.NewString()[:8],
			PoolID: f.pool, SizeBytes: 1073741824,
		}
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, errs[i] = svc.AcceptVolumeCreate(ctx, f.user, vp, "")
			}(i)
		}
		wg.Wait()
		success := 0
		for _, err := range errs {
			if err == nil {
				success++
			} else if !errors.Is(err, ErrConflict) {
				t.Fatalf("失败方应 ErrConflict，得到 %v", err)
			}
		}
		if success != 1 {
			t.Fatalf("并发同名建卷应恰好 1 个成功，得到 %d", success)
		}
		if n := countRows(t, st, "jobs"); n != 1 {
			t.Fatalf("应只留 1 个任务，得到 %d", n)
		}
		if n := countRows(t, st, "volumes"); n != 1 {
			t.Fatalf("应只留 1 条卷登记，得到 %d", n)
		}
		assertNoPendingLocksFor(t, st, 1)
	})

	t.Run("instances", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		p := f.createParams()
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, errs[i] = svc.AcceptInstanceCreate(ctx, f.user, p, "")
			}(i)
		}
		wg.Wait()
		success := 0
		for _, err := range errs {
			if err == nil {
				success++
			} else if !errors.Is(err, ErrConflict) {
				t.Fatalf("失败方应 ErrConflict，得到 %v", err)
			}
		}
		if success != 1 {
			t.Fatalf("并发同名创建应恰好 1 个成功，得到 %d", success)
		}
		if n := countRows(t, st, "jobs"); n != 1 {
			t.Fatalf("应只留 1 个任务，得到 %d", n)
		}
		if n := countRows(t, st, "instances"); n != 1 {
			t.Fatalf("应只留 1 条实例登记，得到 %d", n)
		}
	})
}
