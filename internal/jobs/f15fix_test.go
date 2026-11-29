package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// F15 复查应修项回归测试（M2/M4）。

// TestF15M4DuplicateAlgorithmHostKeysSkipped 回执含同算法两枚不同材料
// Host Key 时按算法去重（保留首条有效行），确认事务不得整体回滚
// （复查 M4：部分唯一索引 uq_instance_host_keys_active 每算法一枚，
// 重复行 23505 毒化回执 → 任务反复确认反复失败）。
func TestF15M4DuplicateAlgorithmHostKeysSkipped(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	if err != nil {
		t.Fatal(err)
	}
	instID := *res.Job.TargetID
	job := dispatchClaimed(t, st, res.Job.ID)

	line1, line2 := testKeyLine(t), testKeyLine(t)
	p := confirmParams(job, store.JobSucceeded)
	p.Result = hostKeyResult(t, "10.0.0.7", line1, line2)
	if _, err := svc.ConfirmReceipt(ctx, p); err != nil {
		t.Fatalf("M4: 同算法双 Host Key 不得阻断确认（首条登记，其余跳过）: %v", err)
	}
	keys, err := st.ActiveInstanceHostKeys(ctx, instID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("应仅登记首条有效 Host Key: %+v %v", keys, err)
	}
	if keys[0].PublicKey != line1 {
		t.Fatalf("保留首条: got %q want %q", keys[0].PublicKey, line1)
	}
	j, err := st.GetJob(ctx, job.ID)
	if err != nil || j.Status != store.JobSucceeded {
		t.Fatalf("任务应最终 succeeded: %s %v", j.Status, err)
	}
}

// TestF15M2NotifySSHDetachedFromRequestCtx 提交后 SSH 刷新通知不得随
// 请求 ctx 取消（复查 M2：客户端断开/管理流关断后撤权刷新悬空），
// 且须有独立超时上界。
func TestF15M2NotifySSHDetachedFromRequestCtx(t *testing.T) {
	svc, _ := newTestService(t)
	var hookErr error
	var hookDeadline time.Time
	var hasDeadline bool
	var notified []uuid.UUID
	svc.SetSSHNotifier(func(ctx context.Context, nodeID uuid.UUID) {
		// 调用时点捕获（返回后 defer cancel 会取消超时 ctx）。
		hookErr = ctx.Err()
		hookDeadline, hasDeadline = ctx.Deadline()
		notified = append(notified, nodeID)
	})
	nodeID := uuid.New()
	job := &store.Job{Kind: KindInstanceCreate, NodeID: &nodeID}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	svc.notifySSH(ctx, job)
	if len(notified) != 1 || notified[0] != nodeID {
		t.Fatalf("钩子应触发: %+v", notified)
	}
	if hookErr != nil {
		t.Fatalf("M2: 提交后刷新 ctx 不得随请求取消: %v", hookErr)
	}
	if !hasDeadline {
		t.Fatal("M2: 提交后刷新须有独立超时上界")
	}
	// 超时上界有限（不得无界拖住调用方）。
	if time.Until(hookDeadline) > time.Minute {
		t.Fatalf("M2: 独立超时上界过大: %v", time.Until(hookDeadline))
	}
}
