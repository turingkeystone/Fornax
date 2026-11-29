package jobs

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/store"
)

// F05 复查阻断/应修项验证：
//   - B1：状态变化后同键重放仍返回原任务（重放不重新执行受理校验）；
//   - R1：apply 回调锁获取后重读目标状态复核前置（助手函数机制级）；
//   - R2：容器数量上限计数在受理事务内（project:create 锁后）执行；
//   - R3：已删除实例/卷的任务单条 GET 对他人不可见（与列表过滤一致）；
//   - R4：Send 成功但置 dispatched 失败时提交证据（接收回执）仍保留；
//   - R5：取消处置不信任事务外 submitted 快照（服务层）；
//   - R6：瞬态 gate 拒绝退回队列不计尝试，仅永久离线/禁用取消。

// TestReplayAfterStateChange B1：任务完成/状态推进/节点离线后同键重试
// 必须返回原任务（200/replayed=true），不得被受理前置校验拒绝。
func TestReplayAfterStateChange(t *testing.T) {
	ctx := context.Background()

	t.Run("启动确认后重放", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "stopped")
		grantInstance(t, st, user, inst, store.PermissionPower)
		first, err := svc.AcceptInstancePower(ctx, user, inst, "start", "K-start")
		if err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		if got := instanceLifecycle(t, st, inst); got != "running" {
			t.Fatalf("前置：实例应 running，得到 %s", got)
		}
		// 客户端超时未收到响应，同键重试：生命周期已推进，仍须返回原任务。
		replay, err := svc.AcceptInstancePower(ctx, user, inst, "start", "K-start")
		if err != nil {
			t.Fatalf("状态推进后同键重放被拒绝（B1）: %v", err)
		}
		if !replay.Replayed || replay.Job.ID != first.Job.ID {
			t.Fatal("重放应返回原任务")
		}
	})

	t.Run("删除确认后重放", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "stopped")
		grantInstance(t, st, user, inst, store.PermissionInstanceDelete)
		first, err := svc.AcceptInstanceDelete(ctx, user, inst, "K-del")
		if err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		replay, err := svc.AcceptInstanceDelete(ctx, user, inst, "K-del")
		if err != nil {
			t.Fatalf("删除确认后同键重放被拒绝（B1）: %v", err)
		}
		if !replay.Replayed || replay.Job.ID != first.Job.ID {
			t.Fatal("重放应返回原任务")
		}
	})

	t.Run("创建确认卷关联后重放", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		p := f.createParams()
		p.VolumeID = &vol
		first, err := svc.AcceptInstanceCreate(ctx, f.user, p, "K-create")
		if err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, svc, &fakeDispatcher{})
		job := claimOne(t, st, "w-test", time.Minute)
		w.processJob(ctx, job)
		if _, err := svc.ConfirmReceipt(ctx, confirmParams(job, store.JobSucceeded)); err != nil {
			t.Fatal(err)
		}
		// 卷已 attached：重放不得被 volume_attached 前置校验拒绝。
		replay, err := svc.AcceptInstanceCreate(ctx, f.user, p, "K-create")
		if err != nil {
			t.Fatalf("创建确认后同键重放被拒绝（B1）: %v", err)
		}
		if !replay.Replayed || replay.Job.ID != first.Job.ID {
			t.Fatal("重放应返回原任务")
		}
	})

	t.Run("节点离线后重放", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "stopped")
		grantInstance(t, st, user, inst, store.PermissionPower)
		first, err := svc.AcceptInstancePower(ctx, user, inst, "start", "K-off")
		if err != nil {
			t.Fatal(err)
		}
		setNodeField(t, st, node, "connection_status", "offline")
		replay, err := svc.AcceptInstancePower(ctx, user, inst, "start", "K-off")
		if err != nil {
			t.Fatalf("节点离线后同键重放被拒绝（B1）: %v", err)
		}
		if !replay.Replayed || replay.Job.ID != first.Job.ID {
			t.Fatal("重放应返回原任务")
		}
	})

	t.Run("授权撤销后重放", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "stopped")
		grantInstance(t, st, user, inst, store.PermissionPower)
		first, err := svc.AcceptInstancePower(ctx, user, inst, "start", "K-revoke")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx, `DELETE FROM grants WHERE user_id = $1`, user); err != nil {
			t.Fatal(err)
		}
		replay, err := svc.AcceptInstancePower(ctx, user, inst, "start", "K-revoke")
		if err != nil {
			t.Fatalf("授权撤销后同键重放被拒绝（B1）: %v", err)
		}
		if !replay.Replayed || replay.Job.ID != first.Job.ID {
			t.Fatal("重放应返回原任务")
		}
	})
}

// TestGetJobDeletedTargetInvisible R3：已删除实例/卷的任务，持 Project view
// 的他人单条 GET 应 403 no_grant（与列表 SQL 排除语义一致）；本人仍可见。
func TestGetJobDeletedTargetInvisible(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	owner := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, owner)
	pool := mustPool(t, st, node)
	grantProject(t, st, owner, proj, store.PermissionInstanceCreate)
	grantProject(t, st, owner, proj, store.PermissionVolumeManage)
	viewer := mustUser(t, st)
	grantProject(t, st, viewer, proj, store.PermissionView)

	inst := mustInstance(t, st, proj, node, "running")
	grantInstance(t, st, owner, inst, store.PermissionPower)
	instJob, err := svc.AcceptInstancePower(ctx, owner, inst, "stop", "")
	if err != nil {
		t.Fatal(err)
	}
	vol := mustVolume(t, st, proj, node, pool)
	volJob, err := svc.AcceptVolumeDelete(ctx, owner, vol, "")
	if err != nil {
		t.Fatal(err)
	}

	// 删除确认（行保留，lifecycle_state/state=deleted）。
	if _, err := st.Pool().Exec(ctx, "UPDATE instances SET lifecycle_state = 'deleted' WHERE id = $1", inst); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, "UPDATE volumes SET state = 'deleted' WHERE id = $1", vol); err != nil {
		t.Fatal(err)
	}

	// 列表已排除。
	jobs, err := svc.ListJobsForUser(ctx, viewer, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 {
		t.Fatalf("他人列表应排除已删除目标任务，得到 %d", len(jobs))
	}
	// 单条 GET 同样不可见。
	_, err = svc.GetJobForUser(ctx, viewer, instJob.Job.ID)
	assertErrKind(t, err, ErrForbidden, "no_grant")
	_, err = svc.GetJobForUser(ctx, viewer, volJob.Job.ID)
	assertErrKind(t, err, ErrForbidden, "no_grant")
	// 详情端点同口径。
	_, err = svc.GetJobDetailForUser(ctx, viewer, instJob.Job.ID)
	assertErrKind(t, err, ErrForbidden, "no_grant")
	// 本人任务始终可见。
	if _, err := svc.GetJobForUser(ctx, owner, instJob.Job.ID); err != nil {
		t.Fatalf("本人仍应可见: %v", err)
	}
	if _, err := svc.GetJobForUser(ctx, owner, volJob.Job.ID); err != nil {
		t.Fatalf("本人仍应可见: %v", err)
	}
}

// TestDispatchEvidenceSurvivesMarkFailure R4：Send 成功（节点已确认接收）
// 但置 dispatched 失败（租约在途到期被回收）时，接收回执必须已登记
// （提交证据），下次领取经重试辨别转待核对，不重复分发。
func TestDispatchEvidenceSurvivesMarkFailure(t *testing.T) {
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

	disp := &fakeDispatcher{fn: func(ctx context.Context, job *store.Job) (*SendReceipt, error) {
		// 节点已接收；Send 在途期间租约到期，回收把任务退回 queued 并清 claimed_by。
		if _, err := st.Pool().Exec(ctx,
			"UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1", job.ID); err != nil {
			t.Errorf("置租约到期: %v", err)
		}
		if _, _, err := st.ReclaimExpiredLeases(ctx); err != nil {
			t.Errorf("租约回收: %v", err)
		}
		return &SendReceipt{ConnectionGeneration: 1, ReceivedAt: time.Now()}, nil
	}}
	w := newTestWorker(t, svc, disp)
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)

	// 任务已退回 queued；提交证据必须保留（MarkJobDispatched 失败不得丢失回执）。
	assertJobStatus(t, st, res.Job.ID, store.JobQueued)
	receipts, err := st.ListJobReceipts(ctx, res.Job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(receipts) == 0 {
		t.Fatal("Send 成功后置 dispatched 失败丢失提交证据（R4），重试辨别将失效")
	}

	// 下次领取：重试辨别检出回执 → 待核对，不重复分发。
	job2 := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job2)
	assertJobStatus(t, st, res.Job.ID, store.JobPendingVerification)
	assertLocksPending(t, st, res.Job.ID, true)
	if len(disp.calls()) != 1 {
		t.Fatalf("结果未明的重启不应重复分发，Send 次数 %d", len(disp.calls()))
	}
}

// TestCancelOrVerifyStaleSnapshot R5（服务层）：任务已 dispatched 后，
// 以事务外陈旧快照 submitted=false 调用 CancelOrVerify 不得取消。
func TestCancelOrVerifyStaleSnapshot(t *testing.T) {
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
	w := newTestWorker(t, svc, &fakeDispatcher{})
	job := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, job)
	assertJobStatus(t, st, res.Job.ID, store.JobDispatched)

	// 模拟离线处置检查时 claimed 无回执（submitted=false），取消事务开启前
	// worker 恰好完成分发：行锁内最新状态已 dispatched。
	status, err := svc.CancelOrVerify(ctx, res.Job.ID, false, "节点离线")
	if err != nil {
		t.Fatal(err)
	}
	if status != store.JobPendingVerification {
		t.Fatalf("已提交任务被按未提交取消（R5 fail-open）: %s", status)
	}
	assertLocksPending(t, st, res.Job.ID, true)
	// 创建登记不得撤销。
	if n := countRows(t, st, "instances"); n != 1 {
		t.Fatalf("已提交创建的登记不应撤销，得到 %d", n)
	}
}

// TestCancelVerifiedNeverExecuted R5 配套：对账核实「从未执行」的取消入口
// 不受快照提交复核限制（核实证据强于分发状态），撤销未提交创建登记。
func TestCancelVerifiedNeverExecuted(t *testing.T) {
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
	// 手动置 dispatched（不登记接收回执）：核实取消前提为「节点无记录且无
	// 执行回执」；F09 复查 M1 后取消事务内复核回执存在性，Worker 全流程登记
	// 的接收回执会使命中任务转待核对保留（见 store M1 测试），与本前提不符。
	job := claimOne(t, st, "w-test", time.Minute)
	if err := st.MarkJobDispatched(ctx, job.ID, "w-test"); err != nil {
		t.Fatal(err)
	}
	assertJobStatus(t, st, res.Job.ID, store.JobDispatched)

	status, err := svc.CancelVerifiedNeverExecuted(ctx, res.Job.ID, "对账核验：节点无此任务记录且无执行回执")
	if err != nil {
		t.Fatal(err)
	}
	if status != store.JobCancelled {
		t.Fatalf("核实从未执行应取消，得到 %s", status)
	}
	assertLocksPending(t, st, res.Job.ID, false)
	if n := countRows(t, st, "instances"); n != 0 {
		t.Fatalf("核实取消应撤销创建登记，得到 %d", n)
	}
	if state, attached := volumeState(t, st, vol); state != "available" || attached != nil {
		t.Fatalf("卷应恢复: %s %v", state, attached)
	}
}

// TestWorkerTransientGateRequeues R6：瞬态 gate 拒绝（连接中/同步中/
// 对账未完成/心跳超时/组件不健康）退回队列不计尝试；仅永久离线/禁用取消。
func TestWorkerTransientGateRequeues(t *testing.T) {
	ctx := context.Background()

	t.Run("瞬态拒绝退回队列", func(t *testing.T) {
		for _, reason := range []string{
			"node_connecting", "node_syncing", "reconcile_pending",
			"heartbeat_expired", "component_unhealthy", "component_unknown",
		} {
			t.Run(reason, func(t *testing.T) {
				svc, st := newTestService(t)
				f := newCreateFixture(t, st)
				res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
				if err != nil {
					t.Fatal(err)
				}
				svc.SetWriteGate(func(store.Node, string, time.Time) *Error {
					return &Error{Kind: ErrNodeUnavailable, Reason: reason, Message: "瞬态不可用"}
				})
				disp := &fakeDispatcher{}
				w := newTestWorker(t, svc, disp)
				job := claimOne(t, st, "w-test", time.Minute)
				w.processJob(ctx, job)
				assertJobStatus(t, st, res.Job.ID, store.JobQueued)
				after, err := st.GetJob(ctx, res.Job.ID)
				if err != nil {
					t.Fatal(err)
				}
				if after.Attempts != 0 || after.ClaimedBy != nil {
					t.Fatalf("瞬态退回应不计尝试并清除领取: %+v", after)
				}
				assertLocksPending(t, st, res.Job.ID, true)
				if len(disp.calls()) != 0 {
					t.Fatal("瞬态不可用不应分发")
				}
				if n := countRows(t, st, "instances"); n != 1 {
					t.Fatalf("瞬态拒绝不得撤销创建登记，得到 %d", n)
				}
			})
		}
	})

	t.Run("永久离线禁用仍取消", func(t *testing.T) {
		for _, reason := range []string{"node_offline", "node_disabled"} {
			t.Run(reason, func(t *testing.T) {
				svc, st := newTestService(t)
				f := newCreateFixture(t, st)
				res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
				if err != nil {
					t.Fatal(err)
				}
				svc.SetWriteGate(func(store.Node, string, time.Time) *Error {
					return &Error{Kind: ErrNodeUnavailable, Reason: reason, Message: "永久不可用"}
				})
				w := newTestWorker(t, svc, &fakeDispatcher{})
				job := claimOne(t, st, "w-test", time.Minute)
				w.processJob(ctx, job)
				assertJobStatus(t, st, res.Job.ID, store.JobCancelled)
				assertLocksPending(t, st, res.Job.ID, false)
				if n := countRows(t, st, "instances"); n != 0 {
					t.Fatal("永久离线取消应撤销未提交创建登记")
				}
			})
		}
	})
}

// TestReplayInvalidKeyStillRejected B1 回归：非法幂等键仍 400（前置查找
// 不改变键格式校验）；无键提交每次受理新任务。
func TestReplayInvalidKeyStillRejected(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "bad key")
	assertErrKind(t, err, ErrInvalid, "invalid_idempotency_key")
	assertNoJobs(t, st)
}

// TestVolumeForAttachTxRecheck R1 机制级：创建选用卷的 apply 重读助手
// 在锁获取后复核归属/关联/状态——已删除卷不得被写回 attaching。
func TestVolumeForAttachTxRecheck(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	node := mustNode(t, st)
	user := mustUser(t, st)
	proj := mustProject(t, st, node, user)
	pool := mustPool(t, st, node)
	vol := mustVolume(t, st, proj, node, pool)
	inst := mustInstance(t, st, proj, node, "running")

	begin := func() pgx.Tx {
		tx, err := st.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		return tx
	}

	// available 未关联：通过。
	tx := begin()
	if _, err := volumeForAttachTx(ctx, tx, vol, proj, node); err != nil {
		t.Fatalf("available 卷应通过复核: %v", err)
	}
	// 已删除：拒绝（并发删除确认落在预读之后的窗口）。
	if err := store.SetVolumeStateTx(ctx, tx, vol, "deleted"); err != nil {
		t.Fatal(err)
	}
	_, err := volumeForAttachTx(ctx, tx, vol, proj, node)
	assertErrKind(t, err, ErrPrecondition, "volume_not_available")
	_ = tx.Rollback(ctx)

	// 已关联：拒绝。
	tx = begin()
	if err := store.SetVolumeAttachmentTx(ctx, tx, vol, &inst, "attaching"); err != nil {
		t.Fatal(err)
	}
	_, err = volumeForAttachTx(ctx, tx, vol, proj, node)
	assertErrKind(t, err, ErrPrecondition, "volume_attached")
	_ = tx.Rollback(ctx)

	// 跨 Project：拒绝（同节点同用户仅一个 Project，用另一用户的 Project）。
	tx = begin()
	otherProj := mustProject(t, st, node, mustUser(t, st))
	_, err = volumeForAttachTx(ctx, tx, vol, otherProj, node)
	assertErrKind(t, err, ErrPrecondition, "volume_project_mismatch")
}

// TestRequireInstanceStateTxRecheck R1 机制级：生命周期重读助手对
// 已删除实例按原因码拒绝（预读之后并发删除确认的窗口）。
func TestRequireInstanceStateTxRecheck(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	node := mustNode(t, st)
	user := mustUser(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")

	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := requireInstanceStateTx(ctx, tx, inst, "instance_state_invalid", "running", "stopped", "failed"); err != nil {
		t.Fatalf("running 应通过删除前置复核: %v", err)
	}
	if err := store.SetInstanceLifecycleTx(ctx, tx, inst, "deleted"); err != nil {
		t.Fatal(err)
	}
	err = requireInstanceStateTx(ctx, tx, inst, "instance_state_invalid", "running", "stopped", "failed")
	assertErrKind(t, err, ErrPrecondition, "instance_state_invalid")
	err = requireInstanceStateTx(ctx, tx, inst, "instance_not_stopped", "stopped")
	assertErrKind(t, err, ErrPrecondition, "instance_not_stopped")
}

// TestInstanceLimitInApplyAtomic R2：容器数量上限计数在受理事务内
// （project:create 锁获取后）执行；拒绝整体回滚，不留任务/锁/账户映射。
func TestInstanceLimitInApplyAtomic(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	setInstanceLimit(t, st, f.project, 1)
	mustInstance(t, st, f.project, f.node, "running")
	_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	assertErrKind(t, err, ErrQuota, "instance_limit")
	assertNoJobs(t, st)
	assertNoPendingLocks(t, st)
	if n := countRows(t, st, "linux_accounts"); n != 0 {
		t.Fatalf("上限拒绝不应留下账户映射，得到 %d", n)
	}
}

// TestResizeSequentialMergePreservesPrior R1 回归：顺序调整合并基于
// 事务内重读的最新期望配置，先前已确认的调整不丢失（lost update 防护）。
func TestResizeSequentialMergePreservesPrior(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")
	grantInstance(t, st, user, inst, store.PermissionResize)
	w := newTestWorker(t, svc, &fakeDispatcher{})

	cpu := int64(4)
	resA, err := svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{CPULimit: &cpu}, "")
	if err != nil {
		t.Fatal(err)
	}
	jobA := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, jobA)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(jobA, store.JobSucceeded)); err != nil {
		t.Fatal(err)
	}
	_ = resA

	mem := int64(2147483648)
	if _, err := svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{MemoryLimitBytes: &mem}, ""); err != nil {
		t.Fatal(err)
	}
	jobB := claimOne(t, st, "w-test", time.Minute)
	w.processJob(ctx, jobB)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(jobB, store.JobSucceeded)); err != nil {
		t.Fatal(err)
	}

	detail, err := st.InstanceDetailByID(ctx, inst)
	if err != nil {
		t.Fatal(err)
	}
	var cfg InstanceDesiredConfig
	if err := json.Unmarshal(detail.DesiredConfig, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.CPULimit == nil || *cfg.CPULimit != 4 {
		t.Fatalf("先前确认的 CPU 调整丢失（lost update）: %+v", cfg.CPULimit)
	}
	if cfg.MemoryLimitBytes == nil || *cfg.MemoryLimitBytes != mem {
		t.Fatalf("本次内存调整未生效: %+v", cfg.MemoryLimitBytes)
	}
	if cfg.Image == nil || cfg.RootDisk == nil {
		t.Fatalf("既有镜像/根盘期望不应丢失: %+v", cfg)
	}
}
