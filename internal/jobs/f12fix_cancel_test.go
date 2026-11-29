package jobs

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// F12 复查 M14 验证测试：破坏性撤权门控先于富化，富化失败取消后须触发
// SSH 快照刷新（恢复被撤下的目标），否则接管实例删除被拒后 SSH 接入
// 持续缺失（设计 §7.4/§9.2）。

// TestM14CancelOrVerifyNotifiesSSH 未提交取消（富化失败/门控后取消）
// 须对实例种类任务触发 notifySSH。修复前：CancelOrVerify 无通知挂点。
func TestM14CancelOrVerifyNotifiesSSH(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "running")
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	res, err := svc.AcceptInstanceDelete(ctx, f.user, inst, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	var notified []uuid.UUID
	svc.SetSSHNotifier(func(_ context.Context, nodeID uuid.UUID) { notified = append(notified, nodeID) })

	status, err := svc.CancelOrVerify(ctx, res.Job.ID, false, "确定未提交: 富化拒绝: 实例无创建任务记录（creation_job_id）")
	if err != nil || status != store.JobCancelled {
		t.Fatalf("未提交应取消: %s %v", status, err)
	}
	if len(notified) == 0 {
		t.Fatal("M14：取消后应触发 SSH 快照刷新（恢复被撤权目标）")
	}
	if notified[0] != f.node {
		t.Fatalf("通知节点不符: %+v", notified)
	}
}

// TestM14NodeOfflineCancelNotifiesSSH 节点离线处置取消未提交任务同样
// 须触发 SSH 快照刷新（门控可能已撤权）。
func TestM14NodeOfflineCancelNotifiesSSH(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "running")
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	if _, err := svc.AcceptInstanceDelete(ctx, f.user, inst, ""); err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	var notified []uuid.UUID
	svc.SetSSHNotifier(func(_ context.Context, nodeID uuid.UUID) { notified = append(notified, nodeID) })

	cancelled, _, err := svc.HandleNodeOffline(ctx, f.node, 0)
	if err != nil || cancelled != 1 {
		t.Fatalf("离线处置应取消 1 个未提交任务: %d %v", cancelled, err)
	}
	if len(notified) == 0 {
		t.Fatal("M14：离线取消后应触发 SSH 快照刷新")
	}
}

// TestM14VerifiedNeverExecutedNotifiesSSH 对账核实从未执行的取消同样
// 须触发 SSH 快照刷新（同类取消路径）。
func TestM14VerifiedNeverExecutedNotifiesSSH(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "running")
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	res, err := svc.AcceptInstanceDelete(ctx, f.user, inst, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	var notified []uuid.UUID
	svc.SetSSHNotifier(func(_ context.Context, nodeID uuid.UUID) { notified = append(notified, nodeID) })

	status, err := svc.CancelVerifiedNeverExecuted(ctx, res.Job.ID, "对账核验：节点无此任务记录且无执行回执")
	if err != nil || status != store.JobCancelled {
		t.Fatalf("核实从未执行应取消: %s %v", status, err)
	}
	if len(notified) == 0 {
		t.Fatal("M14：核实取消后应触发 SSH 快照刷新")
	}
}

// TestM14PendingVerificationNoNotify 转待核对（已提交）不得触发快照
// 刷新——撤权快照保持生效（fail-closed），结果明确前不恢复目标。
func TestM14PendingVerificationNoNotify(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "running")
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	res, err := svc.AcceptInstanceDelete(ctx, f.user, inst, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	var notified []uuid.UUID
	svc.SetSSHNotifier(func(_ context.Context, nodeID uuid.UUID) { notified = append(notified, nodeID) })

	status, err := svc.CancelOrVerify(ctx, res.Job.ID, true, "分发结果不明")
	if err != nil || status != store.JobPendingVerification {
		t.Fatalf("已提交应转待核对: %s %v", status, err)
	}
	if len(notified) != 0 {
		t.Fatalf("待核对不应触发快照刷新（撤权保持）: %+v", notified)
	}
}
