package jobs

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/turingkeystone/fornax/internal/store"
)

type captureRecorder struct{ events []store.AuditEvent }

func (r *captureRecorder) RecordAudit(_ context.Context, ev store.AuditEvent) {
	r.events = append(r.events, ev)
}

func (r *captureRecorder) byAction(action string) []store.AuditEvent {
	var out []store.AuditEvent
	for _, ev := range r.events {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

// TestAuditJobAccept 验证任务受理审计（操作者/节点/目标/任务标识/授权结果）。
func TestAuditJobAccept(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "stopped")
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionPower)

	res, err := svc.AcceptInstancePower(ctx, user, inst, PowerStart, "")
	if err != nil {
		t.Fatalf("受理启停: %v", err)
	}
	accepts := rec.byAction(store.AuditJobAccept)
	if len(accepts) != 1 {
		t.Fatalf("应记录 1 条 job_accept，得到 %d", len(accepts))
	}
	ev := accepts[0]
	if ev.ActorID == nil || *ev.ActorID != user || ev.JobID == nil || *ev.JobID != res.Job.ID {
		t.Fatalf("job_accept 操作者/任务标识不符: %+v", ev)
	}
	if ev.NodeID == nil || *ev.NodeID != node || ev.TargetKind != "instance" || ev.AuthorizationResult != store.AuditAuthAllowed {
		t.Fatalf("job_accept 节点/目标/授权结果不符: %+v", ev)
	}
}

// TestAuditJobAcceptReplay 验证幂等重放不重复记录受理审计。
func TestAuditJobAcceptReplay(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "stopped")
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionPower)

	if _, err := svc.AcceptInstancePower(ctx, user, inst, PowerStart, "idem-key"); err != nil {
		t.Fatalf("首次带键受理: %v", err)
	}
	if _, err := svc.AcceptInstancePower(ctx, user, inst, PowerStart, "idem-key"); err != nil {
		t.Fatalf("同键重放: %v", err)
	}
	if n := len(rec.byAction(store.AuditJobAccept)); n != 1 {
		t.Fatalf("幂等重放不应重复记录受理审计，应 1 条得到 %d", n)
	}
}

// TestAuditJobResult 验证任务最终回执确认审计（含初始化失败清理结果）。
func TestAuditJobResult(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)

	res, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	dispatchClaimed(t, st, res.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(res.Job, store.JobSucceeded)); err != nil {
		t.Fatalf("确认回执: %v", err)
	}
	results := rec.byAction(store.AuditJobResult)
	if len(results) != 1 {
		t.Fatalf("应记录 1 条 job_result，得到 %d", len(results))
	}
	ev := results[0]
	if ev.JobResult != string(store.JobSucceeded) || ev.JobID == nil || *ev.JobID != res.Job.ID {
		t.Fatalf("job_result 结果/任务标识不符: %+v", ev)
	}
	if ev.AuthorizationResult != store.AuditAuthNotApplicable {
		t.Fatalf("任务结果应为系统确认 not_applicable，得到 %s", ev.AuthorizationResult)
	}
}

// TestAuditJobCancelOrVerify 验证未决任务取消/转核对审计。
func TestAuditJobCancelOrVerify(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	res, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	status, err := svc.CancelOrVerify(ctx, res.Job.ID, false, "节点离线")
	if err != nil {
		t.Fatalf("取消: %v", err)
	}
	if status != store.JobCancelled {
		t.Fatalf("未提交应取消，得到 %s", status)
	}
	evs := rec.byAction(store.AuditJobCancelOrVerify)
	if len(evs) != 1 || evs[0].JobResult != string(store.JobCancelled) {
		t.Fatalf("应记录 job_cancel_or_verify（cancelled），得到 %+v", evs)
	}
}

// TestAuditJobResolve 验证待核对任务核对明确审计。
func TestAuditJobResolve(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	res, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	dispatchClaimed(t, st, res.Job.ID)
	if err := st.MarkJobPendingVerification(ctx, res.Job.ID, "w-ssh", "结果不明"); err != nil {
		t.Fatalf("转待核对: %v", err)
	}
	if err := svc.ResolvePendingVerification(ctx, res.Job.ID, store.JobCancelled, json.RawMessage(`{}`), "核实从未执行"); err != nil {
		t.Fatalf("核对明确: %v", err)
	}
	evs := rec.byAction(store.AuditJobResolve)
	if len(evs) != 1 || evs[0].JobResult != string(store.JobCancelled) {
		t.Fatalf("应记录 job_resolve（cancelled），得到 %+v", evs)
	}
}

// TestAuditNodeOffline 验证节点离线处置编排审计（系统事件）。
func TestAuditNodeOffline(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	user := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, user)
	inst := mustInstance(t, st, proj, node, "running")
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	if _, err := svc.AcceptInstanceDelete(ctx, user, inst, ""); err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	cancelled, _, err := svc.HandleNodeOffline(ctx, node, 0)
	if err != nil {
		t.Fatalf("离线处置: %v", err)
	}
	if cancelled != 1 {
		t.Fatalf("应取消 1 个未提交任务，得到 %d", cancelled)
	}
	evs := rec.byAction(store.AuditNodeOffline)
	if len(evs) != 1 || evs[0].ActorID != nil || evs[0].NodeID == nil || *evs[0].NodeID != node {
		t.Fatalf("应记录系统 node_offline_handling 事件，得到 %+v", evs)
	}
}
