package nodemgr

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

// TestAuditDriftResolve 验证漂移处置审计（采纳实际/恢复期望，关键路径逐条）。
func TestAuditDriftResolve(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	rec := &captureRecorder{}
	f.driftSvc.SetAuditRecorder(rec)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	node := f.mustNode(t)
	proj := f.mustProject(t, node, admin)

	// 采纳实际（纯中央写入，不要求节点在线）。
	inst := f.mustInstance(t, proj, node, "running")
	desired := json.RawMessage(`{"cpu_limit":2}`)
	actual := json.RawMessage(`{"cpu_limit":4}`)
	driftID := f.insertDrift(t, node, "instance", inst, desired, actual)
	updated, jobID, err := f.driftSvc.Resolve(ctx, admin, node, driftID, "adopt_actual")
	if err != nil {
		t.Fatalf("采纳实际: %v", err)
	}
	if jobID != nil || updated.Status != "resolved" {
		t.Fatalf("采纳实际应 resolved 无任务，得到 %+v jobID=%v", updated, jobID)
	}
	if len(rec.events) != 1 {
		t.Fatalf("应记录 1 条漂移处置审计，得到 %d", len(rec.events))
	}
	ev := rec.events[0]
	if ev.Action != store.AuditDriftResolve || ev.ActorID == nil || *ev.ActorID != admin {
		t.Fatalf("漂移处置审计动作/操作者不符: %+v", ev)
	}
	if ev.NodeID == nil || *ev.NodeID != node || ev.TargetKind != "instance" || ev.TargetID == nil || *ev.TargetID != inst {
		t.Fatalf("漂移处置审计节点/目标不符: %+v", ev)
	}
	if ev.AuthorizationResult != store.AuditAuthAllowed || ev.JobID != nil {
		t.Fatalf("采纳实际审计应 allowed 无任务: %+v", ev)
	}

	// 恢复期望（要求节点接受写入，下发恢复任务）。
	f.readyNodeSQL(t, node)
	inst2 := f.mustInstance(t, proj, node, "running")
	driftID2 := f.insertDrift(t, node, "instance", inst2, desired, actual)
	_, jobID2, err := f.driftSvc.Resolve(ctx, admin, node, driftID2, "restore_desired")
	if err != nil {
		t.Fatalf("恢复期望: %v", err)
	}
	if jobID2 == nil {
		t.Fatal("恢复期望应下发任务")
	}
	if len(rec.events) != 2 {
		t.Fatalf("应累计 2 条漂移处置审计，得到 %d", len(rec.events))
	}
	ev2 := rec.events[1]
	if ev2.JobID == nil || ev2.JobID != jobID2 {
		t.Fatalf("恢复期望审计应关联任务 %s，得到 %+v", jobID2, ev2.JobID)
	}
}
