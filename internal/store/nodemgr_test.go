package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// F09 节点管理存储层测试（embedded-postgres 真实进程，沿用 F02 测试基建）。

func TestNodeConnectingAndRevert(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)

	// offline → connecting。
	if err := s.NodeConnecting(ctx, id); err != nil {
		t.Fatalf("NodeConnecting: %v", err)
	}
	n, _ := s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "connecting" {
		t.Fatalf("应为 connecting，得到 %s", n.ConnectionStatus)
	}
	// 回退 connecting → offline。
	if err := s.NodeConnectingRevert(ctx, id); err != nil {
		t.Fatal(err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "offline" {
		t.Fatalf("回退后应为 offline，得到 %s", n.ConnectionStatus)
	}
	// online 时 NodeConnecting 不覆盖。
	if _, err := s.NodeConnected(ctx, id, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.NodeConnecting(ctx, id); err != nil {
		t.Fatal(err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "online" {
		t.Fatalf("在线不应被 connecting 覆盖，得到 %s", n.ConnectionStatus)
	}
	// online 时回退无效。
	if err := s.NodeConnectingRevert(ctx, id); err != nil {
		t.Fatal(err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "online" {
		t.Fatalf("在线不应被回退，得到 %s", n.ConnectionStatus)
	}
	// 不存在节点 → ErrNotFound。
	if err := s.NodeConnecting(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在节点应 ErrNotFound，得到 %v", err)
	}
}

func TestNodeConnectedReconcilePhaseAndDisconnect(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)
	gen, err := s.NodeConnected(ctx, id, json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := s.NodeDetailByID(ctx, id)
	if n.ReconcileStatus != "receipts" {
		t.Fatalf("连接建立应置 receipts，得到 %s", n.ReconcileStatus)
	}
	// 代次守卫推进阶段。
	ok, err := s.SetNodeReconcilePhase(ctx, id, gen, "verify")
	if err != nil || !ok {
		t.Fatalf("SetNodeReconcilePhase: %v %v", ok, err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.ReconcileStatus != "verify" {
		t.Fatalf("应为 verify，得到 %s", n.ReconcileStatus)
	}
	// 错误代次不覆盖。
	ok, _ = s.SetNodeReconcilePhase(ctx, id, gen+1, "ready")
	if ok {
		t.Fatal("错误代次不应推进阶段")
	}
	// 断连复位 idle。
	if err := s.NodeDisconnected(ctx, id, gen); err != nil {
		t.Fatal(err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "offline" || n.ReconcileStatus != "idle" {
		t.Fatalf("断连应 offline/idle，得到 %s/%s", n.ConnectionStatus, n.ReconcileStatus)
	}
}

func TestListStaleOnlineNodes(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	stale := mustChannelNode(t, s)
	fresh := mustChannelNode(t, s)
	if _, err := s.Pool().Exec(ctx, `UPDATE nodes SET connection_status='online', last_seen_at=now() - interval '10 seconds' WHERE id=$1`, stale); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE nodes SET connection_status='online', last_seen_at=now() WHERE id=$1`, fresh); err != nil {
		t.Fatal(err)
	}
	nodes, err := s.ListStaleOnlineNodes(ctx, time.Now().Add(-5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].ID != stale {
		t.Fatalf("应仅命中过期在线节点: %+v", nodes)
	}
}

func TestListOnlineReadyNodeIDs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	ready := mustChannelNode(t, s)
	offline := mustChannelNode(t, s)
	if _, err := s.Pool().Exec(ctx, `UPDATE nodes SET connection_status='online', reconcile_status='ready' WHERE id=$1`, ready); err != nil {
		t.Fatal(err)
	}
	ids, err := s.ListOnlineReadyNodeIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != ready {
		t.Fatalf("应仅命中在线就绪节点: %+v (offline=%s)", ids, offline)
	}
}

func TestListReconcileJobsByNode(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)
	mk := func(status JobStatus) uuid.UUID {
		job, _, err := s.EnqueueJob(ctx, EnqueueJobParams{Kind: "instance_power", NodeID: &id, TargetKind: "instance"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `UPDATE jobs SET status=$2 WHERE id=$1`, job.ID, string(status)); err != nil {
			t.Fatal(err)
		}
		return job.ID
	}
	dispatched := mk(JobDispatched)
	running := mk(JobRunning)
	pending := mk(JobPendingVerification)
	mk(JobQueued)
	mk(JobSucceeded)
	jobs, err := s.ListReconcileJobsByNode(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID]bool{}
	for _, j := range jobs {
		got[j.ID] = true
	}
	if len(jobs) != 3 || !got[dispatched] || !got[running] || !got[pending] {
		t.Fatalf("应仅含 dispatched/running/pending_verification: %+v", jobs)
	}
}

func mustDrift(t *testing.T, s *Store, nodeID, resourceID uuid.UUID) uuid.UUID {
	t.Helper()
	if err := s.InsertResourceEvent(context.Background(), ResourceEventParams{
		NodeID: nodeID, Generation: 1, Kind: "resource", Payload: json.RawMessage(`{}`), ReceivedAt: time.Now(),
		Drifts: []DriftRecordParams{{ResourceKind: "instance", ResourceID: resourceID,
			DesiredSnapshot: json.RawMessage(`{"a":1}`), ActualSnapshot: json.RawMessage(`{"a":2}`)}},
	}); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := s.Pool().QueryRow(context.Background(), `SELECT id FROM drift_records WHERE resource_id=$1`, resourceID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestResolveDrift(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustChannelNode(t, s)
	resourceID := uuid.New()
	driftID := mustDrift(t, s, nodeID, resourceID)
	u, err := s.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "actor-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	actor := u.ID

	// 处置 + apply 单事务。
	called := false
	err = s.ResolveDrift(ctx, ResolveDriftParams{DriftID: driftID, Resolution: "adopt_actual", ResolvedBy: actor},
		func(ctx context.Context, tx pgx.Tx) error { called = true; return nil })
	if err != nil {
		t.Fatalf("ResolveDrift: %v", err)
	}
	if !called {
		t.Fatal("apply 应被调用")
	}
	d, _ := s.DriftByID(ctx, driftID)
	if d.Status != "resolved" || d.Resolution == nil || *d.Resolution != "adopt_actual" || d.ResolvedBy == nil || *d.ResolvedBy != actor || d.ResolvedAt == nil {
		t.Fatalf("处置记录不符: %+v", d)
	}
	// 已处置再处置 → ErrInvalidTransition。
	err = s.ResolveDrift(ctx, ResolveDriftParams{DriftID: driftID, Resolution: "adopt_actual", ResolvedBy: actor}, nil)
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("已处置应 ErrInvalidTransition，得到 %v", err)
	}
	// apply 失败回滚（新漂移仍 open）。
	drift2 := mustDrift(t, s, nodeID, uuid.New())
	err = s.ResolveDrift(ctx, ResolveDriftParams{DriftID: drift2, Resolution: "adopt_actual", ResolvedBy: actor},
		func(ctx context.Context, tx pgx.Tx) error { return errors.New("boom") })
	if err == nil {
		t.Fatal("apply 失败应返回错误")
	}
	d2, _ := s.DriftByID(ctx, drift2)
	if d2.Status != "open" {
		t.Fatalf("apply 失败应回滚，漂移仍 open: %s", d2.Status)
	}
}

func TestMigration00012UpDown(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())
	hasColumn := func(table, column string) bool {
		var n int
		if err := s.Pool().QueryRow(ctx, `
			SELECT count(*) FROM information_schema.columns WHERE table_name=$1 AND column_name=$2`, table, column).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	if !hasColumn("nodes", "reconcile_status") || !hasColumn("drift_records", "resolution_job_id") {
		t.Fatal("迁移 00012 应追加 reconcile_status/resolution_job_id")
	}
	// 回滚至 00011：列移除。
	if _, err := m.DownTo(ctx, 11); err != nil {
		t.Fatalf("DownTo(11): %v", err)
	}
	if hasColumn("nodes", "reconcile_status") || hasColumn("drift_records", "resolution_job_id") {
		t.Fatal("回滚后列应移除")
	}
	// 重新升级：列恢复。
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !hasColumn("nodes", "reconcile_status") || !hasColumn("drift_records", "resolution_job_id") {
		t.Fatal("重新升级后列应恢复")
	}
}
