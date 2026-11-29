package nodemgr

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

func readyNode() store.Node {
	now := time.Now()
	return store.Node{
		State: "enabled", ConnectionStatus: "online", SyncStatus: "synced",
		ReconcileStatus: "ready", ConnectionGeneration: 1, LastSeenAt: &now,
		HealthSummary: json.RawMessage(`{"appHealthy":true,"components":[{"name":"executor","healthy":true},{"name":"ssh-adapter","healthy":true},{"name":"warpgate","healthy":true}]}`),
	}
}

func assertReason(t *testing.T, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("应拒绝（reason=%s），得到 nil", reason)
	}
	var r *Rejection
	if !errors.As(err, &r) {
		t.Fatalf("应为 *Rejection，得到 %T: %v", err, err)
	}
	if r.Reason != reason {
		t.Fatalf("reason 应为 %s，得到 %s", reason, r.Reason)
	}
}

func TestCanAcceptWriteReady(t *testing.T) {
	n := readyNode()
	for _, op := range []string{jobs.KindInstancePower, jobs.KindInstanceCreate, jobs.KindVolumeResize, jobs.KindGPUAssign, jobs.KindProjectProvision, KindDriftRestore, "ssh_apply"} {
		if err := CanAcceptWrite(n, op, time.Now()); err != nil {
			t.Fatalf("就绪节点应接受 %s: %v", op, err)
		}
	}
}

func TestCanAcceptWriteRejectionMatrix(t *testing.T) {
	now := time.Now()
	stale := now.Add(-46 * time.Second)
	cases := []struct {
		name   string
		mutate func(*store.Node)
		op     string
		reason string
	}{
		{"禁用", func(n *store.Node) { n.State = "disabled" }, jobs.KindInstancePower, "node_disabled"},
		{"离线", func(n *store.Node) { n.ConnectionStatus = "offline" }, jobs.KindInstancePower, "node_offline"},
		{"连接中", func(n *store.Node) { n.ConnectionStatus = "connecting" }, jobs.KindInstancePower, "node_connecting"},
		{"心跳过期", func(n *store.Node) { n.LastSeenAt = &stale }, jobs.KindInstancePower, "heartbeat_expired"},
		{"心跳缺失", func(n *store.Node) { n.LastSeenAt = nil }, jobs.KindInstancePower, "heartbeat_expired"},
		{"同步中", func(n *store.Node) { n.SyncStatus = "syncing" }, jobs.KindInstancePower, "node_syncing"},
		{"同步未知", func(n *store.Node) { n.SyncStatus = "unknown" }, jobs.KindInstancePower, "node_syncing"},
		{"同步失败", func(n *store.Node) { n.SyncStatus = "failed" }, jobs.KindInstancePower, "sync_failed"},
		{"对账未完成", func(n *store.Node) { n.ReconcileStatus = "verify" }, jobs.KindInstancePower, "reconcile_pending"},
		{"应用不健康", func(n *store.Node) {
			n.HealthSummary = json.RawMessage(`{"appHealthy":false,"components":[{"name":"executor","healthy":true}]}`)
		}, jobs.KindInstancePower, "app_unhealthy"},
		{"组件不健康", func(n *store.Node) {
			n.HealthSummary = json.RawMessage(`{"appHealthy":true,"components":[{"name":"executor","healthy":false}]}`)
		}, jobs.KindInstancePower, "component_unhealthy"},
		{"组件缺失", func(n *store.Node) {
			n.HealthSummary = json.RawMessage(`{"appHealthy":true,"components":[{"name":"ssh-adapter","healthy":true}]}`)
		}, jobs.KindInstancePower, "component_unknown"},
		{"未知操作", func(n *store.Node) {}, "bogus_op", "unknown_operation"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := readyNode()
			c.mutate(&n)
			assertReason(t, CanAcceptWrite(n, c.op, now), c.reason)
		})
	}
}

// 部分能力：按操作所依赖组件判定（设计 §3.3）。
func TestCanAcceptWritePartialCapability(t *testing.T) {
	now := time.Now()
	// executor 不健康：实例类拒绝，SSH 类（ssh-adapter/warpgate 健康）仍可。
	n := readyNode()
	n.HealthSummary = json.RawMessage(`{"appHealthy":true,"components":[{"name":"executor","healthy":false},{"name":"ssh-adapter","healthy":true},{"name":"warpgate","healthy":true}]}`)
	assertReason(t, CanAcceptWrite(n, jobs.KindInstancePower, now), "component_unhealthy")
	assertReason(t, CanAcceptWrite(n, jobs.KindProjectProvision, now), "component_unhealthy")
	if err := CanAcceptWrite(n, "ssh_apply", now); err != nil {
		t.Fatalf("executor 不健康时 SSH 操作应仍可执行: %v", err)
	}
	// ssh-adapter 不健康：SSH 类拒绝，实例类仍可。
	n2 := readyNode()
	n2.HealthSummary = json.RawMessage(`{"appHealthy":true,"components":[{"name":"executor","healthy":true},{"name":"ssh-adapter","healthy":false},{"name":"warpgate","healthy":true}]}`)
	assertReason(t, CanAcceptWrite(n2, "ssh_apply", now), "component_unhealthy")
	if err := CanAcceptWrite(n2, jobs.KindInstancePower, now); err != nil {
		t.Fatalf("ssh-adapter 不健康时实例操作应仍可执行: %v", err)
	}
	// warpgate 不健康：SSH 类拒绝（依赖 warpgate）。
	n3 := readyNode()
	n3.HealthSummary = json.RawMessage(`{"appHealthy":true,"components":[{"name":"executor","healthy":true},{"name":"ssh-adapter","healthy":true},{"name":"warpgate","healthy":false}]}`)
	assertReason(t, CanAcceptWrite(n3, "ssh_apply", now), "component_unhealthy")
}

func TestWriteGateMapsToJobsError(t *testing.T) {
	n := readyNode()
	n.ConnectionStatus = "offline"
	e := WriteGate(n, jobs.KindInstancePower, time.Now())
	if e == nil {
		t.Fatal("离线应拒绝")
	}
	if !errors.Is(e, jobs.ErrNodeUnavailable) || e.Reason != "node_offline" {
		t.Fatalf("应映射 ErrNodeUnavailable/node_offline，得到 %+v", e)
	}
	if WriteGate(readyNode(), jobs.KindInstancePower, time.Now()) != nil {
		t.Fatal("就绪应接受")
	}
}

func TestMgmtStateDerivation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*store.Node)
		want   string
	}{
		{"禁用", func(n *store.Node) { n.State = "disabled" }, MgmtDisabled},
		{"离线", func(n *store.Node) { n.ConnectionStatus = "offline" }, MgmtOffline},
		{"连接中", func(n *store.Node) { n.ConnectionStatus = "connecting" }, MgmtConnecting},
		{"同步中", func(n *store.Node) { n.SyncStatus = "syncing" }, MgmtSyncing},
		{"同步失败归同步中", func(n *store.Node) { n.SyncStatus = "failed" }, MgmtSyncing},
		{"对账未完成归同步中", func(n *store.Node) { n.ReconcileStatus = "verify" }, MgmtSyncing},
		{"就绪", func(n *store.Node) {}, MgmtReady},
		{"降级组件不健康", func(n *store.Node) {
			n.HealthSummary = json.RawMessage(`{"appHealthy":true,"components":[{"name":"executor","healthy":false}]}`)
		}, MgmtDegraded},
		{"降级应用不健康", func(n *store.Node) {
			n.HealthSummary = json.RawMessage(`{"appHealthy":false,"components":[]}`)
		}, MgmtDegraded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := readyNode()
			c.mutate(&n)
			if got := MgmtState(n); got != c.want {
				t.Fatalf("MgmtState 应为 %s，得到 %s", c.want, got)
			}
		})
	}
}
