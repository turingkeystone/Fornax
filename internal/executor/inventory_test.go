package executor

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
)

func waitFor(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", desc)
}

func seedInventory(f *fakeIncus) {
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{
			Config:  map[string]string{MetaInstanceID: "iid-1", MetaJobID: "job-1", MetaConfigVersion: "3", "limits.cpu": "2"},
			Devices: map[string]map[string]string{"root": {"type": "disk", "pool": "pool-a", "path": "/"}},
		},
		Name: "inst-1", Project: "fornax-u-a", Type: "container", Status: "Running", StatusCode: api.Running,
	}, &api.InstanceState{Status: "Running", StatusCode: api.Running})
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{Config: map[string]string{}},
		Name:        "foreign", Project: "default", Type: "container", Status: "Stopped", StatusCode: api.Stopped,
	}, nil)
	f.mu.Lock()
	f.pools = []api.StoragePool{{Name: "pool-a", Driver: "zfs", Status: "Created"}}
	f.volumes["pool-a"] = []api.StorageVolume{
		{StorageVolumePut: api.StorageVolumePut{Config: map[string]string{"size": "10GiB"}},
			Name: "home-1", Type: "custom", ContentType: "filesystem", Project: "fornax-u-a"},
	}
	f.networks = []api.Network{{NetworkPut: api.NetworkPut{Config: map[string]string{}}, Name: "scbr0", Type: "bridge", Managed: true, Status: "Created"}}
	f.mu.Unlock()
}

func TestInventoryReadFull(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedInventory(f)

	if err := e.inv.reconcile(context.Background(), "test"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	summary, collectedAt, err := e.inv.summaryJSON()
	if err != nil {
		t.Fatalf("summaryJSON: %v", err)
	}
	if collectedAt.IsZero() {
		t.Fatal("collectedAt 为零")
	}
	var inv Inventory
	if err := json.Unmarshal(summary, &inv); err != nil {
		t.Fatalf("摘要 JSON 非法: %v", err)
	}
	if len(inv.Instances) != 2 || len(inv.Volumes) != 1 || len(inv.Pools) != 1 || len(inv.Networks) != 1 {
		t.Fatalf("库存不完整: %+v", inv)
	}
	var found *InstanceEntry
	for i := range inv.Instances {
		if inv.Instances[i].Name == "inst-1" {
			found = &inv.Instances[i]
		}
	}
	if found == nil {
		t.Fatal("缺少 inst-1")
	}
	if found.InstanceID != "iid-1" || found.JobID != "job-1" || found.ConfigVersion != 3 {
		t.Fatalf("元数据摘要错误: %+v", found)
	}
	if found.Config["limits.cpu"] != "2" || found.Devices["root"]["pool"] != "pool-a" {
		t.Fatalf("完整配置/设备缺失: %+v", found)
	}
	if inv.Volumes[0].Config["size"] != "10GiB" || inv.Volumes[0].Pool != "pool-a" {
		t.Fatalf("卷配置缺失: %+v", inv.Volumes[0])
	}
	if inv.Architecture != "x86_64" {
		t.Fatalf("库存摘要应含节点主架构 x86_64，得到 %q", inv.Architecture)
	}
}

// TestEventReconnectTriggersReconcile 事件流断线 → 立即对账 → 重连 →
// 再对账；lifecycle 事件推送 InventoryChange 并触发防抖对账。
func TestEventReconnectTriggersReconcile(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedInventory(f)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.inv.run(ctx)

	waitFor(t, "首次库存就绪", func() bool {
		_, err := e.inv.snapshot()
		return err == nil
	})
	waitFor(t, "事件流连接", func() bool { return f.eventConnCount() == 1 })

	sub := e.inv.subscribe()
	defer e.inv.unsubscribe(sub)

	// 断线：立即对账 + 重连（对账请求容量 1 合并，断线/重连触发至少
	// 一次完整读取）。
	before := f.listCalls()
	f.closeEventConns()
	waitFor(t, "事件流重连", func() bool { return f.eventConnCount() == 1 })
	waitFor(t, "断线/重连后对账", func() bool { return f.listCalls() > before })

	// lifecycle 事件：推送变化 + 触发对账（跳过先到的对账通知）。
	f.pushEvent(lifecycleEvent("instance-updated", "fornax-u-a", "inst-1"))
	deadline := time.After(3 * time.Second)
	received := false
	for !received {
		select {
		case ev := <-sub:
			if change := ev.GetChange(); change != nil {
				if change.ResourceKind != "instance" || change.ResourceId != "fornax-u-a/inst-1" || change.ChangeKind != "instance-updated" {
					t.Fatalf("变化事件内容错误: %v", change)
				}
				received = true
			}
		case <-deadline:
			t.Fatal("未收到 InventoryChange")
		}
	}
	beforeEvent := f.listCalls()
	waitFor(t, "事件触发对账", func() bool { return f.listCalls() > beforeEvent })
}

// TestDriftDetectionBothBranches 漂移两分支：实际与期望一致 → 无漂移；
// 外部改动 → DriftItem（期望/实际快照）。
func TestDriftDetectionBothBranches(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedInventory(f)
	ctx := context.Background()

	// 接管 + 显式托管登记期望基线。
	if _, err := e.RecordTakeover(ctx, "fornax-u-a", "inst-1"); err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	if _, err := e.MarkManaged(ctx, "fornax-u-a", "inst-1", uuid.NewString()); err != nil {
		t.Fatalf("MarkManaged: %v", err)
	}

	sub := e.inv.subscribe()
	defer e.inv.unsubscribe(sub)

	// 分支一：一致 → 无漂移。
	if err := e.inv.reconcile(ctx, "test"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	expectNotice(t, sub, 0)

	// 分支二：外部改动实际配置 → 漂移。
	f.updateInstanceConfig("fornax-u-a", "inst-1", map[string]string{
		MetaInstanceID: "iid-1", MetaJobID: "job-1", MetaConfigVersion: "3", "limits.cpu": "4",
	})
	if err := e.inv.reconcile(ctx, "test"); err != nil {
		t.Fatalf("reconcile 2: %v", err)
	}
	drift := expectDrift(t, sub)
	if drift.ResourceKind != "instance" || drift.ResourceId != "fornax-u-a/inst-1" {
		t.Fatalf("漂移目标错误: %v", drift)
	}
	var desired, actual map[string]any
	if err := json.Unmarshal(drift.DesiredSnapshot, &desired); err != nil {
		t.Fatalf("期望快照非法: %v", err)
	}
	if err := json.Unmarshal(drift.ActualSnapshot, &actual); err != nil {
		t.Fatalf("实际快照非法: %v", err)
	}
	dCfg := desired["config"].(map[string]any)
	aCfg := actual["config"].(map[string]any)
	if dCfg["limits.cpu"] != "2" || aCfg["limits.cpu"] != "4" {
		t.Fatalf("漂移快照内容错误: desired=%v actual=%v", dCfg, aCfg)
	}
	expectNotice(t, sub, 1)

	// 外部删除目标 → actual=null 漂移。
	f.mu.Lock()
	f.instances = f.instances[:0]
	f.mu.Unlock()
	if err := e.inv.reconcile(ctx, "test"); err != nil {
		t.Fatalf("reconcile 3: %v", err)
	}
	drift = expectDrift(t, sub)
	if string(drift.ActualSnapshot) != "null" {
		t.Fatalf("删除目标应以 null 实际快照报告: %s", drift.ActualSnapshot)
	}
	expectNotice(t, sub, 1)
}

func expectNotice(t *testing.T, sub chan *executorv1.ExecutorEvent, driftCount uint32) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-sub:
			if n := ev.GetReconciled(); n != nil {
				if n.DriftCount != driftCount {
					t.Fatalf("对账通知 drift_count = %d，期望 %d", n.DriftCount, driftCount)
				}
				return
			}
		case <-deadline:
			t.Fatal("未收到 ReconcileNotice")
		}
	}
}

func expectDrift(t *testing.T, sub chan *executorv1.ExecutorEvent) *executorv1.DriftItem {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-sub:
			if d := ev.GetDrift(); d != nil {
				return d
			}
		case <-deadline:
			t.Fatal("未收到 DriftItem")
		}
	}
}

func TestParseEventSource(t *testing.T) {
	cases := []struct {
		source, project, kind, id string
	}{
		{"/1.0/instances/c1", "p", "instance", "p/c1"},
		{"/1.0/storage-pools/pool-a/volumes/custom/v1", "p", "volume", "pool-a/p/v1"},
		{"/1.0/networks/scbr0", "", "network", "scbr0"},
		{"/1.0/storage-pools/pool-a", "", "pool", "pool-a"},
	}
	for _, c := range cases {
		kind, id := parseEventSource(c.source, c.project)
		if kind != c.kind || id != c.id {
			t.Fatalf("parseEventSource(%q) = %q/%q，期望 %q/%q", c.source, kind, id, c.kind, c.id)
		}
	}
}
