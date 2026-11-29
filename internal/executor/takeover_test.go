package executor

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

func seedTakeoverInstance(f *fakeIncus) {
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{
			Config: map[string]string{"limits.cpu": "2"},
			Devices: map[string]map[string]string{
				"root": {"type": "disk", "pool": "pool-a", "path": "/", "size": "20GiB"},
				"home": {"type": "disk", "pool": "pool-b", "source": "home-vol", "path": "/home"},
				"eth0": {"type": "nic", "network": "scbr0"},
			},
		},
		Name: "old-inst", Project: "default", Type: "container", Status: "Running", StatusCode: api.Running,
	}, &api.InstanceState{
		Status: "Running", StatusCode: api.Running,
		Network: map[string]api.InstanceStateNetwork{
			"eth0": {Addresses: []api.InstanceStateNetworkAddress{{Family: "inet", Address: "10.0.0.5"}}},
		},
	})
}

func TestRecordTakeoverIntegrity(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedTakeoverInstance(f)
	ctx := context.Background()

	rec, err := e.RecordTakeover(ctx, "default", "old-inst")
	if err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	// 设备全量。
	var devices map[string]map[string]string
	if err := json.Unmarshal(rec.DevicesJSON, &devices); err != nil {
		t.Fatalf("设备 JSON: %v", err)
	}
	if len(devices) != 3 || devices["home"]["source"] != "home-vol" {
		t.Fatalf("设备记录不完整: %v", devices)
	}
	// 根盘。
	var root map[string]string
	if err := json.Unmarshal(rec.RootDiskJSON, &root); err != nil {
		t.Fatalf("根盘 JSON: %v", err)
	}
	if root["pool"] != "pool-a" || root["path"] != "/" || root["size"] != "20GiB" {
		t.Fatalf("根盘记录错误: %v", root)
	}
	// Home 数据位置（pool+source 卷引用）。
	if rec.HomeLocation != "pool:pool-b/volume:home-vol" {
		t.Fatalf("Home 位置错误: %q", rec.HomeLocation)
	}
	// 网络（nic 设备 + 实际地址）。
	var networks struct {
		Nics      map[string]map[string]string        `json:"nics"`
		Addresses map[string]api.InstanceStateNetwork `json:"addresses"`
	}
	if err := json.Unmarshal(rec.NetworksJSON, &networks); err != nil {
		t.Fatalf("网络 JSON: %v", err)
	}
	if networks.Nics["eth0"]["network"] != "scbr0" {
		t.Fatalf("nic 设备缺失: %v", networks.Nics)
	}
	if len(networks.Addresses["eth0"].Addresses) != 1 || networks.Addresses["eth0"].Addresses[0].Address != "10.0.0.5" {
		t.Fatalf("实际地址缺失: %v", networks.Addresses)
	}
	if rec.Managed {
		t.Fatal("记录阶段不应托管")
	}

	// 持久化可读。
	got, err := e.store.Takeover("default", "old-inst")
	if err != nil || got == nil || got.HomeLocation != rec.HomeLocation {
		t.Fatalf("接管记录持久化: %+v %v", got, err)
	}
}

func TestMarkManagedExplicit(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedTakeoverInstance(f)
	ctx := context.Background()

	// 先记录后托管：无记录拒绝。
	if _, err := e.MarkManaged(ctx, "default", "old-inst", uuid.New().String()); err == nil {
		t.Fatal("无接管记录应拒绝托管")
	}
	if _, err := e.RecordTakeover(ctx, "default", "old-inst"); err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	// 非法实例标识拒绝。
	if _, err := e.MarkManaged(ctx, "default", "old-inst", "bad"); err == nil {
		t.Fatal("非法实例标识应拒绝")
	}
	iid := uuid.New().String()
	rec, err := e.MarkManaged(ctx, "default", "old-inst", iid)
	if err != nil {
		t.Fatalf("MarkManaged: %v", err)
	}
	if !rec.Managed || rec.InstanceID != iid || rec.ManagedAt.IsZero() {
		t.Fatalf("托管标记错误: %+v", rec)
	}
	// 期望基线已登记（漂移比对基准）。
	all, err := e.store.AllExpected()
	if err != nil || len(all) != 1 || all[0].Kind != KindInstance {
		t.Fatalf("期望基线: %v %v", all, err)
	}

	// 重复接管记录保留托管。
	rec2, err := e.RecordTakeover(ctx, "default", "old-inst")
	if err != nil || !rec2.Managed || rec2.InstanceID != iid {
		t.Fatalf("重复记录应保留托管: %+v %v", rec2, err)
	}
}

func TestRecordTakeoverHomePathSource(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{
			Devices: map[string]map[string]string{
				"home": {"type": "disk", "source": "/srv/data/home", "path": "/home"},
			},
		},
		Name: "path-inst", Project: "default", Type: "container",
	}, nil)
	rec, err := e.RecordTakeover(context.Background(), "default", "path-inst")
	if err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	if rec.HomeLocation != "/srv/data/home" {
		t.Fatalf("路径型 Home 位置错误: %q", rec.HomeLocation)
	}
}
