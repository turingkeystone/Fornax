package executor

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

// F13 存储与资源执行测试（fake Incus REST，不依赖真实 Incus/ZFS/GPU；覆盖见
// docs/specs/F13-storage-resources.md §7）。

const resTestProject = "fornax-u-r"

// seedPool 登记池与容量/使用（发现/创建前置）。
func seedPool(f *fakeIncus, name, driver string, total, used uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pools = append(f.pools, api.StoragePool{Name: name, Driver: driver, Status: "Created"})
	f.poolResources[name] = &api.ResourcesStoragePool{
		Space: api.ResourcesStoragePoolSpace{Total: total, Used: used},
	}
}

// seedVolume 登记卷（含平台元数据与引用）。
func seedVolume(f *fakeIncus, pool, project, name, volumeID string, cv, size int64, usedBy []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cfg := map[string]string{
		"size":            strconv.FormatInt(size, 10),
		MetaVolumeID:      volumeID,
		MetaConfigVersion: strconv.FormatInt(cv, 10),
	}
	f.volumes[pool] = append(f.volumes[pool], api.StorageVolume{
		StorageVolumePut: api.StorageVolumePut{Config: cfg},
		Name:             name, Type: "custom", ContentType: "filesystem",
		Project: project, UsedBy: usedBy,
	})
}

// seedManagedInstance 登记受管实例（平台元数据 + 根盘设备 + 状态）。
func seedManagedInstance(f *fakeIncus, project, name, instanceID string, cv int64, status api.StatusCode, devices map[string]map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cfg := map[string]string{
		MetaInstanceID:    instanceID,
		MetaConfigVersion: strconv.FormatInt(cv, 10),
	}
	if devices == nil {
		devices = map[string]map[string]string{
			"root": {"type": "disk", "pool": "pool-r", "path": "/", "size": "10737418240"},
		}
	}
	statusStr := "Stopped"
	if status == api.Running {
		statusStr = "Running"
	}
	f.instances = append(f.instances, api.Instance{
		InstancePut: api.InstancePut{Config: cfg, Devices: devices, Profiles: []string{"default"}},
		Name:        name, Project: project, Type: "container",
		Status: statusStr, StatusCode: status,
	})
}

// seedGPU 登记宿主机 GPU 卡（稳定标识/PCI/驱动）。
func seedGPU(f *fakeIncus, cards ...api.ResourcesGPUCard) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resources = &api.Resources{GPU: api.ResourcesGPU{Cards: cards, Total: uint64(len(cards))}}
}

// --- 池发现 ---

func TestDiscoverPools(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 400)
	seedPool(f, "pool-b", "btrfs", 2000, 0)

	pools, err := e.DiscoverPools(context.Background())
	if err != nil {
		t.Fatalf("DiscoverPools: %v", err)
	}
	if len(pools) != 2 {
		t.Fatalf("应发现 2 个池: %+v", pools)
	}
	byName := map[string]PoolDiscovery{}
	for _, p := range pools {
		byName[p.Name] = p
	}
	z := byName["pool-r"]
	if z.Driver != "zfs" || z.TotalBytes != 1000 || z.UsedBytes != 400 || z.AvailableBytes != 600 {
		t.Fatalf("ZFS 池容量解析错误: %+v", z)
	}
	if b := byName["pool-b"]; b.AvailableBytes != 2000 {
		t.Fatalf("btrfs 池可用空间错误: %+v", b)
	}
}

// --- 卷创建 ---

func TestCreateVolume(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	ctx := context.Background()
	vid := uuid.NewString()
	jobID := uuid.NewString()
	p := CreateVolumeParams{VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-c", SizeBytes: 5 << 30}

	out := e.CreateVolume(ctx, jobID, p, 1)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("卷创建应成功: %+v", out)
	}
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-c")
	f.mu.Unlock()
	if vol == nil {
		t.Fatal("卷未创建")
	}
	if vol.ContentType != "filesystem" || vol.Type != "custom" {
		t.Fatalf("卷类型错误: %+v", vol)
	}
	if vol.Config["size"] != strconv.FormatInt(5<<30, 10) ||
		vol.Config[MetaVolumeID] != vid || vol.Config[MetaJobID] != jobID || vol.Config[MetaConfigVersion] != "1" {
		t.Fatalf("卷容量/元数据错误: %v", vol.Config)
	}
	// 期望快照登记（漂移覆盖）。
	exp, err := e.store.AllExpected()
	if err != nil || len(exp) != 1 || exp[0].Kind != KindVolume || exp[0].Pool != "pool-r" {
		t.Fatalf("卷期望快照应登记: %+v %v", exp, err)
	}
	// 同 Job 重放不重复创建。
	out2 := e.CreateVolume(ctx, jobID, p, 1)
	if out2.Status != StatusSucceeded {
		t.Fatalf("幂等重放应成功: %+v", out2)
	}
}

func TestCreateVolumePoolGrant(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	seedPool(f, "pool-x", "zfs", 1000, 0)
	ctx := context.Background()
	// 获准清单仅 pool-r；选 pool-x 拒绝。
	p := CreateVolumeParams{VolumeID: uuid.NewString(), Project: resTestProject, Pool: "pool-x",
		Name: "vol-g", SizeBytes: 1 << 30, AllowedPools: []string{"pool-r"}}
	out := e.CreateVolume(ctx, uuid.NewString(), p, 1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("获准清单外池应拒绝（未提交）: %+v", out)
	}
	// 获准清单内池成功。
	p.Pool = "pool-r"
	p.Name = "vol-g2"
	if out := e.CreateVolume(ctx, uuid.NewString(), p, 1); out.Status != StatusSucceeded {
		t.Fatalf("获准清单内池应成功: %+v", out)
	}
	// 空清单=不限制。
	p.AllowedPools = nil
	p.Pool = "pool-x"
	p.Name = "vol-g3"
	if out := e.CreateVolume(ctx, uuid.NewString(), p, 1); out.Status != StatusSucceeded {
		t.Fatalf("空获准清单应不限制: %+v", out)
	}
}

func TestCreateVolumePoolMissing(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	p := CreateVolumeParams{VolumeID: uuid.NewString(), Project: resTestProject, Pool: "nope", Name: "vol-m", SizeBytes: 1 << 30}
	out := e.CreateVolume(context.Background(), uuid.NewString(), p, 1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("不存在池应拒绝（未提交）: %+v", out)
	}
}

// --- 卷删除（引用核验）---

func TestDeleteVolumeReferenceCheck(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	// 被实例引用的卷不可删。
	seedVolume(f, "pool-r", resTestProject, "vol-used", vid, 1, 1<<30, []string{"/1.0/instances/inst-a"})
	out := e.DeleteVolume(context.Background(), uuid.NewString(), DeleteVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-used",
	})
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("被引用卷应拒绝删除（未提交）: %+v", out)
	}
	f.mu.Lock()
	still := f.findVolume("pool-r", resTestProject, "vol-used") != nil
	f.mu.Unlock()
	if !still {
		t.Fatal("被引用卷不应被删除")
	}
}

func TestDeleteVolumeUnused(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-free", vid, 1, 1<<30, nil)
	out := e.DeleteVolume(context.Background(), uuid.NewString(), DeleteVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-free",
	})
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("未引用卷应删除成功: %+v", out)
	}
	f.mu.Lock()
	gone := f.findVolume("pool-r", resTestProject, "vol-free") == nil
	f.mu.Unlock()
	if !gone {
		t.Fatal("卷应已删除")
	}
	// 已删除幂等（already_absent）。
	out2 := e.DeleteVolume(context.Background(), uuid.NewString(), DeleteVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-free",
	})
	if out2.Status != StatusSucceeded {
		t.Fatalf("已删除卷幂等应成功: %+v", out2)
	}
	var res map[string]any
	_ = json.Unmarshal(out2.Result, &res)
	if res["already_absent"] != true {
		t.Fatalf("应标记 already_absent: %s", out2.Result)
	}
}

func TestDeleteVolumeOwnershipMismatch(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	seedVolume(f, "pool-r", resTestProject, "vol-o", uuid.NewString(), 1, 1<<30, nil)
	out := e.DeleteVolume(context.Background(), uuid.NewString(), DeleteVolumeParams{
		VolumeID: uuid.NewString(), Project: resTestProject, Pool: "pool-r", Name: "vol-o",
	})
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("归属不符应拒绝（未提交）: %+v", out)
	}
}

// --- 卷调整（停机前置 + 引用重新核验 + 缩容后端能力）---

func TestResizeVolumeAttachedRunningRejected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-run", iid, 1, api.Running, nil)
	seedVolume(f, "pool-r", resTestProject, "vol-att", vid, 1, 1<<30, []string{"/1.0/instances/inst-run"})
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-att", SizeBytes: 2 << 30,
		Instance: &InstanceRef{InstanceID: iid, Project: resTestProject, Name: "inst-run"},
	}, 2)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("关联实例运行中应拒绝调整（未提交）: %+v", out)
	}
}

func TestResizeVolumeStoppedGrow(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-stop", iid, 1, api.Stopped, nil)
	seedVolume(f, "pool-r", resTestProject, "vol-att", vid, 1, 1<<30, []string{"/1.0/instances/inst-stop"})
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-att", SizeBytes: 2 << 30,
		Instance: &InstanceRef{InstanceID: iid, Project: resTestProject, Name: "inst-stop"},
	}, 2)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("停机卷扩容应成功: %+v", out)
	}
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-att")
	f.mu.Unlock()
	if vol.Config["size"] != strconv.FormatInt(2<<30, 10) || vol.Config[MetaConfigVersion] != "2" {
		t.Fatalf("卷容量/版本未生效: %v", vol.Config)
	}
}

func TestResizeVolumeShrinkBackendReject(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.rejectShrink = true // 模拟 ZFS quota 低于实际占用拒绝
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-shrink", vid, 1, 2<<30, nil)
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-shrink", SizeBytes: 1 << 30,
	}, 2)
	if out.Status != StatusFailed || !out.Submitted {
		t.Fatalf("缩容后端拒绝应失败（已提交，报告实际结果）: %+v", out)
	}
	// 后端拒绝后卷容量保持原值（期望保留新值，表现为漂移）。
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-shrink")
	f.mu.Unlock()
	if vol.Config["size"] != strconv.FormatInt(2<<30, 10) {
		t.Fatalf("后端拒绝后容量应保持原值: %v", vol.Config)
	}
}

func TestResizeVolumeUnattached(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-free", vid, 1, 1<<30, nil)
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-free", SizeBytes: 3 << 30,
	}, 2)
	if out.Status != StatusSucceeded {
		t.Fatalf("未关联卷调整应成功: %+v", out)
	}
}

// --- 实例 CPU/内存运行时调整 ---

func TestResizeInstanceCPUMemory(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-cm", iid, 1, api.Running, nil)
	cpu := int64(4)
	mem := int64(2 << 30)
	out := e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-cm", CPULimit: &cpu, MemoryLimitBytes: &mem,
	}, 2)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("CPU/内存运行时调整应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-cm")
	f.mu.Unlock()
	if inst.Config["limits.cpu"] != "4" || inst.Config["limits.memory"] != strconv.FormatInt(2<<30, 10) ||
		inst.Config[MetaConfigVersion] != "2" {
		t.Fatalf("实际生效值/版本错误: %v", inst.Config)
	}
	if inst.StatusCode != api.Running {
		t.Fatal("运行时调整不应改变运行状态")
	}
}

func TestResizeInstanceVersionRegressionRejected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-v", iid, 5, api.Running, nil)
	cpu := int64(2)
	// 分发版本 3 旧于实际版本 5 → 过期分发拒绝。
	out := e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-v", CPULimit: &cpu,
	}, 3)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("版本回退应拒绝（未提交）: %+v", out)
	}
}

// --- 根盘停机调整 ---

func TestResizeRootDiskRunningRejected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-rd", iid, 1, api.Running, nil)
	size := int64(20 << 30)
	out := e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-rd", RootDiskSizeBytes: &size,
	}, 2)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("运行中根盘调整应拒绝（未提交）: %+v", out)
	}
}

func TestResizeRootDiskStopped(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-rd", iid, 1, api.Stopped, nil)
	size := int64(20 << 30)
	out := e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-rd", RootDiskSizeBytes: &size,
		Volume: &VolumeRef{Pool: "pool-r", Name: "home-vol"},
	}, 2)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("停机根盘调整应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-rd")
	f.mu.Unlock()
	if inst.Devices["root"]["size"] != strconv.FormatInt(20<<30, 10) {
		t.Fatalf("根盘容量未生效: %v", inst.Devices["root"])
	}
}

// --- GPU 附加/移除 ---

func TestAttachGPUShared(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	gid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-gpu", iid, 1, api.Running, nil)
	seedGPU(f, api.ResourcesGPUCard{
		Driver: "i915", PCIAddress: "0000:00:02.0", Vendor: "Intel", Product: "GPU",
		DRM: &api.ResourcesGPUCardDRM{ID: 0, CardName: "card0"},
	})
	out := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-gpu", GPUID: gid, DeviceID: "0000:00:02.0",
	}, 1)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("GPU 附加应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-gpu")
	f.mu.Unlock()
	dev := inst.Devices[gpuDeviceName(gid)]
	if dev["type"] != "gpu" || dev["gputype"] != "physical" || dev["pci"] != "0000:00:02.0" {
		t.Fatalf("GPU 设备参数错误: %v", dev)
	}
	// 共享：第二块卡附加到同一实例（多设备）。
	gid2 := uuid.NewString()
	seedGPU(f,
		api.ResourcesGPUCard{Driver: "i915", PCIAddress: "0000:00:02.0", DRM: &api.ResourcesGPUCardDRM{ID: 0}},
		api.ResourcesGPUCard{Driver: "amdgpu", PCIAddress: "0000:03:00.0", DRM: &api.ResourcesGPUCardDRM{ID: 1}},
	)
	out2 := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-gpu", GPUID: gid2, DeviceID: "0000:03:00.0",
	}, 1)
	if out2.Status != StatusSucceeded {
		t.Fatalf("共享第二块 GPU 附加应成功: %+v", out2)
	}
	f.mu.Lock()
	inst = f.findInstance(resTestProject, "inst-gpu")
	f.mu.Unlock()
	if len(inst.Devices) != 3 { // root + 2 GPU
		t.Fatalf("应含根盘与两块 GPU 设备: %v", inst.Devices)
	}
}

func TestAttachGPUNvidiaRuntime(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	gid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-nv", iid, 1, api.Running, nil)
	seedGPU(f, api.ResourcesGPUCard{
		Driver: "nvidia", PCIAddress: "0000:01:00.0", Vendor: "NVIDIA",
		Nvidia: &api.ResourcesGPUCardNvidia{UUID: "GPU-abc-123", CardName: "nvidia0", CardDevice: "195:0"},
	})
	// 稳定标识用 NVIDIA UUID，解析当前 PCI 映射。
	out := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-nv", GPUID: gid, DeviceID: "GPU-abc-123",
	}, 1)
	if out.Status != StatusSucceeded {
		t.Fatalf("NVIDIA GPU 附加应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-nv")
	f.mu.Unlock()
	if inst.Config["nvidia.runtime"] != "true" {
		t.Fatalf("NVIDIA 应确保 nvidia.runtime=true: %v", inst.Config)
	}
	if inst.Devices[gpuDeviceName(gid)]["pci"] != "0000:01:00.0" {
		t.Fatalf("应按当前 PCI 映射附加: %v", inst.Devices[gpuDeviceName(gid)])
	}
	var res map[string]any
	_ = json.Unmarshal(out.Result, &res)
	if res["nvidia_runtime_requires_restart"] != true {
		t.Fatalf("应标记运行时库下次启动生效: %s", out.Result)
	}
}

func TestAttachGPUDeviceMissing(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-gm", iid, 1, api.Running, nil)
	seedGPU(f, api.ResourcesGPUCard{Driver: "i915", PCIAddress: "0000:00:02.0"})
	out := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-gm", GPUID: uuid.NewString(), DeviceID: "0000:99:00.0",
	}, 1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("设备不存在应拒绝（未提交）: %+v", out)
	}
}

func TestAttachGPUDriverMissing(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-dm", iid, 1, api.Running, nil)
	// 无驱动卡（Driver 空且无 NVIDIA 信息）。
	seedGPU(f, api.ResourcesGPUCard{PCIAddress: "0000:00:02.0"})
	out := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-dm", GPUID: uuid.NewString(), DeviceID: "0000:00:02.0",
	}, 1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("驱动缺失应拒绝（未提交）: %+v", out)
	}
}

func TestDetachGPU(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	gid := uuid.NewString()
	devName := gpuDeviceName(gid)
	devices := map[string]map[string]string{
		"root":  {"type": "disk", "pool": "pool-r", "path": "/", "size": "10737418240"},
		devName: {"type": "gpu", "gputype": "physical", "pci": "0000:00:02.0"},
	}
	seedManagedInstance(f, resTestProject, "inst-dg", iid, 1, api.Running, devices)
	out := e.DetachGPU(context.Background(), uuid.NewString(), GPUDetachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-dg", GPUID: gid, DeviceID: "0000:00:02.0",
	}, 1)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("GPU 移除应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-dg")
	f.mu.Unlock()
	if _, ok := inst.Devices[devName]; ok {
		t.Fatal("GPU 设备应已移除")
	}
	if _, ok := inst.Devices["root"]; !ok {
		t.Fatal("根盘设备应保留")
	}
	// 已移除幂等。
	out2 := e.DetachGPU(context.Background(), uuid.NewString(), GPUDetachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-dg", GPUID: gid, DeviceID: "0000:00:02.0",
	}, 1)
	if out2.Status != StatusSucceeded {
		t.Fatalf("已移除幂等应成功: %+v", out2)
	}
}

// --- 漂移恢复 ---

func TestDriftRestoreInstance(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	// 实际配置漂移（limits.cpu 被外部改为 8，期望 2）。
	devices := map[string]map[string]string{
		"root": {"type": "disk", "pool": "pool-r", "path": "/", "size": "10737418240"},
	}
	seedManagedInstance(f, resTestProject, "inst-dr", iid, 1, api.Running, devices)
	f.updateInstanceConfig(resTestProject, "inst-dr", map[string]string{
		MetaInstanceID: iid, MetaConfigVersion: "1", "limits.cpu": "8",
	})
	cpu := int64(2)
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "instance", InstanceID: iid, Project: resTestProject, Name: "inst-dr",
		CPULimit: &cpu, RootDiskSizeBytes: 10737418240,
	}, 2)
	if out.Status != StatusSucceeded {
		t.Fatalf("实例漂移恢复应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-dr")
	f.mu.Unlock()
	if inst.Config["limits.cpu"] != "2" || inst.Config[MetaConfigVersion] != "2" {
		t.Fatalf("漂移恢复后配置错误: %v", inst.Config)
	}
}

func TestDriftRestoreVolume(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-dr", vid, 1, 1<<30, nil)
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "volume", VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-dr", SizeBytes: 2 << 30,
	}, 2)
	if out.Status != StatusSucceeded {
		t.Fatalf("卷漂移恢复应成功: %+v", out)
	}
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-dr")
	f.mu.Unlock()
	if vol.Config["size"] != strconv.FormatInt(2<<30, 10) {
		t.Fatalf("卷漂移恢复后容量错误: %v", vol.Config)
	}
}

// --- Execute 按 F13 kind 路由（专用 RPC 共用实现）---

func TestExecuteF13Dispatch(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	s := &grpcServer{e: e}
	ctx := context.Background()
	seedPool(f, "pool-r", "zfs", 1000, 0)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-ex", iid, 1, api.Running, nil)

	// volume_create。
	vcJSON, _ := json.Marshal(CreateVolumeParams{
		VolumeID: uuid.NewString(), Project: resTestProject, Pool: "pool-r", Name: "vol-ex", SizeBytes: 1 << 30,
	})
	resp, err := s.Execute(ctx, executeReq(uuid.NewString(), KindVolumeCreate, vcJSON, 1))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute volume_create: %+v %v", resp, err)
	}
	// instance_resize（CPU）。
	cpu := int64(3)
	irJSON, _ := json.Marshal(InstanceResizeParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-ex", CPULimit: &cpu,
	})
	resp, err = s.Execute(ctx, executeReq(uuid.NewString(), KindInstanceResize, irJSON, 2))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute instance_resize: %+v %v", resp, err)
	}
	// gpu_assign。
	seedGPU(f, api.ResourcesGPUCard{Driver: "i915", PCIAddress: "0000:00:02.0"})
	gaJSON, _ := json.Marshal(GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-ex", GPUID: uuid.NewString(), DeviceID: "0000:00:02.0",
	})
	resp, err = s.Execute(ctx, executeReq(uuid.NewString(), KindGPUAssign, gaJSON, 2))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute gpu_assign: %+v %v", resp, err)
	}
	// volume_delete（未引用）。
	vdJSON, _ := json.Marshal(DeleteVolumeParams{
		VolumeID: uuid.NewString(), Project: resTestProject, Pool: "pool-r", Name: "vol-ex",
	})
	// 卷归属须相符：重读实际 volume_id。
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-ex")
	vid := vol.Config[MetaVolumeID]
	f.mu.Unlock()
	vdJSON, _ = json.Marshal(DeleteVolumeParams{VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-ex"})
	resp, err = s.Execute(ctx, executeReq(uuid.NewString(), KindVolumeDelete, vdJSON, 0))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute volume_delete: %+v %v", resp, err)
	}
}

// --- 锁顺序与并发（实例+卷同时锁定，-race）---

func TestResizeVolumeLockOrderConcurrent(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-lk", iid, 1, api.Stopped, nil)
	seedVolume(f, "pool-r", resTestProject, "vol-lk", vid, 1, 1<<30, []string{"/1.0/instances/inst-lk"})

	// 并发卷调整（锁 instance+volume）与实例调整（锁 instance），固定顺序无死锁。
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
				VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-lk", SizeBytes: 2 << 30,
				Instance: &InstanceRef{InstanceID: iid, Project: resTestProject, Name: "inst-lk"},
			}, 2)
		}()
		go func() {
			defer wg.Done()
			cpu := int64(2)
			_ = e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
				InstanceID: iid, Project: resTestProject, Name: "inst-lk", CPULimit: &cpu,
			}, 2)
		}()
	}
	wg.Wait()
	// 锁全部释放（无残留）。
	if held := e.locks.Held(); len(held) != 0 {
		t.Fatalf("并发后锁应全部释放: %+v", held)
	}
}
