package executor

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

// F13 复查应修项验证测试（M1–M7，验证先行：修复前运行须失败）。
// M1 ZFS 缩容拒绝后 quota=none 残留恢复；M2 同步卷未决记录恢复路径；
// M3 创建/删除收尾读取失败结果不明；M4 版本守卫 fail-closed 与零值写入；
// M5 漂移恢复根盘停机守卫/后置核验；M6 漂移恢复卷引用复核与容量核验；
// M7 NVIDIA UUID 缺失拒绝附加。

// --- M1：缩容拒绝后恢复旧 quota 强制 ---

func TestM1ResizeVolumeShrinkQuotaRestore(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.rejectShrink = true // 模拟 ZFS quota 低于实际占用拒绝（clear-then-set 残留 none）
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-q", vid, 1, 2<<30, nil)
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-q", SizeBytes: 1 << 30,
	}, 2)
	if out.Status != StatusFailed || !out.Submitted {
		t.Fatalf("缩容后端拒绝应失败（已提交，报告实际结果）: %+v", out)
	}
	// 上游 clear-then-set 无回滚：拒绝后实际 quota=none，须重写旧容量恢复强制。
	if f.quotaNone("pool-r", resTestProject, "vol-q") {
		t.Fatal("M1：缩容拒绝后实际 quota 残留 none 未恢复（容量强制静默丢失）")
	}
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-q")
	f.mu.Unlock()
	if vol.Config["size"] != strconv.FormatInt(2<<30, 10) || vol.Config[MetaConfigVersion] != "1" {
		t.Fatalf("拒绝后 DB config 应保持旧容量/旧版本: %v", vol.Config)
	}
	var res map[string]any
	_ = json.Unmarshal(out.Result, &res)
	if res["requested_size_bytes"] != float64(1<<30) {
		t.Fatalf("失败 result 应携带请求容量: %s", out.Result)
	}
	if strings.Contains(out.Error, "容量强制") {
		t.Fatalf("恢复成功不应携带丢失告警: %s", out.Error)
	}
}

func TestM1QuotaRestoreFailureAlert(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.rejectShrink = true
	f.volumeGetResetN = 2 // GET#1 前置读取正常；GET#2（恢复核验读取）断连
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-qf", vid, 1, 2<<30, nil)
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-qf", SizeBytes: 1 << 30,
	}, 2)
	if out.Status != StatusFailed || !out.Submitted {
		t.Fatalf("缩容拒绝应失败（已提交）: %+v", out)
	}
	// 恢复核验读取失败 → 如实告警（不得静默）。
	if !strings.Contains(out.Error, "容量强制") {
		t.Fatalf("M1：恢复核验失败应告警容量强制可能丢失: %s", out.Error)
	}
}

// --- M2：同步卷未决记录（RUNNING 无操作 ID）恢复路径 ---

func TestM2VolumeCreatePendingRecovery(t *testing.T) {
	for _, after := range []bool{false, true} {
		name := "notApplied"
		if after {
			name = "applied"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			seedPool(f, "pool-r", "zfs", 1000, 0)
			f.volumeOpReset = "create"
			f.volumeOpResetAfter = after
			jobID := uuid.NewString()
			p := CreateVolumeParams{VolumeID: uuid.NewString(), Project: resTestProject,
				Pool: "pool-r", Name: "vol-pc", SizeBytes: 1 << 30}
			out := e.CreateVolume(context.Background(), jobID, p, 1)
			if out.Status != StatusRunning || !out.Submitted {
				t.Fatalf("创建传输错误应保留 RUNNING（已提交）: %+v", out)
			}
			if err := e.RecoverExecutions(context.Background()); err != nil {
				t.Fatalf("RecoverExecutions: %v", err)
			}
			rec, _ := e.store.Execution(jobID)
			if rec == nil || rec.Status != StatusSucceeded {
				t.Fatalf("M2：同步卷创建未决记录应经恢复落终态: %+v", rec)
			}
			f.mu.Lock()
			vol := f.findVolume("pool-r", resTestProject, "vol-pc")
			f.mu.Unlock()
			if vol == nil || vol.Config["size"] != strconv.FormatInt(1<<30, 10) {
				t.Fatal("恢复应完成卷创建")
			}
		})
	}
}

func TestM2VolumeDeletePendingRecovery(t *testing.T) {
	for _, after := range []bool{false, true} {
		name := "notApplied"
		if after {
			name = "applied"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			seedPool(f, "pool-r", "zfs", 1000, 0)
			f.volumeOpReset = "delete"
			f.volumeOpResetAfter = after
			vid := uuid.NewString()
			seedVolume(f, "pool-r", resTestProject, "vol-pd", vid, 1, 1<<30, nil)
			jobID := uuid.NewString()
			out := e.DeleteVolume(context.Background(), jobID, DeleteVolumeParams{
				VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-pd",
			})
			if out.Status != StatusRunning || !out.Submitted {
				t.Fatalf("删除传输错误应保留 RUNNING（已提交）: %+v", out)
			}
			if err := e.RecoverExecutions(context.Background()); err != nil {
				t.Fatalf("RecoverExecutions: %v", err)
			}
			rec, _ := e.store.Execution(jobID)
			if rec == nil || rec.Status != StatusSucceeded {
				t.Fatalf("M2：同步卷删除未决记录应经恢复核验落终态: %+v", rec)
			}
			f.mu.Lock()
			gone := f.findVolume("pool-r", resTestProject, "vol-pd") == nil
			f.mu.Unlock()
			if !gone {
				t.Fatal("恢复后卷应已删除")
			}
		})
	}
}

func TestM2VolumeResizePendingRecovery(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	f.volumeOpReset = "update"
	f.volumeOpResetAfter = true // 已应用但回执传输错误
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-pr", vid, 1, 1<<30, nil)
	jobID := uuid.NewString()
	out := e.ResizeVolume(context.Background(), jobID, ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-pr", SizeBytes: 2 << 30,
	}, 2)
	if out.Status != StatusRunning || !out.Submitted {
		t.Fatalf("调整传输错误应保留 RUNNING（已提交）: %+v", out)
	}
	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusSucceeded {
		t.Fatalf("M2：同步卷调整未决记录应经恢复落终态: %+v", rec)
	}
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-pr")
	f.mu.Unlock()
	if vol.Config["size"] != strconv.FormatInt(2<<30, 10) || vol.Config[MetaConfigVersion] != "2" {
		t.Fatalf("恢复后容量/版本应生效: %v", vol.Config)
	}
}

func TestM2VolumeRedeliveryContinues(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	f.volumeOpReset = "create" // 提交前断连：卷未创建
	p := CreateVolumeParams{VolumeID: uuid.NewString(), Project: resTestProject,
		Pool: "pool-r", Name: "vol-rd", SizeBytes: 1 << 30}
	jobID := uuid.NewString()
	out := e.CreateVolume(context.Background(), jobID, p, 1)
	if out.Status != StatusRunning {
		t.Fatalf("创建传输错误应保留 RUNNING: %+v", out)
	}
	// 同 jobID 重分发：经新鲜实际状态复核续做（规格 §12 重复分发辨别），
	// 不得一律短路回 RUNNING 致永久滞留。
	out2 := e.CreateVolume(context.Background(), jobID, p, 1)
	if out2.Status != StatusSucceeded {
		t.Fatalf("M2：未决卷记录重分发应续做核验落终态: %+v", out2)
	}
}

// --- M3：创建/删除收尾读取失败按结果不明分流 ---

func TestM3CreateVolumeFinalizeReadUncertain(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	f.volumeGetResetN = 2 // GET#1 复核正常；GET#2 创建后收尾核验断连
	out := e.CreateVolume(context.Background(), uuid.NewString(), CreateVolumeParams{
		VolumeID: uuid.NewString(), Project: resTestProject, Pool: "pool-r", Name: "vol-fc", SizeBytes: 1 << 30,
	}, 1)
	if out.Status != StatusRunning || !out.Submitted {
		t.Fatalf("M3：创建已成功、收尾读取传输错误应保留 RUNNING（不得误判 FAILED）: %+v", out)
	}
}

func TestM3DeleteVolumeFinalizeReadUncertain(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	f.volumeGetResetN = 2 // GET#1 删除复核正常；GET#2 删除后核验断连
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-fd", vid, 1, 1<<30, nil)
	out := e.DeleteVolume(context.Background(), uuid.NewString(), DeleteVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-fd",
	})
	if out.Status != StatusRunning || !out.Submitted {
		t.Fatalf("M3：删除已成功、收尾读取传输错误应保留 RUNNING（不得误判 FAILED）: %+v", out)
	}
}

// --- M4：版本守卫 fail-closed 与零值写入 ---

// setVolumeCV 修改卷实际元数据版本（"" 表示删除键）。
func setVolumeCV(f *fakeIncus, pool, project, name, cv string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vol := f.findVolume(pool, project, name)
	if cv == "" {
		delete(vol.Config, MetaConfigVersion)
	} else {
		vol.Config[MetaConfigVersion] = cv
	}
}

func TestM4ResizeVersionMetadataFailClosed(t *testing.T) {
	for _, cv := range []string{"", "abc"} {
		name := "missing"
		if cv != "" {
			name = "invalid"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			seedPool(f, "pool-r", "zfs", 1000, 0)
			vid := uuid.NewString()
			seedVolume(f, "pool-r", resTestProject, "vol-cv", vid, 1, 1<<30, nil)
			setVolumeCV(f, "pool-r", resTestProject, "vol-cv", cv)
			out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
				VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-cv", SizeBytes: 2 << 30,
			}, 2)
			if out.Status != StatusFailed || out.Submitted {
				t.Fatalf("M4：元数据缺失/非法应 fail-closed 拒绝（未提交）: %+v", out)
			}
		})
	}
}

func TestM4InstanceResizeVersionMetadataFailClosed(t *testing.T) {
	for _, cv := range []string{"", "abc"} {
		name := "missing"
		if cv != "" {
			name = "invalid"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			iid := uuid.NewString()
			seedManagedInstance(f, resTestProject, "inst-cv", iid, 1, api.Running, nil)
			f.mu.Lock()
			inst := f.findInstance(resTestProject, "inst-cv")
			if cv == "" {
				delete(inst.Config, MetaConfigVersion)
			} else {
				inst.Config[MetaConfigVersion] = cv
			}
			f.mu.Unlock()
			cpu := int64(2)
			out := e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
				InstanceID: iid, Project: resTestProject, Name: "inst-cv", CPULimit: &cpu,
			}, 2)
			if out.Status != StatusFailed || out.Submitted {
				t.Fatalf("M4：元数据缺失/非法应 fail-closed 拒绝（未提交）: %+v", out)
			}
		})
	}
}

func TestM4ZeroVersionPreservesBaseline(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-z", iid, 1, api.Running, nil)
	cpu := int64(2)
	out := e.ResizeInstance(context.Background(), uuid.NewString(), InstanceResizeParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-z", CPULimit: &cpu,
	}, 0)
	if out.Status != StatusSucceeded {
		t.Fatalf("dispatched=0 调整应可应用（守卫跳过）: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-z")
	f.mu.Unlock()
	if inst.Config[MetaConfigVersion] != "1" {
		t.Fatalf("M4：dispatched=0 不得写 \"0\" 污染版本基线（应保持 \"1\"）: %v", inst.Config)
	}
	// 严格相等操作链不受损：GPU 附加（携带正确版本 1）仍通过。
	seedGPU(f, api.ResourcesGPUCard{Driver: "i915", PCIAddress: "0000:00:02.0"})
	out2 := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-z", GPUID: uuid.NewString(), DeviceID: "0000:00:02.0",
	}, 1)
	if out2.Status != StatusSucceeded {
		t.Fatalf("M4：零值分发后严格相等操作链断裂: %+v", out2)
	}
}

func TestM4ZeroVersionVolumeResizePreservesBaseline(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-z", vid, 1, 1<<30, nil)
	out := e.ResizeVolume(context.Background(), uuid.NewString(), ResizeVolumeParams{
		VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-z", SizeBytes: 2 << 30,
	}, 0)
	if out.Status != StatusSucceeded {
		t.Fatalf("dispatched=0 调整应可应用: %+v", out)
	}
	f.mu.Lock()
	vol := f.findVolume("pool-r", resTestProject, "vol-z")
	f.mu.Unlock()
	if vol.Config[MetaConfigVersion] != "1" {
		t.Fatalf("M4：dispatched=0 不得写 \"0\"（应保持 \"1\"）: %v", vol.Config)
	}
}

func TestM4DriftRestoreVersionGuard(t *testing.T) {
	// 负值入口拒绝；dispatched=0 不写版本。
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-dz", iid, 1, api.Stopped, nil)
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "instance", InstanceID: iid, Project: resTestProject, Name: "inst-dz",
		RootDiskSizeBytes: 10737418240,
	}, -1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("M4：负值 config_version 应入口拒绝（未提交）: %+v", out)
	}
	cpu := int64(2)
	out2 := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "instance", InstanceID: iid, Project: resTestProject, Name: "inst-dz", CPULimit: &cpu,
	}, 0)
	if out2.Status != StatusSucceeded {
		t.Fatalf("dispatched=0 漂移恢复应可应用: %+v", out2)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-dz")
	f.mu.Unlock()
	if inst.Config[MetaConfigVersion] != "1" {
		t.Fatalf("M4：dispatched=0 不得写 \"0\"（应保持 \"1\"）: %v", inst.Config)
	}
}

// --- M5：漂移恢复根盘停机守卫与后置核验 ---

func TestM5DriftRestoreRootDiskRunningRejected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-drr", iid, 1, api.Running, nil)
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "instance", InstanceID: iid, Project: resTestProject, Name: "inst-drr",
		RootDiskSizeBytes: 20 << 30, // 与现值 10GiB 不同
	}, 2)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("M5：运行中实例根盘容量恢复应停机拒绝（未提交，不得假性成功）: %+v", out)
	}
	exp, _ := e.store.AllExpected()
	if len(exp) != 0 {
		t.Fatalf("拒绝后不得登记期望快照（漂移不得被假性消除）: %+v", exp)
	}
}

func TestM5DriftRestoreDeferredQuotaDetected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-ddq", iid, 1, api.Stopped, nil)
	// 模拟提交后上游延迟应用（volatile.root.apply_quota=true，如核验窗口内
	// 实例被外部启动）：后置 GET 注入延迟标记。
	calls := 0
	f.instanceGetHook = func(project, name string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		calls++
		if calls == 2 {
			if inst := f.findInstance(project, name); inst != nil {
				inst.Config["volatile.root.apply_quota"] = "true"
			}
		}
	}
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "instance", InstanceID: iid, Project: resTestProject, Name: "inst-ddq",
		RootDiskSizeBytes: 20 << 30,
	}, 2)
	if out.Status != StatusFailed || !out.Submitted {
		t.Fatalf("M5：quota 延迟应用（未实际生效）不得报成功: %+v", out)
	}
	exp, _ := e.store.AllExpected()
	if len(exp) != 0 {
		t.Fatalf("未实际生效不得登记期望快照: %+v", exp)
	}
}

// --- M6：卷漂移恢复引用/停机复核、容量核验、失败 result ---

func TestM6DriftRestoreVolumeRunningRefRejected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedPool(f, "pool-r", "zfs", 1000, 0)
	iid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-vref", iid, 1, api.Running, nil)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-drv", vid, 1, 1<<30, []string{"/1.0/instances/inst-vref"})
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "volume", VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-drv",
		SizeBytes: 2 << 30,
	}, 2)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("M6：关联运行中实例的卷容量恢复应拒绝（未提交）: %+v", out)
	}
}

func TestM6DriftRestoreVolumeShrinkResult(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.rejectShrink = true
	seedPool(f, "pool-r", "zfs", 1000, 0)
	vid := uuid.NewString()
	seedVolume(f, "pool-r", resTestProject, "vol-drs", vid, 1, 2<<30, nil)
	out := e.DriftRestore(context.Background(), uuid.NewString(), DriftRestoreParams{
		ResourceKind: "volume", VolumeID: vid, Project: resTestProject, Pool: "pool-r", Name: "vol-drs",
		SizeBytes: 1 << 30,
	}, 2)
	if out.Status != StatusFailed || !out.Submitted {
		t.Fatalf("缩容后端拒绝应失败（已提交）: %+v", out)
	}
	var res map[string]any
	_ = json.Unmarshal(out.Result, &res)
	if res["requested_size_bytes"] != float64(1<<30) {
		t.Fatalf("M6：失败 result 应携带请求容量: %s", out.Result)
	}
	if f.quotaNone("pool-r", resTestProject, "vol-drs") {
		t.Fatal("M6：缩容拒绝后 quota 残留 none 应恢复（与 ResizeVolume 同口径）")
	}
}

// --- M7：NVIDIA UUID 缺失拒绝附加 ---

func TestM7AttachGPUNvidiaMissingUUID(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	iid := uuid.NewString()
	gid := uuid.NewString()
	seedManagedInstance(f, resTestProject, "inst-nvu", iid, 1, api.Stopped, nil)
	// proc 回退路径卡：有内核驱动与 NVIDIA 信息但 UUID 恒空
	//（nvidia-container-cli 缺失/失败，shared/resources/gpu.go loadNvidiaProc）。
	seedGPU(f, api.ResourcesGPUCard{
		Driver: "nvidia", PCIAddress: "0000:01:00.0", Vendor: "NVIDIA",
		Nvidia: &api.ResourcesGPUCardNvidia{Model: "FakeGPU", CardName: "nvidia0", CardDevice: "195:0"},
	})
	out := e.AttachGPU(context.Background(), uuid.NewString(), GPUAttachParams{
		InstanceID: iid, Project: resTestProject, Name: "inst-nvu", GPUID: gid, DeviceID: "0000:01:00.0",
	}, 1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("M7：NVIDIA UUID 缺失应拒绝附加（未提交，不得留下不可启动实例）: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(resTestProject, "inst-nvu")
	f.mu.Unlock()
	if _, ok := inst.Devices[gpuDeviceName(gid)]; ok {
		t.Fatal("拒绝后不得附加设备")
	}
	if inst.Config["nvidia.runtime"] == "true" {
		t.Fatal("拒绝后不得置 nvidia.runtime=true")
	}
}

func TestM7DiscoverGPUNoUUIDNotNvidia(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedGPU(f,
		api.ResourcesGPUCard{
			Driver: "nvidia", PCIAddress: "0000:01:00.0",
			Nvidia: &api.ResourcesGPUCardNvidia{Model: "FakeGPU", CardName: "nvidia0", CardDevice: "195:0"},
		},
		api.ResourcesGPUCard{
			Driver: "nvidia", PCIAddress: "0000:02:00.0",
			Nvidia: &api.ResourcesGPUCardNvidia{UUID: "GPU-abc-123", CardName: "nvidia1", CardDevice: "195:1"},
		},
	)
	ds, err := e.DiscoverGPUs(context.Background())
	if err != nil || len(ds) != 2 {
		t.Fatalf("发现 GPU: %+v %v", ds, err)
	}
	byID := map[string]GPUDiscovery{}
	for _, d := range ds {
		byID[d.DeviceID] = d
	}
	noUUID, ok := byID["0000:01:00.0"]
	if !ok {
		t.Fatalf("UUID 缺失卡应以 PCI 登记: %+v", ds)
	}
	if noUUID.Nvidia {
		t.Fatal("M7：UUID 缺失卡不得标 nvidia=true（不可附加，发现登记应降级）")
	}
	withUUID, ok := byID["GPU-abc-123"]
	if !ok || !withUUID.Nvidia {
		t.Fatalf("正常 NVIDIA 卡应以 UUID 登记且 nvidia=true: %+v", ds)
	}
}
