package nodehub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// F13 分发富化（instance_resize/volume_*/gpu_*/drift_restore）与对账报告
// 库存目录登记（存储池/物理 GPU）。

func (ef *enrichFixture) enqueueKind(t *testing.T, kind, targetKind string, params json.RawMessage, targetID *uuid.UUID, desired json.RawMessage) *store.Job {
	t.Helper()
	job, _, err := ef.f.st.EnqueueJob(context.Background(), store.EnqueueJobParams{
		Kind: kind, NodeID: &ef.node, TargetKind: targetKind, TargetID: targetID,
		Params: params, DesiredChanges: desired,
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	return job
}

func TestEnrichInstanceResize(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)
	cpu := int64(4)
	mem := int64(2 << 30)
	disk := int64(20 << 30)
	params, _ := json.Marshal(map[string]any{"cpu_limit": cpu, "memory_limit_bytes": mem, "root_disk_size_bytes": disk})
	job := ef.enqueueKind(t, jobs.KindInstanceResize, "instance", params, &ef.instance, nil)
	raw, err := EnrichJobParams(ctx, ef.f.st, job)
	if err != nil {
		t.Fatalf("富化: %v", err)
	}
	var p execInstanceResizeParams
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("解析: %v", err)
	}
	if p.InstanceID != ef.instance.String() || p.Project != ef.incusName || p.Name != ef.instName {
		t.Fatalf("标识不符: %+v", p)
	}
	if p.CPULimit == nil || *p.CPULimit != cpu || p.MemoryLimitBytes == nil || *p.MemoryLimitBytes != mem ||
		p.RootDiskSizeBytes == nil || *p.RootDiskSizeBytes != disk {
		t.Fatalf("调整项不符: %+v", p)
	}
	// 磁盘调整携带关联卷（锁定）。
	if p.Volume == nil || p.Volume.Name != ef.volumeName || p.Volume.Pool != ef.poolName {
		t.Fatalf("磁盘调整应携带关联卷: %+v", p.Volume)
	}
}

func TestEnrichVolumeCreateDeleteResize(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)

	// volume_create：池名/容量/获准清单（未配置=空）。
	vc := ef.enqueueKind(t, jobs.KindVolumeCreate, "volume", json.RawMessage(`{}`), &ef.volume, nil)
	raw, err := EnrichJobParams(ctx, ef.f.st, vc)
	if err != nil {
		t.Fatalf("volume_create 富化: %v", err)
	}
	var cp execVolumeCreateParams
	if err := json.Unmarshal(raw, &cp); err != nil {
		t.Fatalf("解析: %v", err)
	}
	if cp.VolumeID != ef.volume.String() || cp.Project != ef.incusName || cp.Pool != ef.poolName ||
		cp.Name != ef.volumeName || cp.SizeBytes != 1073741824 || len(cp.AllowedPools) != 0 {
		t.Fatalf("volume_create 字段不符: %+v", cp)
	}
	// 配置获准清单后富化携带池名。
	if err := ef.f.st.SetProjectPoolGrants(ctx, ef.project, []uuid.UUID{ef.pool}); err != nil {
		t.Fatalf("配置获准清单: %v", err)
	}
	raw, _ = EnrichJobParams(ctx, ef.f.st, vc)
	_ = json.Unmarshal(raw, &cp)
	if len(cp.AllowedPools) != 1 || cp.AllowedPools[0] != ef.poolName {
		t.Fatalf("获准清单应解析为池名: %+v", cp.AllowedPools)
	}

	// volume_delete。
	vd := ef.enqueueKind(t, jobs.KindVolumeDelete, "volume", json.RawMessage(`{}`), &ef.volume, nil)
	raw, err = EnrichJobParams(ctx, ef.f.st, vd)
	if err != nil {
		t.Fatalf("volume_delete 富化: %v", err)
	}
	var dp execVolumeDeleteParams
	_ = json.Unmarshal(raw, &dp)
	if dp.VolumeID != ef.volume.String() || dp.Pool != ef.poolName || dp.Name != ef.volumeName {
		t.Fatalf("volume_delete 字段不符: %+v", dp)
	}

	// volume_resize：容量 + 关联实例引用。
	vr := ef.enqueueKind(t, jobs.KindVolumeResize, "volume", json.RawMessage(`{"size_bytes":2147483648}`), &ef.volume, nil)
	raw, err = EnrichJobParams(ctx, ef.f.st, vr)
	if err != nil {
		t.Fatalf("volume_resize 富化: %v", err)
	}
	var rp execVolumeResizeParams
	_ = json.Unmarshal(raw, &rp)
	if rp.SizeBytes != 1073741824 || rp.Instance == nil || rp.Instance.Name != ef.instName ||
		rp.Instance.InstanceID != ef.instance.String() {
		t.Fatalf("volume_resize 字段不符（容量取卷登记期望值）: %+v", rp)
	}
}

func TestEnrichGPU(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)
	var gpuID uuid.UUID
	if err := ef.f.st.Pool().QueryRow(ctx, `
		INSERT INTO gpus (node_id, device_id, pci_address) VALUES ($1, $2, $3) RETURNING id`,
		ef.node, "GPU-xyz", "0000:01:00.0").Scan(&gpuID); err != nil {
		t.Fatalf("创建 GPU: %v", err)
	}
	params, _ := json.Marshal(map[string]string{"gpu_id": gpuID.String()})
	for _, kind := range []string{jobs.KindGPUAssign, jobs.KindGPUUnassign} {
		job := ef.enqueueKind(t, kind, "instance", params, &ef.instance, nil)
		raw, err := EnrichJobParams(ctx, ef.f.st, job)
		if err != nil {
			t.Fatalf("%s 富化: %v", kind, err)
		}
		var p execGPUParams
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("解析: %v", err)
		}
		if p.InstanceID != ef.instance.String() || p.Project != ef.incusName || p.Name != ef.instName ||
			p.GPUID != gpuID.String() || p.DeviceID != "GPU-xyz" {
			t.Fatalf("%s 字段不符: %+v", kind, p)
		}
	}
	// GPU 无稳定标识 fail-closed。
	if _, err := ef.f.st.Pool().Exec(ctx, `UPDATE gpus SET device_id = '' WHERE id = $1`, gpuID); err != nil {
		t.Fatalf("清空 device_id: %v", err)
	}
	job := ef.enqueueKind(t, jobs.KindGPUAssign, "instance", params, &ef.instance, nil)
	if _, err := EnrichJobParams(ctx, ef.f.st, job); err == nil {
		t.Fatal("GPU 无稳定标识应拒绝")
	}
}

func TestEnrichDriftRestore(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)

	// 实例漂移恢复：期望取 desired_config（cpu_limit/memory/root_disk）。
	desired, _ := json.Marshal(map[string]any{
		"cpu_limit": 2, "memory_limit_bytes": 1073741824,
		"root_disk": map[string]any{"pool_id": ef.pool, "size_bytes": 10737418240},
	})
	job := ef.enqueueKind(t, "drift_restore", "instance", json.RawMessage(`{}`), &ef.instance, desired)
	raw, err := EnrichJobParams(ctx, ef.f.st, job)
	if err != nil {
		t.Fatalf("实例漂移恢复富化: %v", err)
	}
	var p execDriftRestoreParams
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("解析: %v", err)
	}
	if p.ResourceKind != "instance" || p.InstanceID != ef.instance.String() || p.Project != ef.incusName ||
		p.CPULimit == nil || *p.CPULimit != 2 || p.RootDiskSizeBytes != 10737418240 {
		t.Fatalf("实例漂移恢复字段不符: %+v", p)
	}

	// 卷漂移恢复：期望 size_bytes。
	vdesired, _ := json.Marshal(map[string]any{"size_bytes": 2147483648})
	vjob := ef.enqueueKind(t, "drift_restore", "volume", json.RawMessage(`{}`), &ef.volume, vdesired)
	raw, err = EnrichJobParams(ctx, ef.f.st, vjob)
	if err != nil {
		t.Fatalf("卷漂移恢复富化: %v", err)
	}
	var vp execDriftRestoreParams
	_ = json.Unmarshal(raw, &vp)
	if vp.ResourceKind != "volume" || vp.VolumeID != ef.volume.String() || vp.Pool != ef.poolName || vp.SizeBytes != 2147483648 {
		t.Fatalf("卷漂移恢复字段不符: %+v", vp)
	}
}

// --- 对账报告库存目录登记（存储池/物理 GPU）---

func TestReconcileReportRegistersCatalog(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	summary, _ := json.Marshal(map[string]any{
		"pools": []map[string]any{
			{"name": "pool-z", "driver": "zfs", "total_bytes": 1000, "used_bytes": 400, "available_bytes": 600},
		},
		"gpus": []map[string]any{
			{"device_id": "GPU-reg", "pci_address": "0000:01:00.0", "driver": "nvidia", "nvidia": true},
		},
	})
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{
		SentAt:           timestamppb.Now(),
		InventorySummary: summary,
		SyncStatus:       nodev1.SyncStatus_SYNC_STATUS_SYNCED,
	}}})
	if err != nil {
		t.Fatalf("发送对账报告: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		pools, _ := f.st.ListPoolsByNode(context.Background(), nodeID)
		gpus, _ := f.st.ListGPUsByNode(context.Background(), nodeID)
		return len(pools) == 1 && len(gpus) == 1
	}, "库存目录登记")
	pools, _ := f.st.ListPoolsByNode(context.Background(), nodeID)
	if pools[0].Name != "pool-z" || pools[0].Driver != "zfs" || *pools[0].UsedBytes != 400 {
		t.Fatalf("池登记不符: %+v", pools[0])
	}
	gpus, _ := f.st.ListGPUsByNode(context.Background(), nodeID)
	if gpus[0].DeviceID != "GPU-reg" || *gpus[0].PCIAddress != "0000:01:00.0" {
		t.Fatalf("GPU 登记不符: %+v", gpus[0])
	}
}

func TestRegisterInventoryCatalogPreservesAdmin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	// 预登记池并设默认 + GPU 设独占（管理员设置）。
	if err := f.st.UpsertDiscoveredPools(ctx, nodeID, []store.DiscoveredPool{{Name: "pool-z", Driver: "zfs"}}); err != nil {
		t.Fatalf("预登记池: %v", err)
	}
	pools, _ := f.st.ListPoolsByNode(ctx, nodeID)
	if err := f.st.SetDefaultRootPool(ctx, nodeID, pools[0].ID); err != nil {
		t.Fatalf("设默认: %v", err)
	}
	if err := f.st.UpsertDiscoveredGPUs(ctx, nodeID, []store.DiscoveredGPU{{DeviceID: "GPU-reg", PCIAddress: "0000:01:00.0"}}); err != nil {
		t.Fatalf("预登记 GPU: %v", err)
	}
	gpus, _ := f.st.ListGPUsByNode(ctx, nodeID)
	if err := f.st.SetGPUExclusive(ctx, gpus[0].ID, true); err != nil {
		t.Fatalf("设独占: %v", err)
	}
	// 再次发现更新（容量/PCI 变化），保留管理员设置。
	summary, _ := json.Marshal(map[string]any{
		"pools": []map[string]any{{"name": "pool-z", "driver": "zfs", "total_bytes": 2000, "used_bytes": 100, "available_bytes": 1900}},
		"gpus":  []map[string]any{{"device_id": "GPU-reg", "pci_address": "0000:02:00.0", "driver": "nvidia", "nvidia": true}},
	})
	if err := f.hub.registerInventoryCatalog(ctx, nodeID, summary); err != nil {
		t.Fatalf("登记: %v", err)
	}
	pools, _ = f.st.ListPoolsByNode(ctx, nodeID)
	if !pools[0].IsDefaultRoot || *pools[0].TotalBytes != 2000 {
		t.Fatalf("应保留默认标记并刷新容量: %+v", pools[0])
	}
	gpus, _ = f.st.ListGPUsByNode(ctx, nodeID)
	if !gpus[0].Exclusive || *gpus[0].PCIAddress != "0000:02:00.0" {
		t.Fatalf("应保留独占比刷新 PCI: %+v", gpus[0])
	}
}
