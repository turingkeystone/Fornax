package observ

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// TestNodeMetrics 验证节点指标视图：最近采样 + 池/GPU 上限 vs 实际（采样覆盖目录）。
func TestNodeMetrics(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(42), now)
	f.insertSample(t, f.node, store.MetricMemory, `{"totalBytes":"1000","usedBytes":"600","availableBytes":"400"}`, now)
	f.insertSample(t, f.node, store.MetricOOM, `{"killCount":"3"}`, now)

	pool := f.mustPool(t, 1000, 200) // 目录 20%
	// 采样覆盖为 80%（更近观测）。
	f.insertSample(t, f.node, store.MetricStoragePool,
		fmt.Sprintf(`{"poolId":%q,"name":"p","driver":"zfs","usedBytes":"800","totalBytes":"1000"}`, pool), now)
	gpu := f.mustGPU(t)
	f.insertSample(t, f.node, store.MetricGPU,
		fmt.Sprintf(`{"gpuId":%q,"index":0,"memoryUsedBytes":"700","memoryTotalBytes":"1000"}`, gpu), now)
	// 更新节点观测时间。
	if err := f.st.NodeObserved(ctx, f.node); err != nil {
		t.Fatalf("NodeObserved: %v", err)
	}

	view, err := f.metric.NodeMetrics(ctx, f.node)
	if err != nil {
		t.Fatalf("NodeMetrics: %v", err)
	}
	if view.LastObservedAt == nil {
		t.Fatal("应有最近观测时间")
	}
	if len(view.Samples) != 3 {
		t.Fatalf("应有 3 条节点级采样（cpu/memory/oom），得到 %d", len(view.Samples))
	}
	if len(view.StoragePools) != 1 {
		t.Fatalf("应有 1 个池，得到 %d", len(view.StoragePools))
	}
	pv := view.StoragePools[0]
	if pv.UsedBytes == nil || *pv.UsedBytes != 800 || pv.UsedPercent == nil || *pv.UsedPercent != 80 {
		t.Fatalf("池实际使用应被采样覆盖为 800/80%%，得到 %+v", pv)
	}
	if len(view.GPUs) != 1 {
		t.Fatalf("应有 1 个 GPU，得到 %d", len(view.GPUs))
	}
	gv := view.GPUs[0]
	if gv.MemoryUsedBytes == nil || *gv.MemoryUsedBytes != 700 || gv.MemoryUsedPercent == nil || *gv.MemoryUsedPercent != 70 {
		t.Fatalf("GPU 显存应为 700/70%%，得到 %+v", gv)
	}
}

// TestNodeMetricsNotFound 验证不存在节点返回 ErrNotFound。
func TestNodeMetricsNotFound(t *testing.T) {
	f := newFixture(t)
	if _, err := f.metric.NodeMetrics(context.Background(), uuid.New()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在节点应 ErrNotFound，得到 %v", err)
	}
}

// TestInstanceMetrics 验证实例用量摘要：配置上限 + 关联 GPU/根盘池实际使用 + 授权。
func TestInstanceMetrics(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	proj := f.mustProject(t, f.user)
	pool := f.mustPool(t, 1000, 400)
	desired := fmt.Sprintf(`{"cpu_limit":2,"memory_limit_bytes":1073741824,"root_disk":{"pool_id":%q,"size_bytes":10737418240}}`, pool)
	inst := f.mustInstance(t, proj, desired)
	gpu := f.mustGPU(t)
	// 分配 GPU 到实例。
	if _, err := f.st.Pool().Exec(ctx, `
		INSERT INTO gpu_assignments (gpu_id, instance_id, state) VALUES ($1, $2, 'active')`, gpu, inst); err != nil {
		t.Fatalf("分配 GPU: %v", err)
	}
	now := time.Now()
	f.insertSample(t, f.node, store.MetricGPU,
		fmt.Sprintf(`{"gpuId":%q,"index":0,"memoryUsedBytes":"300","memoryTotalBytes":"1000"}`, gpu), now)
	f.insertSample(t, f.node, store.MetricStoragePool,
		fmt.Sprintf(`{"poolId":%q,"name":"p","driver":"zfs","usedBytes":"400","totalBytes":"1000"}`, pool), now)

	// 属主无实例 view 授权 → 拒绝（Project view 派生实例 view，E4）。
	if _, err := f.metric.InstanceMetrics(ctx, f.user, inst); !errors.Is(err, jobs.ErrForbidden) {
		t.Fatalf("无 view 授权应拒绝，得到 %v", err)
	}
	// 授予 Project view → 派生实例可见。
	grant(t, f.st, f.user, store.ScopeProject, &proj, store.PermissionView)
	view, err := f.metric.InstanceMetrics(ctx, f.user, inst)
	if err != nil {
		t.Fatalf("InstanceMetrics: %v", err)
	}
	if view.Limits.CPULimit == nil || *view.Limits.CPULimit != 2 {
		t.Fatalf("CPU 上限应为 2，得到 %+v", view.Limits)
	}
	if view.Limits.RootDiskSizeBytes == nil || *view.Limits.RootDiskSizeBytes != 10737418240 {
		t.Fatalf("根盘上限不符: %+v", view.Limits)
	}
	if len(view.GPUs) != 1 || view.GPUs[0].MemoryUsedBytes == nil || *view.GPUs[0].MemoryUsedBytes != 300 {
		t.Fatalf("关联 GPU 显存应为 300，得到 %+v", view.GPUs)
	}
	if view.RootDiskPool == nil || view.RootDiskPool.UsedBytes == nil || *view.RootDiskPool.UsedBytes != 400 {
		t.Fatalf("根盘池实际使用应为 400，得到 %+v", view.RootDiskPool)
	}
	// 管理员全通。
	if _, err := f.metric.InstanceMetrics(ctx, f.admin, inst); err != nil {
		t.Fatalf("管理员应可见: %v", err)
	}
}
