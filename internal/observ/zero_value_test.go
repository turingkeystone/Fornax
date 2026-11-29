package observ

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/store"
)

// 零值口径回归（复查 B1/M3）：载荷一律经真实 protojson.Marshal 构造，
// 覆盖两种形态——默认 Marshal（proto3 零值省略，历史入库形态）与
// EmitUnpopulated（生产入库选项，显式零值）。评估/查询侧须对「键缺失」
// 的数值字段按 0 处理（区分键存在但非法），使零值恢复/触发/覆盖生效。

// marshalOmitted 以默认 protojson.Marshal（零值省略）构造载荷。
func marshalOmitted(t *testing.T, m proto.Message) string {
	t.Helper()
	b, err := protojson.Marshal(m)
	if err != nil {
		t.Fatalf("protojson.Marshal: %v", err)
	}
	return string(b)
}

// marshalUnpopulated 以生产入库选项（EmitUnpopulated）构造载荷。
func marshalUnpopulated(t *testing.T, m proto.Message) string {
	t.Helper()
	b, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(m)
	if err != nil {
		t.Fatalf("protojson.Marshal: %v", err)
	}
	return string(b)
}

// TestAlertZeroPressureAutoRecover 验证 PSI 压力清除（avg10=0 空闲稳态）自动恢复。
func TestAlertZeroPressureAutoRecover(t *testing.T) {
	for _, shape := range []string{"omitted", "unpopulated"} {
		t.Run(shape, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			f.configureCPUPressure(t, nil, "gte", 80)
			now := time.Now()
			f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(85), now)
			if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
				t.Fatalf("评估: %v", err)
			}
			alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
			if len(alerts) != 1 || alerts[0].Status != store.AlertFiring {
				t.Fatalf("应触发一条 firing，得到 %+v", alerts)
			}
			id := alerts[0].ID
			zero := &nodev1.Pressure{Some: &nodev1.PressureStall{}, Full: &nodev1.PressureStall{}}
			payload := marshalOmitted(t, zero)
			if shape == "unpopulated" {
				payload = marshalUnpopulated(t, zero)
			}
			f.insertSample(t, f.node, store.MetricCPUPressure, payload, now.Add(10*time.Second))
			if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
				t.Fatalf("评估: %v", err)
			}
			a, _ := f.st.AlertByID(ctx, id)
			if a.Status != store.AlertResolved || a.ResolvedAt == nil {
				t.Fatalf("零压应自动恢复，得到 %s（payload=%s）", a.Status, payload)
			}
		})
	}
}

// TestAlertOOMResetZeroRecover 验证 OOM 计数器重置为 0（节点重启）按负增量 0 恢复。
func TestAlertOOMResetZeroRecover(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricOOM, MetricField: "kill_count", Comparator: "gt", ThresholdValue: 0, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	now := time.Now()
	f.insertSample(t, f.node, store.MetricOOM, marshalOmitted(t, &nodev1.OOMStats{KillCount: 5}), now)
	_ = f.alerts.EvaluateNode(ctx, f.node)
	f.insertSample(t, f.node, store.MetricOOM, marshalOmitted(t, &nodev1.OOMStats{KillCount: 8}), now.Add(10*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	if len(alerts) != 1 || alerts[0].Status != store.AlertFiring || alerts[0].Value != 3 {
		t.Fatalf("新增击杀应触发（增量 3），得到 %+v", alerts)
	}
	// 计数器重置为 0：默认 Marshal 省略 killCount 键（{}）。
	f.insertSample(t, f.node, store.MetricOOM, marshalOmitted(t, &nodev1.OOMStats{KillCount: 0}), now.Add(20*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	a, _ := f.st.AlertByID(ctx, alerts[0].ID)
	if a.Status != store.AlertResolved {
		t.Fatalf("计数器重置应恢复（负增量按 0），得到 %s", a.Status)
	}
}

// TestAlertZeroAvailableBytesLtTrigger 验证 available_bytes=0（最严重状态）lt 阈值触发。
func TestAlertZeroAvailableBytesLtTrigger(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricMemory, MetricField: "available_bytes", Comparator: "lt", ThresholdValue: 100, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	// availableBytes=0 被默认 Marshal 省略。
	m := &nodev1.MemoryUsage{TotalBytes: 1000, UsedBytes: 1000, AvailableBytes: 0}
	f.insertSample(t, f.node, store.MetricMemory, marshalOmitted(t, m), time.Now())
	_ = f.alerts.EvaluateNode(ctx, f.node)
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	if len(alerts) != 1 || alerts[0].Status != store.AlertFiring || alerts[0].Value != 0 {
		t.Fatalf("available_bytes=0 应触发 lt 告警（值 0），得到 %+v", alerts)
	}
}

// TestNodeMetricsZeroUsedOverlay 验证零值采样覆盖目录（池 used=0 / GPU 显存 used=0）。
func TestNodeMetricsZeroUsedOverlay(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	pool := f.mustPool(t, 1000, 200) // 目录 used=200
	pm := &nodev1.StoragePoolUsage{PoolId: pool.String(), Name: "p", Driver: "zfs", UsedBytes: 0, TotalBytes: 1000}
	f.insertSample(t, f.node, store.MetricStoragePool, marshalOmitted(t, pm), now)
	gpu := f.mustGPU(t)
	gm := &nodev1.GPUUsage{GpuId: gpu.String(), Index: 0, MemoryUsedBytes: 0, MemoryTotalBytes: 1000}
	f.insertSample(t, f.node, store.MetricGPU, marshalOmitted(t, gm), now)

	view, err := f.metric.NodeMetrics(ctx, f.node)
	if err != nil {
		t.Fatalf("NodeMetrics: %v", err)
	}
	if len(view.StoragePools) != 1 {
		t.Fatalf("应 1 个池，得到 %d", len(view.StoragePools))
	}
	pv := view.StoragePools[0]
	if pv.UsedBytes == nil || *pv.UsedBytes != 0 || pv.UsedPercent == nil || *pv.UsedPercent != 0 {
		t.Fatalf("零值采样应覆盖目录 used=0/0%%，得到 %+v", pv)
	}
	if len(view.GPUs) != 1 {
		t.Fatalf("应 1 个 GPU，得到 %d", len(view.GPUs))
	}
	gv := view.GPUs[0]
	if gv.MemoryUsedBytes == nil || *gv.MemoryUsedBytes != 0 || gv.MemoryUsedPercent == nil || *gv.MemoryUsedPercent != 0 {
		t.Fatalf("零值采样应覆盖目录显存 used=0/0%%，得到 %+v", gv)
	}
}

// TestAlertUnmatchedGPUNoCrossRecover 验证目录未匹配 GPU（非平台 UUID 标识）
// 不共用 NULL 资源条件互相恢复（复查 M3）：无法定位资源的采样跳过评估。
func TestAlertUnmatchedGPUNoCrossRecover(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricGPU, MetricField: "memory_used_percent", Comparator: "gt", ThresholdValue: 90, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	now := time.Now()
	hot := &nodev1.GPUUsage{GpuId: "GPU-hot", Index: 0, MemoryUsedBytes: 950, MemoryTotalBytes: 1000}
	cold := &nodev1.GPUUsage{GpuId: "GPU-cold", Index: 1, MemoryUsedBytes: 100, MemoryTotalBytes: 1000}
	f.insertSample(t, f.node, store.MetricGPU, marshalOmitted(t, hot), now)
	f.insertSample(t, f.node, store.MetricGPU, marshalOmitted(t, cold), now)
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if n := countTable(t, f.st, "alerts", "node_id=$1", f.node); n != 0 {
		t.Fatalf("未匹配 GPU 无法定位资源应跳过，不产生告警（更不得互相恢复），得到 %d 条", n)
	}
}

// TestAlertUnmatchedPoolSkipped 验证目录未匹配池（poolId 缺失，NULL 分组）跳过评估。
func TestAlertUnmatchedPoolSkipped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricStoragePool, MetricField: "used_percent", Comparator: "gte", ThresholdValue: 80, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	now := time.Now()
	cold := &nodev1.StoragePoolUsage{Name: "pool-cold", Driver: "zfs", UsedBytes: 100, TotalBytes: 1000}
	hot := &nodev1.StoragePoolUsage{Name: "pool-hot", Driver: "zfs", UsedBytes: 900, TotalBytes: 1000}
	f.insertSample(t, f.node, store.MetricStoragePool, marshalOmitted(t, cold), now)
	f.insertSample(t, f.node, store.MetricStoragePool, marshalOmitted(t, hot), now.Add(10*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if n := countTable(t, f.st, "alerts", "node_id=$1", f.node); n != 0 {
		t.Fatalf("未匹配池无法定位资源应跳过，不产生 NULL 条件告警，得到 %d 条", n)
	}
}
