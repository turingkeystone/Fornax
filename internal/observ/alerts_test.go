package observ

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/store"
)

// psiPayload 经真实 protojson.Marshal 路径构造 PSI 采样载荷（默认零值省略形态，
// 覆盖历史入库口径；复查 B1 假覆盖修复——不再手写显式零值）。avg 为 double
// 数字、totalUs 为 uint64 字符串均由 Marshal 按 protojson 口径输出。
func psiPayload(someAvg10 float64) string {
	b, err := protojson.Marshal(&nodev1.Pressure{
		Some: &nodev1.PressureStall{Avg10: someAvg10},
		Full: &nodev1.PressureStall{},
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (f *fixture) configureCPUPressure(t *testing.T, nodeID *uuid.UUID, comparator string, value float64) *store.AlertThreshold {
	t.Helper()
	th, err := f.alerts.ConfigureThreshold(context.Background(), store.AlertThresholdParams{
		NodeID: nodeID, MetricType: store.MetricCPUPressure, MetricField: "some_avg10",
		Comparator: comparator, ThresholdValue: value, Enabled: true, CreatedBy: &f.admin,
	})
	if err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	return th
}

// TestAlertTriggerRecoverAck 验证告警状态机：触发→恢复→再触发→确认（设计 §10.1）。
func TestAlertTriggerRecoverAck(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.configureCPUPressure(t, nil, "gte", 80)
	now := time.Now()

	// 触发：avg10=85 ≥ 80。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(85), now)
	if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
		t.Fatalf("评估: %v", err)
	}
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	if len(alerts) != 1 || alerts[0].Status != store.AlertFiring {
		t.Fatalf("应触发一条 firing 告警，得到 %+v", alerts)
	}
	firstID := alerts[0].ID
	if alerts[0].Value != 85 || alerts[0].ThresholdValue != 80 {
		t.Fatalf("告警值/阈值不符: %+v", alerts[0])
	}

	// 恢复：avg10=50 < 80 → resolved（自动）。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(50), now.Add(10*time.Second))
	if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
		t.Fatalf("评估: %v", err)
	}
	a, _ := f.st.AlertByID(ctx, firstID)
	if a.Status != store.AlertResolved || a.ResolvedAt == nil {
		t.Fatalf("条件清除应自动恢复，得到 %+v", a)
	}

	// 再触发：avg10=90 → 新建 firing 行（保留历史）。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(90), now.Add(20*time.Second))
	if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
		t.Fatalf("评估: %v", err)
	}
	alerts, _ = f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	if len(alerts) != 2 {
		t.Fatalf("恢复后再触发应新建行（共 2 条），得到 %d", len(alerts))
	}
	var active *store.Alert
	for i := range alerts {
		if alerts[i].Status == store.AlertFiring {
			active = &alerts[i]
		}
	}
	if active == nil || active.ID == firstID {
		t.Fatalf("应有新的 firing 告警: %+v", alerts)
	}

	// 确认：firing → acknowledged。
	acked, err := f.alerts.AckAlert(ctx, f.admin, active.ID)
	if err != nil {
		t.Fatalf("确认: %v", err)
	}
	if acked.Status != store.AlertAcknowledged || acked.AcknowledgedAt == nil || acked.AcknowledgedBy == nil {
		t.Fatalf("确认状态不符: %+v", acked)
	}
	// 确认后条件仍满足 → 保持 acknowledged（不重置）。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(95), now.Add(30*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	acked2, _ := f.st.AlertByID(ctx, active.ID)
	if acked2.Status != store.AlertAcknowledged {
		t.Fatalf("条件持续应保持 acknowledged，得到 %s", acked2.Status)
	}
	// 条件清除 → acknowledged 也自动恢复。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(10), now.Add(40*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	acked3, _ := f.st.AlertByID(ctx, active.ID)
	if acked3.Status != store.AlertResolved {
		t.Fatalf("acknowledged 条件清除应恢复，得到 %s", acked3.Status)
	}
}

// TestAlertNodeOverride 验证节点级阈值覆盖同字段全局阈值。
func TestAlertNodeOverride(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.configureCPUPressure(t, nil, "gte", 80)     // 全局 80
	f.configureCPUPressure(t, &f.node, "gte", 90) // 节点级 90（覆盖）
	now := time.Now()

	// 85：全局会触发，但节点级 90 覆盖 → 不触发。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(85), now)
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if n := countTable(t, f.st, "alerts", "node_id=$1", f.node); n != 0 {
		t.Fatalf("节点级阈值覆盖后 85<90 不应触发，得到 %d 条", n)
	}
	// 95 ≥ 90 → 触发。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(95), now.Add(10*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if n := countTable(t, f.st, "alerts", "node_id=$1 AND status='firing'", f.node); n != 1 {
		t.Fatalf("95≥90 应触发一条，得到 %d", n)
	}
}

// TestAlertDisabledThreshold 验证停用阈值不评估。
func TestAlertDisabledThreshold(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	th := f.configureCPUPressure(t, nil, "gte", 80)
	if _, err := f.st.UpsertAlertThreshold(ctx, store.AlertThresholdParams{
		NodeID: nil, MetricType: th.MetricType, MetricField: th.MetricField,
		Comparator: "gte", ThresholdValue: 80, Enabled: false,
	}); err != nil {
		t.Fatalf("停用阈值: %v", err)
	}
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(99), time.Now())
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if n := countTable(t, f.st, "alerts", ""); n != 0 {
		t.Fatalf("停用阈值不应触发告警，得到 %d", n)
	}
}

// TestAlertPerResourcePool 验证存储池逐资源告警（resource_id 区分）。
func TestAlertPerResourcePool(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricStoragePool, MetricField: "used_percent", Comparator: "gte", ThresholdValue: 80, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	hotPool := f.mustPool(t, 1000, 850)  // 85%
	coldPool := f.mustPool(t, 1000, 500) // 50%
	now := time.Now()
	f.insertSample(t, f.node, store.MetricStoragePool,
		fmt.Sprintf(`{"poolId":%q,"name":"hot","driver":"zfs","usedBytes":"850","totalBytes":"1000"}`, hotPool), now)
	f.insertSample(t, f.node, store.MetricStoragePool,
		fmt.Sprintf(`{"poolId":%q,"name":"cold","driver":"zfs","usedBytes":"500","totalBytes":"1000"}`, coldPool), now)
	if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
		t.Fatalf("评估: %v", err)
	}
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	if len(alerts) != 1 {
		t.Fatalf("仅高温池应触发一条告警，得到 %d", len(alerts))
	}
	if alerts[0].ResourceID == nil || *alerts[0].ResourceID != hotPool {
		t.Fatalf("告警应关联高温池 %s，得到 %+v", hotPool, alerts[0].ResourceID)
	}
	if alerts[0].Value != 85 {
		t.Fatalf("使用率应为 85，得到 %g", alerts[0].Value)
	}
}

// TestAlertGPUResource 验证 GPU 显存逐资源告警。
func TestAlertGPUResource(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricGPU, MetricField: "memory_used_percent", Comparator: "gt", ThresholdValue: 90, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	gpu := f.mustGPU(t)
	f.insertSample(t, f.node, store.MetricGPU,
		fmt.Sprintf(`{"gpuId":%q,"index":0,"memoryUsedBytes":"950","memoryTotalBytes":"1000"}`, gpu), time.Now())
	_ = f.alerts.EvaluateNode(ctx, f.node)
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node, MetricType: store.MetricGPU})
	if len(alerts) != 1 || alerts[0].ResourceID == nil || *alerts[0].ResourceID != gpu {
		t.Fatalf("GPU 显存 95%%>90%% 应触发并关联 GPU，得到 %+v", alerts)
	}
}

// TestAlertOOMDelta 验证 OOM 按 kill_count 增量评估（新增触发、无新增恢复）。
func TestAlertOOMDelta(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricOOM, MetricField: "kill_count", Comparator: "gt", ThresholdValue: 0, Enabled: true,
	}); err != nil {
		t.Fatalf("配置阈值: %v", err)
	}
	now := time.Now()
	// 首次采样 killCount=5（历史累计），增量 0 → 不触发。
	f.insertSample(t, f.node, store.MetricOOM, `{"killCount":"5"}`, now)
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if n := countTable(t, f.st, "alerts", ""); n != 0 {
		t.Fatalf("首次采样无增量不应触发，得到 %d", n)
	}
	// 新增击杀 killCount=8（增量 3）→ 触发。
	f.insertSample(t, f.node, store.MetricOOM, `{"killCount":"8"}`, now.Add(10*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	if len(alerts) != 1 || alerts[0].Status != store.AlertFiring || alerts[0].Value != 3 {
		t.Fatalf("新增击杀应触发 firing（增量 3），得到 %+v", alerts)
	}
	// 无新增 killCount=8（增量 0）→ 恢复。
	f.insertSample(t, f.node, store.MetricOOM, `{"killCount":"8"}`, now.Add(20*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	a, _ := f.st.AlertByID(ctx, alerts[0].ID)
	if a.Status != store.AlertResolved {
		t.Fatalf("无新增击杀应恢复，得到 %s", a.Status)
	}
}

// TestAlertAckResolvedInvalidTransition 验证已恢复告警确认返回 ErrInvalidTransition。
func TestAlertAckResolvedInvalidTransition(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.configureCPUPressure(t, nil, "gte", 80)
	now := time.Now()
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(85), now)
	_ = f.alerts.EvaluateNode(ctx, f.node)
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(10), now.Add(10*time.Second))
	_ = f.alerts.EvaluateNode(ctx, f.node)
	if _, err := f.alerts.AckAlert(ctx, f.admin, alerts[0].ID); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("已恢复告警确认应 ErrInvalidTransition，得到 %v", err)
	}
}

// TestAlertManualResolve 验证管理员处置附备注。
func TestAlertManualResolve(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.configureCPUPressure(t, nil, "gte", 80)
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(85), time.Now())
	_ = f.alerts.EvaluateNode(ctx, f.node)
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	a, err := f.alerts.ResolveAlert(ctx, f.admin, alerts[0].ID, "已迁移负载")
	if err != nil {
		t.Fatalf("处置: %v", err)
	}
	if a.Status != store.AlertResolved || a.ResolutionNote == nil || *a.ResolutionNote != "已迁移负载" {
		t.Fatalf("处置备注不符: %+v", a)
	}
}

// TestValidateThreshold 验证阈值参数校验（非法类型/字段/比较器/节点）。
func TestValidateThreshold(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cases := []store.AlertThresholdParams{
		{MetricType: "bogus", MetricField: "x", Comparator: "gte", ThresholdValue: 1, Enabled: true},
		{MetricType: store.MetricCPUPressure, MetricField: "bogus", Comparator: "gte", ThresholdValue: 1, Enabled: true},
		{MetricType: store.MetricCPUPressure, MetricField: "some_avg10", Comparator: "eq", ThresholdValue: 1, Enabled: true},
	}
	for _, c := range cases {
		if _, err := f.alerts.ConfigureThreshold(ctx, c); err == nil {
			t.Fatalf("非法阈值参数应拒绝: %+v", c)
		}
	}
	// 节点不存在。
	missing := uuid.New()
	if _, err := f.alerts.ConfigureThreshold(ctx, store.AlertThresholdParams{
		NodeID: &missing, MetricType: store.MetricCPUPressure, MetricField: "some_avg10", Comparator: "gte", ThresholdValue: 1, Enabled: true,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在节点应 ErrNotFound，得到 %v", err)
	}
}

// TestCompare 验证比较器判定。
func TestCompare(t *testing.T) {
	cases := []struct {
		value      float64
		comparator string
		threshold  float64
		want       bool
	}{
		{85, "gte", 80, true}, {80, "gte", 80, true}, {79, "gte", 80, false},
		{85, "gt", 80, true}, {80, "gt", 80, false},
		{50, "lt", 80, true}, {80, "lt", 80, false},
		{80, "lte", 80, true}, {81, "lte", 80, false},
		{85, "bogus", 80, false},
	}
	for _, c := range cases {
		if got := compare(c.value, c.comparator, c.threshold); got != c.want {
			t.Errorf("compare(%g,%s,%g)=%v，期望 %v", c.value, c.comparator, c.threshold, got, c.want)
		}
	}
}

// TestExtractField 验证字段提取（PSI 嵌套、百分比计算、uint64 字符串）。
func TestExtractField(t *testing.T) {
	psi, _ := parsePayload([]byte(psiPayload(85)))
	if v, ok := extractField(store.MetricCPUPressure, "some_avg10", psi); !ok || v != 85 {
		t.Fatalf("PSI some_avg10 提取失败: %g %v", v, ok)
	}
	mem, _ := parsePayload([]byte(`{"totalBytes":"1000","usedBytes":"850","availableBytes":"150"}`))
	if v, ok := extractField(store.MetricMemory, "used_percent", mem); !ok || v != 85 {
		t.Fatalf("内存使用率应为 85: %g %v", v, ok)
	}
	if v, ok := extractField(store.MetricMemory, "used_bytes", mem); !ok || v != 850 {
		t.Fatalf("内存 used_bytes 应为 850: %g %v", v, ok)
	}
	// total 为 0 时百分比不可计算。
	zero, _ := parsePayload([]byte(`{"totalBytes":"0","usedBytes":"0"}`))
	if _, ok := extractField(store.MetricMemory, "used_percent", zero); ok {
		t.Fatal("total=0 百分比应不可计算")
	}
}
