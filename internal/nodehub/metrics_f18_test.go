package nodehub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/store"
)

// F18-fix 指标上报扩展测试：实例观测落库（observed_state/observed_at，
// 确认事务内）、资源级采样平台 UUID 解析、非法观测 fail-closed。

// seedObservedInstance 布置节点/用户/Project/实例（raw SQL，沿用既有测试模式）。
func seedObservedInstance(t *testing.T, f *fixture, nodeID uuid.UUID, lifecycle string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var user, project uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ('https://id.example.test', $1, $2) RETURNING id`,
		uuid.NewString(), "u-"+uuid.NewString()[:8]).Scan(&user); err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		nodeID, user, "p-"+uuid.NewString()[:12]).Scan(&project); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	var inst uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, '{}'::jsonb, $4) RETURNING id`,
		project, nodeID, "inst-"+uuid.NewString()[:8], lifecycle).Scan(&inst); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return inst
}

func TestReportMetricsInstanceObservations(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	ctx := context.Background()

	instID := seedObservedInstance(t, f, nodeID, "running")
	deletedID := seedObservedInstance(t, f, nodeID, "deleted")
	otherNode := f.mustNode(t)
	otherInstID := seedObservedInstance(t, f, otherNode, "running")
	unknownID := uuid.New()

	observedAt := time.Now().UTC().Truncate(time.Microsecond)
	report := &nodev1.MetricsReport{
		NodeId:    nodeID.String(),
		SampledAt: timestamppb.Now(),
		Memory:    &nodev1.MemoryUsage{TotalBytes: 16 << 30, UsedBytes: 8 << 30, AvailableBytes: 8 << 30},
		InstanceObservations: []*nodev1.InstanceObservation{
			{
				InstanceId: instID.String(), Project: "fornax-u-a", Name: "inst-1",
				Status: "Running", StatusCode: 103,
				Usage:          &nodev1.InstanceUsage{CpuUsageNs: 5000000000, MemoryUsageBytes: 1 << 20, MemoryTotalBytes: 2 << 20},
				DiskUsageBytes: map[string]int64{"root": 1024, "home": 2048},
				ObservedAt:     timestamppb.New(observedAt),
			},
			{InstanceId: deletedID.String(), Status: "Running", StatusCode: 103},
			{InstanceId: otherInstID.String(), Status: "Running", StatusCode: 103},
			{InstanceId: unknownID.String(), Status: "Running", StatusCode: 103},
		},
	}
	ack, err := client.ReportMetrics(ctx, report)
	if err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	if ack.GetSamplesRecorded() != 1 {
		t.Fatalf("节点级采样应 1 条（实例观测不计采样条数）: %d", ack.GetSamplesRecorded())
	}

	// 本节点未删除实例：observed_state/observed_at 更新（与采样同事务）。
	rec, err := f.st.InstanceRecordByID(ctx, instID)
	if err != nil {
		t.Fatalf("读取实例: %v", err)
	}
	if rec.ObservedAt == nil || !rec.ObservedAt.Equal(observedAt) {
		t.Fatalf("observed_at 应取观测时刻: %+v", rec.ObservedAt)
	}
	var state struct {
		InstanceID string `json:"instanceId"`
		Status     string `json:"status"`
		StatusCode int    `json:"statusCode"`
		Usage      struct {
			CPUUsageNs       string `json:"cpuUsageNs"`
			MemoryUsageBytes string `json:"memoryUsageBytes"`
			MemoryTotalBytes string `json:"memoryTotalBytes"`
		} `json:"usage"`
		DiskUsageBytes map[string]string `json:"diskUsageBytes"`
	}
	if err := json.Unmarshal(rec.ObservedState, &state); err != nil {
		t.Fatalf("解析 observed_state: %v（%s）", err, rec.ObservedState)
	}
	if state.InstanceID != instID.String() || state.Status != "Running" || state.StatusCode != 103 {
		t.Fatalf("observed_state 状态错误: %s", rec.ObservedState)
	}
	if state.Usage.CPUUsageNs != "5000000000" || state.Usage.MemoryUsageBytes != "1048576" {
		t.Fatalf("observed_state 用量错误（protojson int64 字符串）: %s", rec.ObservedState)
	}
	if state.DiskUsageBytes["root"] != "1024" || state.DiskUsageBytes["home"] != "2048" {
		t.Fatalf("observed_state 磁盘使用错误: %s", rec.ObservedState)
	}

	// 已删除/他节点/未知实例：不更新、不创建。
	for _, id := range []uuid.UUID{deletedID, otherInstID} {
		r, err := f.st.InstanceRecordByID(ctx, id)
		if err != nil {
			t.Fatalf("读取实例: %v", err)
		}
		if r.ObservedState != nil || r.ObservedAt != nil {
			t.Fatalf("已删除/他节点实例不应更新观测: %+v", r)
		}
	}
	if n := countTable(t, f.st, "instances", "id=$1", unknownID); n != 0 {
		t.Fatalf("未知实例不应创建登记行: %d", n)
	}
	// 采样同事务入库。
	if n := countTable(t, f.st, "metrics_samples", "node_id=$1 AND metric_type='memory'", nodeID); n != 1 {
		t.Fatalf("采样应入库: %d", n)
	}

	// 停机实例观测：usage 缺省（不伪造），observed_state 仍更新。
	stopReport := &nodev1.MetricsReport{
		NodeId: nodeID.String(),
		InstanceObservations: []*nodev1.InstanceObservation{
			{InstanceId: instID.String(), Status: "Stopped", StatusCode: 102, DiskUsageBytes: map[string]int64{"root": 512}},
		},
	}
	if _, err := client.ReportMetrics(ctx, stopReport); err != nil {
		t.Fatalf("ReportMetrics 停机观测: %v", err)
	}
	rec, _ = f.st.InstanceRecordByID(ctx, instID)
	var stopState map[string]any
	if err := json.Unmarshal(rec.ObservedState, &stopState); err != nil {
		t.Fatalf("解析 observed_state: %v", err)
	}
	if stopState["status"] != "Stopped" {
		t.Fatalf("停机状态错误: %s", rec.ObservedState)
	}
	if _, ok := stopState["usage"]; ok {
		t.Fatalf("停机实例不应携带 usage: %s", rec.ObservedState)
	}
	// observed_at 缺省取上报采样时刻。
	if rec.ObservedAt == nil {
		t.Fatal("observed_at 应取采样时刻兜底")
	}
}

func TestReportMetricsInvalidObservationRejected(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	report := &nodev1.MetricsReport{
		NodeId: nodeID.String(),
		Memory: &nodev1.MemoryUsage{TotalBytes: 1, UsedBytes: 1, AvailableBytes: 0},
		InstanceObservations: []*nodev1.InstanceObservation{
			{InstanceId: "not-a-uuid", Status: "Running"},
		},
	}
	if _, err := client.ReportMetrics(context.Background(), report); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("非法 instance_id 应 InvalidArgument: %v", err)
	}
	// 整批拒绝：采样也不落库（确认事务前校验）。
	if n := countTable(t, f.st, "metrics_samples", ""); n != 0 {
		t.Fatalf("拒绝的上报不应落库: %d", n)
	}
}

func TestReportMetricsResourceIDResolution(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	ctx := context.Background()

	// 节点目录登记（对账发现路径）。
	if err := f.st.UpsertDiscoveredPools(ctx, nodeID, []store.DiscoveredPool{
		{Name: "pool1", Driver: "zfs", TotalBytes: 500, UsedBytes: 100, AvailableBytes: 400},
	}); err != nil {
		t.Fatalf("登记池: %v", err)
	}
	if err := f.st.UpsertDiscoveredGPUs(ctx, nodeID, []store.DiscoveredGPU{
		{DeviceID: "GPU-dev-1", PCIAddress: "0000:01:00.0", Driver: "nvidia", Nvidia: true},
	}); err != nil {
		t.Fatalf("登记 GPU: %v", err)
	}
	pools, _ := f.st.ListPoolsByNode(ctx, nodeID)
	gpus, _ := f.st.ListGPUsByNode(ctx, nodeID)
	poolID, gpuID := pools[0].ID, gpus[0].ID

	// 节点侧以池名/设备稳定标识报告（pool_id 空、gpu_id 设备标识）。
	report := &nodev1.MetricsReport{
		NodeId: nodeID.String(),
		StoragePools: []*nodev1.StoragePoolUsage{
			{Name: "pool1", Driver: "zfs", UsedBytes: 100, TotalBytes: 500},
			{Name: "pool-unknown", Driver: "dir", UsedBytes: 1, TotalBytes: 2},
		},
		Gpus: []*nodev1.GPUUsage{
			{GpuId: "GPU-dev-1", Index: 0, MemoryUsedBytes: 1 << 30, MemoryTotalBytes: 8 << 30},
			{GpuId: "GPU-dev-unknown", Index: 1, MemoryUsedBytes: 0, MemoryTotalBytes: 0},
		},
	}
	ack, err := client.ReportMetrics(ctx, report)
	if err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	if ack.GetSamplesRecorded() != 4 {
		t.Fatalf("应 4 条资源采样: %d", ack.GetSamplesRecorded())
	}

	// 目录匹配 → payload 平台 UUID（面板按 UUID 关联）。
	rows, err := f.st.LatestResourceMetrics(ctx, nodeID, store.MetricStoragePool, "poolId")
	if err != nil {
		t.Fatalf("读取池采样: %v", err)
	}
	var matched bool
	for _, m := range rows {
		var p struct {
			PoolID string `json:"poolId"`
			Name   string `json:"name"`
		}
		_ = json.Unmarshal(m.Payload, &p)
		if p.Name == "pool1" {
			matched = true
			if p.PoolID != poolID.String() {
				t.Fatalf("池采样应解析为平台 UUID: %s", m.Payload)
			}
		}
	}
	if !matched {
		t.Fatalf("未找到 pool1 采样: %+v", rows)
	}
	gpuRows, err := f.st.LatestResourceMetrics(ctx, nodeID, store.MetricGPU, "gpuId")
	if err != nil {
		t.Fatalf("读取 GPU 采样: %v", err)
	}
	var gpuMatched bool
	for _, m := range gpuRows {
		var g struct {
			GpuID string `json:"gpuId"`
		}
		_ = json.Unmarshal(m.Payload, &g)
		if g.GpuID == gpuID.String() {
			gpuMatched = true
		}
	}
	if !gpuMatched {
		t.Fatalf("GPU 采样应解析为平台 UUID: %+v", gpuRows)
	}

	// 已是平台 UUID 的标识保留（兼容直接平台标识上报）。
	direct := uuid.NewString()
	directReport := &nodev1.MetricsReport{
		NodeId:       nodeID.String(),
		StoragePools: []*nodev1.StoragePoolUsage{{PoolId: direct, Name: "pool1", UsedBytes: 1, TotalBytes: 2}},
	}
	if _, err := client.ReportMetrics(ctx, directReport); err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	var payload json.RawMessage
	if err := f.st.Pool().QueryRow(ctx, `
		SELECT payload FROM metrics_samples WHERE node_id=$1 AND metric_type='storage_pool'
		ORDER BY sampled_at DESC, id DESC LIMIT 1`, nodeID).Scan(&payload); err != nil {
		t.Fatalf("读取采样: %v", err)
	}
	var p struct {
		PoolID string `json:"poolId"`
	}
	_ = json.Unmarshal(payload, &p)
	if p.PoolID != direct {
		t.Fatalf("合法平台 UUID 应保留: %s", payload)
	}
}
