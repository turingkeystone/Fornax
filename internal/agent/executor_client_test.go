package agent

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// F12 Agent 真实本机 Executor 客户端测试：Unix Socket gRPC fake Executor
// 服务端（不依赖真实 Incus）；路由/健康/库存映射与 fail-closed。

// fakeExecutorServer 为 Executor 本机 gRPC fake（记录 Execute 请求）。
type fakeExecutorServer struct {
	executorv1.UnimplementedExecutorServer
	mu          sync.Mutex
	requests    []*executorv1.ExecuteRequest
	resp        *executorv1.ExecuteResponse
	healthy     bool
	summary     []byte
	metricsResp *executorv1.MetricsResponse // nil → UNIMPLEMENTED（占位行为）
	metricsErr  error
}

func (f *fakeExecutorServer) Metrics(context.Context, *executorv1.MetricsRequest) (*executorv1.MetricsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.metricsErr != nil {
		return nil, f.metricsErr
	}
	if f.metricsResp == nil {
		return nil, status.Error(codes.Unimplemented, "executor: 监控采样尚未接入")
	}
	return f.metricsResp, nil
}

func (f *fakeExecutorServer) Execute(_ context.Context, req *executorv1.ExecuteRequest) (*executorv1.ExecuteResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	if f.resp != nil {
		return f.resp, nil
	}
	return &executorv1.ExecuteResponse{
		Status: executorv1.ExecuteStatus_EXECUTE_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{"ok":true}`),
	}, nil
}

func (f *fakeExecutorServer) Health(context.Context, *executorv1.HealthRequest) (*executorv1.HealthResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &executorv1.HealthResponse{Healthy: f.healthy, IncusVersion: "7.0.2"}, nil
}

func (f *fakeExecutorServer) Inventory(context.Context, *executorv1.InventoryRequest) (*executorv1.InventoryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &executorv1.InventoryResponse{Summary: f.summary}, nil
}

func (f *fakeExecutorServer) snapshotRequests() []*executorv1.ExecuteRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*executorv1.ExecuteRequest(nil), f.requests...)
}

// startFakeExecutor 在 Unix Socket 上启动 fake Executor gRPC 服务端。
func startFakeExecutor(t *testing.T, f *fakeExecutorServer) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "executor.sock")
	lis, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("监听 unix socket: %v", err)
	}
	gs := grpc.NewServer()
	executorv1.RegisterExecutorServer(gs, f)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() { gs.Stop() })
	return socket
}

// TestUnixExecutorClientMapping Execute 状态映射与错误透传。
func TestUnixExecutorClientMapping(t *testing.T) {
	f := &fakeExecutorServer{healthy: true, summary: []byte(`{"instances":[]}`)}
	socket := startFakeExecutor(t, f)
	c, err := newUnixExecutorClient(socket)
	if err != nil {
		t.Fatalf("newUnixExecutorClient: %v", err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	task := &Task{JobID: uuid.NewString(), Kind: "instance_create", Params: []byte(`{}`), ConfigVersion: 1}
	res, err := c.Execute(ctx, task)
	if err != nil || res.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED || !res.Submitted {
		t.Fatalf("Execute 映射错误: %+v %v", res, err)
	}
	reqs := f.snapshotRequests()
	if len(reqs) != 1 || reqs[0].GetKind() != "instance_create" || reqs[0].GetConfigVersion() != 1 {
		t.Fatalf("Execute 请求透传错误: %+v", reqs)
	}

	// FAILED / RUNNING 映射。
	f.mu.Lock()
	f.resp = &executorv1.ExecuteResponse{Status: executorv1.ExecuteStatus_EXECUTE_STATUS_FAILED, Error: "boom", Submitted: true}
	f.mu.Unlock()
	res, err = c.Execute(ctx, task)
	if err != nil || res.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED || res.Error != "boom" {
		t.Fatalf("FAILED 映射错误: %+v %v", res, err)
	}
	f.mu.Lock()
	f.resp = &executorv1.ExecuteResponse{Status: executorv1.ExecuteStatus_EXECUTE_STATUS_RUNNING, Submitted: true}
	f.mu.Unlock()
	res, err = c.Execute(ctx, task)
	if err != nil || res.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING {
		t.Fatalf("RUNNING 映射错误: %+v %v", res, err)
	}

	// Health / Inventory。
	h := c.Health(ctx)
	if !h.Healthy {
		t.Fatalf("Health 应健康: %+v", h)
	}
	inv, err := c.Inventory(ctx)
	if err != nil || string(inv) != `{"instances":[]}` {
		t.Fatalf("Inventory 映射错误: %s %v", inv, err)
	}
	// Metrics 未接入（fake 缺省）UNIMPLEMENTED 透传。
	if _, err := c.Metrics(ctx); status.Code(err) != codes.Unimplemented {
		t.Fatalf("Metrics 占位应 Unimplemented: %v", err)
	}
}

// TestUnixExecutorClientMetricsMapping F18-fix：Metrics 采样字段一一透传
// （节点级 + 实例观测 + 降级标注 + 采样时刻）。
func TestUnixExecutorClientMetricsMapping(t *testing.T) {
	f := &fakeExecutorServer{healthy: true}
	socket := startFakeExecutor(t, f)
	c, err := newUnixExecutorClient(socket)
	if err != nil {
		t.Fatalf("newUnixExecutorClient: %v", err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sampledAt := timestamppb.Now()
	f.mu.Lock()
	f.metricsResp = &executorv1.MetricsResponse{
		SampledAt:      sampledAt,
		CpuPressure:    &nodev1.Pressure{Some: &nodev1.PressureStall{Avg10: 1.5, TotalUs: 100}},
		MemoryPressure: &nodev1.Pressure{Some: &nodev1.PressureStall{Avg10: 0.1}},
		IoPressure:     &nodev1.Pressure{Some: &nodev1.PressureStall{Avg10: 2}},
		Memory:         &nodev1.MemoryUsage{TotalBytes: 16 << 30, UsedBytes: 8 << 30, AvailableBytes: 8 << 30},
		Oom:            &nodev1.OOMStats{KillCount: 3},
		StoragePools:   []*nodev1.StoragePoolUsage{{Name: "pool1", Driver: "zfs", UsedBytes: 100, TotalBytes: 500}},
		Gpus:           []*nodev1.GPUUsage{{GpuId: "GPU-dev", Index: 0, MemoryUsedBytes: 1 << 30, MemoryTotalBytes: 8 << 30}},
		InstanceObservations: []*nodev1.InstanceObservation{{
			InstanceId: uuid.NewString(), Project: "fornax-u-a", Name: "inst-1",
			Status: "Running", StatusCode: 103,
			Usage:          &nodev1.InstanceUsage{CpuUsageNs: 5000, MemoryUsageBytes: 1024, MemoryTotalBytes: 2048},
			DiskUsageBytes: map[string]int64{"root": 4096},
			ObservedAt:     sampledAt,
		}},
		DegradedSources: []string{"gpu: nvidia-smi 不可用"},
	}
	f.mu.Unlock()

	report, err := c.Metrics(ctx)
	if err != nil {
		t.Fatalf("Metrics: %v", err)
	}
	if report.GetSampledAt().AsTime() != sampledAt.AsTime() {
		t.Fatalf("采样时刻应透传: %+v", report.SampledAt)
	}
	if report.GetCpuPressure().GetSome().GetAvg10() != 1.5 || report.GetMemory().GetTotalBytes() != 16<<30 || report.GetOom().GetKillCount() != 3 {
		t.Fatalf("节点级采样透传错误: %+v", report)
	}
	if len(report.GetStoragePools()) != 1 || report.GetStoragePools()[0].GetName() != "pool1" {
		t.Fatalf("池采样透传错误: %+v", report.StoragePools)
	}
	if len(report.GetGpus()) != 1 || report.GetGpus()[0].GetGpuId() != "GPU-dev" {
		t.Fatalf("GPU 采样透传错误: %+v", report.Gpus)
	}
	if len(report.GetInstanceObservations()) != 1 {
		t.Fatalf("实例观测透传错误: %+v", report.InstanceObservations)
	}
	obs := report.GetInstanceObservations()[0]
	if obs.GetStatus() != "Running" || obs.GetUsage().GetCpuUsageNs() != 5000 || obs.GetDiskUsageBytes()["root"] != 4096 {
		t.Fatalf("实例观测内容错误: %+v", obs)
	}
	if len(report.GetDegradedSources()) != 1 || report.GetDegradedSources()[0] != "gpu: nvidia-smi 不可用" {
		t.Fatalf("降级标注透传错误: %+v", report.DegradedSources)
	}

	// 错误透传 fail-closed。
	f.mu.Lock()
	f.metricsErr = status.Error(codes.Unavailable, "incus 不可达")
	f.mu.Unlock()
	if _, err := c.Metrics(ctx); status.Code(err) != codes.Unavailable {
		t.Fatalf("Metrics 错误应透传: %v", err)
	}
}

// TestExecutorUnreachableFailClosed socket 不可达 → 健康不健康、执行/
// 库存报错（fail-closed，F09 写入接受判定依据）。
func TestExecutorUnreachableFailClosed(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "absent.sock")
	c, err := newUnixExecutorClient(socket)
	if err != nil {
		t.Fatalf("newUnixExecutorClient: %v", err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if h := c.Health(ctx); h.Healthy {
		t.Fatal("不可达应不健康")
	}
	if _, err := c.Execute(ctx, &Task{JobID: uuid.NewString(), Kind: "instance_create"}); err == nil {
		t.Fatal("不可达 Execute 应报错")
	}
	if _, err := c.Inventory(ctx); err == nil {
		t.Fatal("不可达 Inventory 应报错")
	}
}

// TestAgentRoutesInstanceTasksToExecutor Agent 经真实本机客户端路由
// instance_* 任务到 Executor Execute RPC（替换 F10 占位）；幂等沿用 F10。
func TestAgentRoutesInstanceTasksToExecutor(t *testing.T) {
	f := &fakeExecutorServer{healthy: true}
	socket := startFakeExecutor(t, f)
	fix := newAgentFixture(t, func(cfg *Config) {
		cfg.Executor = nil // 缺省真实客户端（ExecutorSocket 注入）
		cfg.ExecutorSocket = socket
		cfg.HeartbeatInterval = 30 * time.Millisecond
	})
	fix.run(t)
	fix.waitConnected(t)

	jobID := uuid.NewString()
	params := `{"instance_id":"` + uuid.NewString() + `","project":"fornax-u-a","name":"inst-1"}`
	if err := fix.fc.send(dispatchMsg(jobID, "instance_create", params)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return len(f.snapshotRequests()) == 1 }, "Executor 收到执行请求")
	req := f.snapshotRequests()[0]
	if req.GetJobId() != jobID || req.GetKind() != "instance_create" || string(req.GetParams()) != params {
		t.Fatalf("路由透传错误: %+v", req)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range fix.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "成功回执")

	// 幂等：同 job 重复分发不重复执行（F10 job_records 辨别）。
	if err := fix.fc.send(dispatchMsg(jobID, "instance_create", params)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return len(fix.fc.snapshotReceipts()) >= 2 }, "重发回执")
	if len(f.snapshotRequests()) != 1 {
		t.Fatalf("重复分发不应重复执行: %d", len(f.snapshotRequests()))
	}

	// 组件健康经真实 Health 上报 executor 健康。
	waitFor(t, 5*time.Second, func() bool { return len(fix.fc.snapshotHeartbeats()) >= 1 }, "心跳")
	hb := fix.fc.snapshotHeartbeats()[0]
	for _, c := range hb.GetComponents() {
		if c.GetName() == ComponentExecutor && !c.GetHealthy() {
			t.Fatal("executor 应经真实 Health 上报健康")
		}
	}
}

// TestAgentRoutesF13TasksToExecutor Agent 路由 F13 存储与资源种类
// （volume_create/delete/resize、instance_resize、gpu_assign/unassign、
// drift_restore）到 Executor Execute RPC（F13 执行面接入）。
func TestAgentRoutesF13TasksToExecutor(t *testing.T) {
	f := &fakeExecutorServer{healthy: true}
	socket := startFakeExecutor(t, f)
	fix := newAgentFixture(t, func(cfg *Config) {
		cfg.Executor = nil
		cfg.ExecutorSocket = socket
		cfg.HeartbeatInterval = 30 * time.Millisecond
	})
	fix.run(t)
	fix.waitConnected(t)

	kinds := []string{"volume_create", "volume_delete", "volume_resize",
		"instance_resize", "gpu_assign", "gpu_unassign", "drift_restore"}
	for _, kind := range kinds {
		jobID := uuid.NewString()
		if err := fix.fc.send(dispatchMsg(jobID, kind, `{"project":"fornax-u-a"}`)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool {
			for _, r := range fix.fc.snapshotReceipts() {
				if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
					return true
				}
			}
			return false
		}, kind+" 成功回执")
	}
	reqs := f.snapshotRequests()
	if len(reqs) != len(kinds) {
		t.Fatalf("应路由 %d 个 F13 任务: %d", len(kinds), len(reqs))
	}
	seen := map[string]bool{}
	for _, r := range reqs {
		seen[r.GetKind()] = true
	}
	for _, kind := range kinds {
		if !seen[kind] {
			t.Fatalf("种类 %s 未路由到 Executor", kind)
		}
	}
}

// TestAgentDefaultExecutorWiring 缺省接线：ExecutorSocket 配置 → 真实
// 客户端；未配置 → 占位 fail-closed。
func TestAgentDefaultExecutorWiring(t *testing.T) {
	f := &fakeExecutorServer{healthy: true}
	socket := startFakeExecutor(t, f)
	base := func() Config {
		return Config{
			NodeID: uuid.New(), ControllerAddr: "ctrl.test", CACertPEM: []byte("pem"),
			StateDir: t.TempDir(),
		}
	}
	cfg := base()
	cfg.ExecutorSocket = socket
	if err := cfg.applyDefaults(); err != nil {
		t.Fatalf("applyDefaults: %v", err)
	}
	if _, ok := cfg.Executor.(*unixExecutorClient); !ok {
		t.Fatalf("配置 socket 应接线真实客户端: %T", cfg.Executor)
	}
	cfg2 := base()
	if err := cfg2.applyDefaults(); err != nil {
		t.Fatalf("applyDefaults: %v", err)
	}
	if _, ok := cfg2.Executor.(pendingExecutor); !ok {
		t.Fatalf("未配置 socket 应保留占位: %T", cfg2.Executor)
	}
}
