package executor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
)

func TestListenSocketPermissionsAndRebuild(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "executor.sock")

	lis, err := listenSocket(path)
	if err != nil {
		t.Fatalf("listenSocket: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket 权限 = %o，期望 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("socket 目录权限应 0700: %v %v", di, err)
	}

	// 仍有服务监听：拒绝。
	if _, err := listenSocket(path); err == nil {
		t.Fatal("已有服务监听应拒绝")
	}

	// 残留 socket（监听已关闭）：启动重建。
	lis.Close()
	lis2, err := listenSocket(path)
	if err != nil {
		t.Fatalf("残留 socket 重建: %v", err)
	}
	lis2.Close()

	// 非 socket 文件占用：不删除，拒绝。
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("写占位文件: %v", err)
	}
	if _, err := listenSocket(path); err == nil {
		t.Fatal("非 socket 文件占用应拒绝")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("非 socket 文件不应被删除")
	}
}

// TestGRPCEndToEnd 经真实 Unix Socket gRPC 验证 RPC 面（fake Incus 后端）。
func TestGRPCEndToEnd(t *testing.T) {
	f := newFakeIncus(t)
	seedInventory(f)

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("state 目录: %v", err)
	}
	socketPath := filepath.Join(dir, "run", "executor.sock")
	e, err := New(Config{
		IncusSocket:       f.socketPath,
		SocketPath:        socketPath,
		StateDir:          stateDir,
		InventoryInterval: time.Hour,
		RequestTimeout:    5 * time.Second,
		ProcRoot:          writeFakeProc(t, true),
		NvidiaSmiPath:     filepath.Join(dir, "absent-smi"), // 构建机无 GPU：降级标注
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- e.Run(ctx) }()
	waitFor(t, "socket 就绪", func() bool {
		fi, err := os.Stat(socketPath)
		return err == nil && fi.Mode()&os.ModeSocket != 0
	})

	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("gRPC 拨号: %v", err)
	}
	defer conn.Close()
	client := executorv1.NewExecutorClient(conn)
	rpcCtx, rpcCancel := context.WithTimeout(ctx, 10*time.Second)
	defer rpcCancel()

	// Health（库存就绪后健康）。
	waitFor(t, "健康", func() bool {
		h, err := client.Health(rpcCtx, &executorv1.HealthRequest{})
		return err == nil && h.Healthy
	})
	h, err := client.Health(rpcCtx, &executorv1.HealthRequest{})
	if err != nil || !h.Healthy || h.IncusVersion != "7.0.2" {
		t.Fatalf("Health: %+v %v", h, err)
	}

	// EnsureProject。
	id := uuid.New().String()
	ep, err := client.EnsureProject(rpcCtx, &executorv1.EnsureProjectRequest{InternalId: id, LimitsContainers: 3})
	if err != nil || !ep.Created {
		t.Fatalf("EnsureProject: %+v %v", ep, err)
	}

	// Inventory（refresh 强制读取）。
	inv, err := client.Inventory(rpcCtx, &executorv1.InventoryRequest{Refresh: true})
	if err != nil || len(inv.Summary) == 0 || inv.CollectedAt == nil {
		t.Fatalf("Inventory: %+v %v", inv, err)
	}

	// GetInstanceState：归属相符通过；不符拒绝。
	st, err := client.GetInstanceState(rpcCtx, &executorv1.GetInstanceStateRequest{
		Project: "fornax-u-a", Name: "inst-1", ExpectedInstanceId: "iid-1",
	})
	if err != nil || st.StatusCode != int32(api.Running) || len(st.StateJson) == 0 {
		t.Fatalf("GetInstanceState: %+v %v", st, err)
	}
	_, err = client.GetInstanceState(rpcCtx, &executorv1.GetInstanceStateRequest{
		Project: "fornax-u-a", Name: "inst-1", ExpectedInstanceId: "iid-other",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("归属不符应 PermissionDenied: %v", err)
	}

	// Execute：F12 实例生命周期 + F13 存储与资源接入（参数缺失 fail-closed
	// InvalidArgument）；未知 kind 仍 Unimplemented。
	for _, kind := range []string{"instance_create", "instance_resize", "volume_create", "volume_delete",
		"volume_resize", "gpu_assign", "gpu_unassign", "drift_restore"} {
		if _, err := client.Execute(rpcCtx, &executorv1.ExecuteRequest{JobId: "j", Kind: kind}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("Execute %s 参数缺失应 InvalidArgument: %v", kind, err)
		}
	}
	if _, err := client.Execute(rpcCtx, &executorv1.ExecuteRequest{JobId: "j", Kind: "future_kind"}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("Execute 未知 kind 应 Unimplemented: %v", err)
	}

	// Metrics（F18-fix 实现）：procfs 采样 + 池/实例观测；GPU 命令缺失降级标注。
	m, err := client.Metrics(rpcCtx, &executorv1.MetricsRequest{})
	if err != nil {
		t.Fatalf("Metrics: %v", err)
	}
	if m.SampledAt == nil || m.CpuPressure == nil || m.Memory == nil || m.Oom == nil {
		t.Fatalf("Metrics procfs 采样缺失: %+v", m)
	}
	if len(m.StoragePools) != 1 || m.StoragePools[0].Name != "pool-a" {
		t.Fatalf("Metrics 池采样错误: %+v", m.StoragePools)
	}
	// seedInventory：inst-1 受管运行中（iid-1）；foreign 未纳管不报告。
	if len(m.InstanceObservations) != 1 || m.InstanceObservations[0].InstanceId != "iid-1" {
		t.Fatalf("Metrics 实例观测错误: %+v", m.InstanceObservations)
	}
	gpuDegraded := false
	for _, d := range m.DegradedSources {
		if strings.HasPrefix(d, "gpu:") {
			gpuDegraded = true
		}
	}
	if !gpuDegraded || len(m.Gpus) != 0 {
		t.Fatalf("GPU 命令缺失应降级标注不伪造: %+v", m)
	}

	// LockInfo。
	li, err := client.LockInfo(rpcCtx, &executorv1.LockInfoRequest{})
	if err != nil || len(li.Held) != 0 {
		t.Fatalf("LockInfo: %+v %v", li, err)
	}

	// WatchEvents：订阅后触发对账收到通知。
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	stream, err := client.WatchEvents(watchCtx, &executorv1.WatchEventsRequest{})
	if err != nil {
		t.Fatalf("WatchEvents: %v", err)
	}
	// 等待订阅注册（服务端协程）后触发一次对账。
	time.Sleep(100 * time.Millisecond)
	if _, err := client.Inventory(rpcCtx, &executorv1.InventoryRequest{Refresh: true}); err != nil {
		t.Fatalf("触发对账: %v", err)
	}
	ev, err := stream.Recv()
	if err != nil || ev.GetReconciled() == nil {
		t.Fatalf("WatchEvents 应收对账通知: %+v %v", ev, err)
	}

	// 优雅退出。
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run 退出: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run 未退出")
	}
}
