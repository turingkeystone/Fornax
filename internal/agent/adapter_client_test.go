package agent

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	adapterv1 "github.com/turingkeystone/fornax/internal/gen/adapter/v1"
)

// stubAdapterServer 为 Adapter gRPC 替身（验证 Agent 真实客户端接线，
// 不依赖真实 Adapter/Warpgate）。
type stubAdapterServer struct {
	adapterv1.UnimplementedSSHPolicyAdapterServer
	applyResp  *adapterv1.ApplySnapshotResponse
	healthResp *adapterv1.HealthResponse
	gotVersion int64
	gotSnap    []byte
}

func (s *stubAdapterServer) ApplySnapshot(_ context.Context, req *adapterv1.ApplySnapshotRequest) (*adapterv1.ApplySnapshotResponse, error) {
	s.gotVersion = req.GetVersion()
	s.gotSnap = req.GetSnapshot()
	return s.applyResp, nil
}

func (s *stubAdapterServer) Health(context.Context, *adapterv1.HealthRequest) (*adapterv1.HealthResponse, error) {
	return s.healthResp, nil
}

func startStubAdapter(t *testing.T, stub *stubAdapterServer) string {
	t.Helper()
	socket := t.TempDir() + "/adapter.sock"
	lis, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	adapterv1.RegisterSSHPolicyAdapterServer(srv, stub)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return socket
}

// Agent 真实 Adapter 客户端：ApplySSH 透传 version/snapshot 并映射结果；
// Health / warpgateHealth 映射对应字段。
func TestUnixAdapterClient(t *testing.T) {
	stub := &stubAdapterServer{
		applyResp:  &adapterv1.ApplySnapshotResponse{AppliedVersion: 5, LastValidVersion: 5, Verified: true},
		healthResp: &adapterv1.HealthResponse{Healthy: true, Detail: "ok", WarpgateHealthy: true, WarpgateDetail: "wg-ok"},
	}
	socket := startStubAdapter(t, stub)
	c, err := newUnixAdapterClient(socket)
	if err != nil {
		t.Fatalf("newUnixAdapterClient: %v", err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := c.ApplySSH(ctx, 5, []byte("snap"))
	if err != nil {
		t.Fatalf("ApplySSH: %v", err)
	}
	if res.AppliedVersion != 5 || res.LastValidVersion != 5 || res.Error != "" {
		t.Fatalf("结果映射不符: %+v", res)
	}
	if stub.gotVersion != 5 || string(stub.gotSnap) != "snap" {
		t.Fatalf("透传不符: version=%d snap=%s", stub.gotVersion, stub.gotSnap)
	}
	if h := c.Health(ctx); !h.Healthy || h.Detail != "ok" {
		t.Fatalf("Health 映射不符: %+v", h)
	}
	if h := c.warpgateHealth(ctx); !h.Healthy || h.Detail != "wg-ok" {
		t.Fatalf("warpgateHealth 映射不符: %+v", h)
	}
}

// 应用失败经结果 Error 返回（携带既有版本，err 为 nil）。
func TestUnixAdapterClientApplyFailure(t *testing.T) {
	stub := &stubAdapterServer{
		applyResp:  &adapterv1.ApplySnapshotResponse{AppliedVersion: 3, LastValidVersion: 3, Error: "核验失败"},
		healthResp: &adapterv1.HealthResponse{Healthy: true},
	}
	socket := startStubAdapter(t, stub)
	c, err := newUnixAdapterClient(socket)
	if err != nil {
		t.Fatalf("newUnixAdapterClient: %v", err)
	}
	defer c.Close()
	res, err := c.ApplySSH(context.Background(), 4, []byte("snap"))
	if err != nil {
		t.Fatalf("应用失败应经结果 Error 返回（err nil）: %v", err)
	}
	if res.Error != "核验失败" || res.AppliedVersion != 3 {
		t.Fatalf("失败结果应携带既有版本与错误: %+v", res)
	}
}

// socket 不可达 fail-closed（应用报错、健康不健康）。
func TestUnixAdapterClientUnreachable(t *testing.T) {
	c, err := newUnixAdapterClient(t.TempDir() + "/missing.sock")
	if err != nil {
		t.Fatalf("newUnixAdapterClient: %v", err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.ApplySSH(ctx, 1, []byte("snap")); err == nil {
		t.Fatal("不可达应用应报错")
	}
	if h := c.Health(ctx); h.Healthy {
		t.Fatal("不可达健康应 fail-closed 不健康")
	}
	if h := c.warpgateHealth(ctx); h.Healthy {
		t.Fatal("不可达 Warpgate 健康应 fail-closed 不健康")
	}
	// 空 socket 路径拒绝构造。
	if _, err := newUnixAdapterClient(""); err == nil {
		t.Fatal("空 socket 应拒绝")
	}
}
