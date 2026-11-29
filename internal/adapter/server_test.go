package adapter

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	adapterv1 "github.com/turingkeystone/fornax/internal/gen/adapter/v1"
)

// 本机 gRPC 服务经 Unix Socket 交付（ApplySnapshot/GetStatus/Health），
// socket 权限 0600；非法请求 InvalidArgument。
func TestGRPCServiceUnixSocket(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	dir := t.TempDir()
	socket := dir + "/adapter.sock"
	a, err := New(Config{
		WarpgateAddr: f.addr(), WarpgateToken: f.token, StateDir: dir,
		SocketPath: socket, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer a.Close()
	lis, err := listenSocket(socket)
	if err != nil {
		t.Fatalf("listenSocket: %v", err)
	}
	srv := a.newGRPCServer()
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	// socket 权限 0600。
	fi, err := os.Stat(socket)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket 权限须 0600，得 %o", fi.Mode().Perm())
	}

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	client := adapterv1.NewSSHPolicyAdapterClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := client.ApplySnapshot(ctx, &adapterv1.ApplySnapshotRequest{Version: 1, Snapshot: snapJSON(t, baseSnapshot())})
	if err != nil {
		t.Fatalf("ApplySnapshot: %v", err)
	}
	if !resp.GetVerified() || resp.GetAppliedVersion() != 1 || resp.GetError() != "" {
		t.Fatalf("应用应核验通过登记版本 1: %+v", resp)
	}

	st, err := client.GetStatus(ctx, &adapterv1.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if st.GetAppliedVersion() != 1 || st.GetLastValidVersion() != 1 || st.GetAppliedAt() == nil {
		t.Fatalf("状态应含版本与登记时刻: %+v", st)
	}

	hb, err := client.Health(ctx, &adapterv1.HealthRequest{})
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !hb.GetHealthy() || !hb.GetWarpgateHealthy() {
		t.Fatalf("Adapter 与 Warpgate 应健康: %+v", hb)
	}

	// 非法请求。
	if _, err := client.ApplySnapshot(ctx, &adapterv1.ApplySnapshotRequest{Version: 0, Snapshot: snapJSON(t, baseSnapshot())}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("版本 0 应 InvalidArgument: %v", err)
	}
	if _, err := client.ApplySnapshot(ctx, &adapterv1.ApplySnapshotRequest{Version: 1}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("空快照应 InvalidArgument: %v", err)
	}
}

// Warpgate 不可达时 Health 如实上报 warpgate 不健康（Adapter 自身仍健康）。
func TestHealthWarpgateUnreachable(t *testing.T) {
	f := newFakeWarpgate(testToken)
	addr := f.addr()
	f.close() // 关闭 Warpgate 替身
	a, err := New(Config{WarpgateAddr: addr, WarpgateToken: testToken, StateDir: t.TempDir(),
		RequestTimeout: time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer a.Close()
	hs := a.Health(context.Background())
	if !hs.Healthy {
		t.Fatalf("Adapter 自身应健康: %+v", hs)
	}
	if hs.WarpgateHealthy {
		t.Fatalf("Warpgate 不可达应不健康: %+v", hs)
	}
}

// listenSocket 拒绝非 socket 文件占用。
func TestListenSocketRejectsNonSocket(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/adapter.sock"
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := listenSocket(path); err == nil {
		t.Fatal("非 socket 文件占用应拒绝")
	}
}
