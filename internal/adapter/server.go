package adapter

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	adapterv1 "github.com/turingkeystone/fornax/internal/gen/adapter/v1"
)

// 本机 gRPC 服务端（设计 §4.1：Agent 经文件系统 Unix Socket 调用 Adapter，
// 服务端负责创建及更新 Socket，0600/属主权限，启动重建）。RPC 面见
// docs/specs/F14-ssh-adapter.md §6。

// listenSocket 创建本机 Unix Socket 监听：父目录 0700；残留 socket 启动重建
// （仍有服务监听则拒绝，非 socket 文件不删除）；权限 0600。
func listenSocket(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("adapter: 创建 socket 目录: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("adapter: socket 路径被非 socket 文件占用: %s", path)
		}
		conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			return nil, fmt.Errorf("adapter: 已有服务监听该 socket: %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("adapter: 清理残留 socket: %w", err)
		}
	}
	lis, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("adapter: 监听 Unix Socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		lis.Close()
		return nil, fmt.Errorf("adapter: 设置 socket 权限: %w", err)
	}
	return lis, nil
}

type grpcServer struct {
	adapterv1.UnimplementedSSHPolicyAdapterServer
	a *Adapter
}

func (a *Adapter) newGRPCServer() *grpc.Server {
	srv := grpc.NewServer()
	adapterv1.RegisterSSHPolicyAdapterServer(srv, &grpcServer{a: a})
	return srv
}

// ApplySnapshot 应用 SSH 期望快照（先撤后增 + 核验 + 版本登记，设计 §9.2）。
// 应用/核验失败经响应 error 字段返回（不登记版本），非 gRPC 错误（便于 Agent
// 携带既有版本上报）；请求非法（版本/快照缺失）返回 InvalidArgument。
func (s *grpcServer) ApplySnapshot(ctx context.Context, req *adapterv1.ApplySnapshotRequest) (*adapterv1.ApplySnapshotResponse, error) {
	if req.GetVersion() <= 0 {
		return nil, status.Error(codes.InvalidArgument, "adapter: 快照版本须为正")
	}
	if len(req.GetSnapshot()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "adapter: 快照不能为空")
	}
	res := s.a.ApplySnapshot(ctx, req.GetVersion(), req.GetSnapshot())
	return &adapterv1.ApplySnapshotResponse{
		AppliedVersion:   res.AppliedVersion,
		LastValidVersion: res.LastValidVersion,
		Error:            res.Error,
		Verified:         res.Verified,
	}, nil
}

// GetStatus 读取已应用版本 / 最后有效版本 / 最近应用结果。
func (s *grpcServer) GetStatus(ctx context.Context, _ *adapterv1.GetStatusRequest) (*adapterv1.GetStatusResponse, error) {
	st, err := s.a.Status()
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	resp := &adapterv1.GetStatusResponse{
		AppliedVersion:   st.AppliedVersion,
		LastValidVersion: st.LastValidVersion,
		LastError:        st.LastError,
	}
	if !st.AppliedAt.IsZero() {
		resp.AppliedAt = timestamppb.New(st.AppliedAt)
	}
	return resp, nil
}

// Health 探测 Adapter 健康与 Warpgate 管理接口可达性（Agent 组件健康来源）。
func (s *grpcServer) Health(ctx context.Context, _ *adapterv1.HealthRequest) (*adapterv1.HealthResponse, error) {
	hs := s.a.Health(ctx)
	return &adapterv1.HealthResponse{
		Healthy:         hs.Healthy,
		Detail:          hs.Detail,
		WarpgateHealthy: hs.WarpgateHealthy,
		WarpgateDetail:  hs.WarpgateDetail,
	}, nil
}
