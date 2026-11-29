package agent

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	adapterv1 "github.com/turingkeystone/fornax/internal/gen/adapter/v1"
)

// 真实本机 SSH Policy Adapter gRPC 客户端（F14 接入，替换 F10 pendingAdapter
// 占位）：经文件系统 Unix Socket 调用 SSH Policy Adapter（服务端创建 socket
// 并控制 0600 权限，F14）。实现 F10 §9 AdapterClient 契约：ApplySSH 透传
// version/snapshot 到 ApplySnapshot RPC（先撤后增 + 实际核验 + 版本登记，
// 设计 §9.2）；Health 对应本机 Health RPC。Warpgate 组件健康经同一 Adapter
// 的 Health RPC 探测（warpgate_healthy 字段，F10 §8）。连接不可达 fail-closed。

// unixAdapterClient 为 Adapter 本机 Unix Socket gRPC 客户端。
type unixAdapterClient struct {
	socket string
	conn   *grpc.ClientConn
	rpc    adapterv1.SSHPolicyAdapterClient
}

// newUnixAdapterClient 建立本机连接（grpc.NewClient 惰性连接，首次 RPC 拨号；
// socket 不可达时各方法 fail-closed 报错）。
func newUnixAdapterClient(socket string) (*unixAdapterClient, error) {
	if socket == "" {
		return nil, fmt.Errorf("agent: Adapter socket 路径为空")
	}
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("agent: 建立 Adapter 本机连接: %w", err)
	}
	return &unixAdapterClient{socket: socket, conn: conn, rpc: adapterv1.NewSSHPolicyAdapterClient(conn)}, nil
}

// Close 释放本机连接。
func (c *unixAdapterClient) Close() error { return c.conn.Close() }

// ApplySSH 透传快照到 Adapter ApplySnapshot RPC。应用/核验失败经结果 Error
// 字段返回（携带既有已应用/最后有效版本，不回退）；RPC 传输错误返回 error。
func (c *unixAdapterClient) ApplySSH(ctx context.Context, version int64, snapshot []byte) (*SSHApplyResult, error) {
	resp, err := c.rpc.ApplySnapshot(ctx, &adapterv1.ApplySnapshotRequest{Version: version, Snapshot: snapshot})
	if err != nil {
		return nil, err
	}
	return &SSHApplyResult{
		AppliedVersion:   resp.GetAppliedVersion(),
		LastValidVersion: resp.GetLastValidVersion(),
		Error:            resp.GetError(),
	}, nil
}

// Health 探测 Adapter 健康（本地库可用）；不可达 fail-closed。
func (c *unixAdapterClient) Health(ctx context.Context) ComponentHealth {
	resp, err := c.rpc.Health(ctx, &adapterv1.HealthRequest{})
	if err != nil {
		return ComponentHealth{Healthy: false, Detail: "Adapter 本机连接不可达: " + err.Error()}
	}
	return ComponentHealth{Healthy: resp.GetHealthy(), Detail: resp.GetDetail()}
}

// warpgateHealth 经 Adapter Health RPC 探测 Warpgate 管理接口可达性
// （warpgate_healthy 字段）；Adapter 不可达时 fail-closed 不健康。
func (c *unixAdapterClient) warpgateHealth(ctx context.Context) ComponentHealth {
	resp, err := c.rpc.Health(ctx, &adapterv1.HealthRequest{})
	if err != nil {
		return ComponentHealth{Healthy: false, Detail: "Warpgate 状态经 Adapter 探测不可达: " + err.Error()}
	}
	return ComponentHealth{Healthy: resp.GetWarpgateHealthy(), Detail: resp.GetWarpgateDetail()}
}
