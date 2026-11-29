package agent

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// 真实本机 Executor gRPC 客户端（F12 接入，替换 F10 pendingExecutor 占位）：
// 经文件系统 Unix Socket 调用 Incus Executor（服务端创建 socket 并控制
// 0600 权限，F11）。实现 F10 §9 ExecutorClient 契约：Execute 透传
// job/kind/params/desired_changes/config_version（Executor 按 kind 路由
// 到实例生命周期执行面，F12 规格 §10/§12）；Health/Inventory/Metrics
// 对应本机 RPC。连接不可达 fail-closed（健康不健康、执行/库存报错）。

// unixExecutorClient 为 Executor 本机 Unix Socket gRPC 客户端。
type unixExecutorClient struct {
	socket string
	conn   *grpc.ClientConn
	rpc    executorv1.ExecutorClient
}

// newUnixExecutorClient 建立本机连接（grpc.NewClient 惰性连接，首次
// RPC 拨号；socket 不可达时各方法 fail-closed 报错）。
func newUnixExecutorClient(socket string) (*unixExecutorClient, error) {
	if socket == "" {
		return nil, fmt.Errorf("agent: Executor socket 路径为空")
	}
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("agent: 建立 Executor 本机连接: %w", err)
	}
	return &unixExecutorClient{socket: socket, conn: conn, rpc: executorv1.NewExecutorClient(conn)}, nil
}

// Close 释放本机连接。
func (c *unixExecutorClient) Close() error { return c.conn.Close() }

// Execute 透传任务到 Executor Execute RPC（kind 路由在服务端；幂等辨别
// 双层：Agent job_records（F10）+ Executor executions（F12））。
func (c *unixExecutorClient) Execute(ctx context.Context, task *Task) (*TaskResult, error) {
	resp, err := c.rpc.Execute(ctx, &executorv1.ExecuteRequest{
		JobId:          task.JobID,
		Kind:           task.Kind,
		Params:         task.Params,
		DesiredChanges: task.DesiredChanges,
		ConfigVersion:  task.ConfigVersion,
	})
	if err != nil {
		return nil, err
	}
	return &TaskResult{
		Status:    receiptStatusFromExecute(resp.GetStatus()),
		Result:    resp.GetResult(),
		Error:     resp.GetError(),
		Submitted: resp.GetSubmitted(),
	}, nil
}

// Health 探测 Executor 健康（Incus 可达 + 库存就绪）；不可达 fail-closed。
func (c *unixExecutorClient) Health(ctx context.Context) ComponentHealth {
	resp, err := c.rpc.Health(ctx, &executorv1.HealthRequest{})
	if err != nil {
		return ComponentHealth{Healthy: false, Detail: "Executor 本机连接不可达: " + err.Error()}
	}
	return ComponentHealth{Healthy: resp.GetHealthy(), Detail: resp.GetDetail()}
}

// Inventory 读取库存摘要（refresh=true 强制完整读取，对账报告新鲜库存）。
func (c *unixExecutorClient) Inventory(ctx context.Context) ([]byte, error) {
	resp, err := c.rpc.Inventory(ctx, &executorv1.InventoryRequest{Refresh: true})
	if err != nil {
		return nil, err
	}
	return resp.GetSummary(), nil
}

// Metrics 采样（F18-fix：Executor 真实采集，字段与 node.v1.MetricsReport
// 对齐一一透传；节点标识/上报时刻由 metricsLoop 填充）。错误透传 fail-closed。
func (c *unixExecutorClient) Metrics(ctx context.Context) (*nodev1.MetricsReport, error) {
	resp, err := c.rpc.Metrics(ctx, &executorv1.MetricsRequest{})
	if err != nil {
		return nil, err
	}
	return &nodev1.MetricsReport{
		SampledAt:            resp.GetSampledAt(),
		CpuPressure:          resp.GetCpuPressure(),
		MemoryPressure:       resp.GetMemoryPressure(),
		IoPressure:           resp.GetIoPressure(),
		Memory:               resp.GetMemory(),
		Oom:                  resp.GetOom(),
		StoragePools:         resp.GetStoragePools(),
		Gpus:                 resp.GetGpus(),
		InstanceObservations: resp.GetInstanceObservations(),
		DegradedSources:      resp.GetDegradedSources(),
	}, nil
}

// receiptStatusFromExecute 映射 ExecuteStatus → ReceiptStatus（编号一致）。
func receiptStatusFromExecute(s executorv1.ExecuteStatus) nodev1.ReceiptStatus {
	switch s {
	case executorv1.ExecuteStatus_EXECUTE_STATUS_RUNNING:
		return nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING
	case executorv1.ExecuteStatus_EXECUTE_STATUS_SUCCEEDED:
		return nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED
	case executorv1.ExecuteStatus_EXECUTE_STATUS_FAILED:
		return nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED
	case executorv1.ExecuteStatus_EXECUTE_STATUS_CANCELLED:
		return nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED
	default:
		return nodev1.ReceiptStatus_RECEIPT_STATUS_UNSPECIFIED
	}
}
