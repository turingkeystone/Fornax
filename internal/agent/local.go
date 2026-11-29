package agent

import (
	"context"
	"errors"
	"sync"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// 本机 Executor / Adapter 客户端契约（设计 §4.1：Agent 经文件系统 Unix Socket
// 调用 Executor 与 Adapter，协议为强类型 gRPC）。服务端创建各自 Socket
//（F11/F14）；本功能（F10）定义客户端接口与 fake，真实 proto 接入在 F11/F14。
// 下列接口以 Go 类型表达契约，F11/F14 以各自本机 gRPC proto 实现替换。

// ComponentHealth 为单个依赖组件的健康探测结果。
type ComponentHealth struct {
	Healthy bool
	Detail  string
}

// 组件健康上报名称约定（F09 裁定，docs/specs/F09-node-management.md §3）：
// Heartbeat 的 ComponentHealth.name 必须按此上报，未报告按 fail-closed 拒绝
// 相应操作。
const (
	ComponentExecutor   = "executor"
	ComponentSSHAdapter = "ssh-adapter"
	ComponentWarpgate   = "warpgate"
)

// Task 为本机执行请求（TaskDispatch 按种类路由到 Executor/Adapter）。
type Task struct {
	JobID          string
	Kind           string
	Params         []byte
	DesiredChanges []byte
	ConfigVersion  int64
}

// TaskResult 为本机执行结果（回执来源）。Submitted 表示是否已提交底层
// （断连处置语义，设计 §3.4）。
type TaskResult struct {
	Status    nodev1.ReceiptStatus
	Result    []byte
	Error     string
	Submitted bool
}

// ExecutorClient 为 Incus Executor 本机客户端契约（F11–F13 真实 gRPC）。
type ExecutorClient interface {
	// Execute 执行实例/卷/GPU/漂移恢复等操作。
	Execute(ctx context.Context, task *Task) (*TaskResult, error)
	// Health 探测 Executor 健康。
	Health(ctx context.Context) ComponentHealth
	// Inventory 读取完整库存摘要（JSON，对账报告用；逐项格式 F11 定义）。
	Inventory(ctx context.Context) ([]byte, error)
	// Metrics 采样资源监控（PSI/内存/OOM/存储池/GPU，设计 §10.1）。
	Metrics(ctx context.Context) (*nodev1.MetricsReport, error)
}

// SSHApplyResult 为 SSH 快照应用结果（SSHApplyStatus 来源）。
type SSHApplyResult struct {
	AppliedVersion   int64
	LastValidVersion int64
	Error            string
}

// AdapterClient 为 SSH Policy Adapter 本机客户端契约（F14 真实 gRPC）。
type AdapterClient interface {
	// ApplySSH 应用 SSH 期望快照（先撤后增，实际核验，设计 §9.2）。
	ApplySSH(ctx context.Context, version int64, snapshot []byte) (*SSHApplyResult, error)
	// Health 探测 Adapter 健康。
	Health(ctx context.Context) ComponentHealth
}

// --- 占位客户端（未配置 socket 时 fail-closed；Adapter/Warpgate F14 接入）---

// errNotWired 表示本机服务尚未接入（Adapter/Warpgate F14）。
var errNotWired = errors.New("agent: 本机服务未接入（F14）")

// pendingExecutor 为 Executor 占位客户端（仅 ExecutorSocket 未配置时）：
// F12 起缺省为真实 Unix Socket gRPC 客户端（executor_client.go）；
// 占位保留 fail-closed 语义（健康不健康、执行拒绝）。
type pendingExecutor struct{ socket string }

func (p pendingExecutor) Execute(context.Context, *Task) (*TaskResult, error) {
	return nil, errNotWired
}
func (p pendingExecutor) Health(context.Context) ComponentHealth {
	return ComponentHealth{Healthy: false, Detail: "Incus Executor 未配置（socket 缺失）"}
}
func (p pendingExecutor) Inventory(context.Context) ([]byte, error) { return nil, errNotWired }
func (p pendingExecutor) Metrics(context.Context) (*nodev1.MetricsReport, error) {
	return nil, errNotWired
}

// pendingAdapter 为 F10 占位 Adapter 客户端：真实 SSH Policy Adapter gRPC
// （Unix Socket）在 F14 接入。此前健康上报为不健康（fail-closed），应用拒绝。
type pendingAdapter struct{ socket string }

func (p pendingAdapter) ApplySSH(context.Context, int64, []byte) (*SSHApplyResult, error) {
	return nil, errNotWired
}
func (p pendingAdapter) Health(context.Context) ComponentHealth {
	return ComponentHealth{Healthy: false, Detail: "SSH Policy Adapter 未接入（F14）"}
}

// pendingWarpgateHealth 为 F10 占位 Warpgate 健康探测：真实状态经 Adapter/
// Warpgate 管理接口在 F14 接入。此前上报不健康（fail-closed）。
func pendingWarpgateHealth(context.Context) ComponentHealth {
	return ComponentHealth{Healthy: false, Detail: "Warpgate 未接入（F14）"}
}

// --- 测试 fake ---

// FakeExecutor 为可配置的 Executor 测试替身（并发安全，记录调用）。
type FakeExecutor struct {
	mu          sync.Mutex
	ExecuteFn   func(context.Context, *Task) (*TaskResult, error)
	HealthFn    func(context.Context) ComponentHealth
	InventoryFn func(context.Context) ([]byte, error)
	MetricsFn   func(context.Context) (*nodev1.MetricsReport, error)
	Calls       []*Task
}

func (f *FakeExecutor) Execute(ctx context.Context, task *Task) (*TaskResult, error) {
	f.mu.Lock()
	f.Calls = append(f.Calls, task)
	fn := f.ExecuteFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, task)
	}
	return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
}

func (f *FakeExecutor) Health(ctx context.Context) ComponentHealth {
	f.mu.Lock()
	fn := f.HealthFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return ComponentHealth{Healthy: true}
}

func (f *FakeExecutor) Inventory(ctx context.Context) ([]byte, error) {
	f.mu.Lock()
	fn := f.InventoryFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return []byte(`{}`), nil
}

func (f *FakeExecutor) Metrics(ctx context.Context) (*nodev1.MetricsReport, error) {
	f.mu.Lock()
	fn := f.MetricsFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return &nodev1.MetricsReport{}, nil
}

// CallCount 返回 Execute 调用次数。
func (f *FakeExecutor) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.Calls)
}

// FakeAdapter 为可配置的 Adapter 测试替身（并发安全，记录调用）。
type FakeAdapter struct {
	mu       sync.Mutex
	ApplyFn  func(context.Context, int64, []byte) (*SSHApplyResult, error)
	HealthFn func(context.Context) ComponentHealth
	Applies  []SSHApplyCall
}

// SSHApplyCall 记录一次 ApplySSH 调用。
type SSHApplyCall struct {
	Version  int64
	Snapshot []byte
}

func (f *FakeAdapter) ApplySSH(ctx context.Context, version int64, snapshot []byte) (*SSHApplyResult, error) {
	f.mu.Lock()
	f.Applies = append(f.Applies, SSHApplyCall{Version: version, Snapshot: snapshot})
	fn := f.ApplyFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, version, snapshot)
	}
	return &SSHApplyResult{AppliedVersion: version, LastValidVersion: version}, nil
}

func (f *FakeAdapter) Health(ctx context.Context) ComponentHealth {
	f.mu.Lock()
	fn := f.HealthFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return ComponentHealth{Healthy: true}
}

// ApplyCount 返回 ApplySSH 调用次数。
func (f *FakeAdapter) ApplyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.Applies)
}
