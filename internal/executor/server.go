package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
)

// 本机 gRPC 服务端（设计 §4.1：Agent 经文件系统 Unix Socket 调用
// Executor，服务端负责创建及更新 Socket，0600/属主权限，启动重建）。
// RPC 面见 docs/specs/F11-executor-base.md §9、F12-instance-lifecycle.md
// §10 与 F13-storage-resources.md；实例生命周期执行面 F12 接入，存储与
// 资源执行面 F13 接入，Metrics 采样 F18-fix 接入（metrics.go）。

// listenSocket 创建本机 Unix Socket 监听：父目录 0700（既有宽权限目录
// 显式收紧，复查 M11：MkdirAll 不改既有权限）；残留 socket 启动重建
// （仍有服务监听则拒绝，非 socket 文件不删除）；权限 0600。
func listenSocket(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("executor: 创建 socket 目录: %w", err)
	}
	if fi, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("executor: 读取 socket 目录: %w", err)
	} else if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("executor: 收紧 socket 目录权限: %w", err)
		}
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("executor: socket 路径被非 socket 文件占用: %s", path)
		}
		// 残留 socket：探测是否仍有服务监听。仅 ECONNREFUSED（无监听者）
		// 判残留；超时/其他失败可能为活服务（backlog 满），拒绝启动，
		// 不得误删活 socket 致双实例（复查 M11）。
		conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			return nil, fmt.Errorf("executor: 已有服务监听该 socket: %s", path)
		}
		if !isStaleSocketErr(dialErr) {
			return nil, fmt.Errorf("executor: 无法确认 socket 残留（探测未获拒绝连接，可能仍有服务监听）: %s: %w", path, dialErr)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("executor: 清理残留 socket: %w", err)
		}
	}
	// 创建即 0600：临时 umask 0177 消除 listen→chmod 宽权限窗口（复查
	// M11）。仅启动单协程窗口内生效，立即恢复；父目录 0700 已先行收紧。
	oldMask := syscall.Umask(0o177)
	lis, err := net.Listen("unix", path)
	syscall.Umask(oldMask)
	if err != nil {
		return nil, fmt.Errorf("executor: 监听 Unix Socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		lis.Close()
		return nil, fmt.Errorf("executor: 设置 socket 权限: %w", err)
	}
	return lis, nil
}

// isStaleSocketErr 判定残留探测错误是否为真残留：ECONNREFUSED（无监听
// 者）或路径已消失；超时/权限等失败不得判残留（可能为活服务）。
func isStaleSocketErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist)
}

// incusRPCCode 将 Incus 错误映射为 gRPC 状态码（复查 M7：瞬时故障不得
// 映射为永久错误，Agent 据错误码决定重试/对账，F10 §9）。REST 状态错误
// 按 api.StatusError 分类；传输/超时等无状态错误 → Unavailable（瞬时）。
func incusRPCCode(err error) codes.Code {
	if code, ok := api.StatusErrorMatch(err); ok {
		switch code {
		case http.StatusNotFound:
			return codes.NotFound
		case http.StatusBadRequest:
			return codes.InvalidArgument
		case http.StatusConflict, http.StatusPreconditionFailed:
			return codes.Aborted
		default:
			return codes.Unavailable
		}
	}
	return codes.Unavailable
}

type grpcServer struct {
	executorv1.UnimplementedExecutorServer
	e *Executor
}

func (e *Executor) newGRPCServer() *grpc.Server {
	srv := grpc.NewServer()
	executorv1.RegisterExecutorServer(srv, &grpcServer{e: e})
	return srv
}

// Health 探测：Incus 连接可达 + 库存就绪（Agent 组件健康来源，F10 §8）。
func (s *grpcServer) Health(ctx context.Context, _ *executorv1.HealthRequest) (*executorv1.HealthResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	info, err := s.e.client.ServerInfo(ctx)
	if err != nil {
		return &executorv1.HealthResponse{Healthy: false, Detail: "Incus 连接不可达: " + err.Error()}, nil
	}
	if _, err := s.e.inv.snapshot(); err != nil {
		return &executorv1.HealthResponse{Healthy: false, Detail: err.Error()}, nil
	}
	return &executorv1.HealthResponse{Healthy: true, IncusVersion: info.Environment.ServerVersion}, nil
}

// EnsureProject 幂等创建/核验用户 Project（设计 §5.1）。
func (s *grpcServer) EnsureProject(ctx context.Context, req *executorv1.EnsureProjectRequest) (*executorv1.EnsureProjectResponse, error) {
	name, created, updated, err := s.e.EnsureProject(ctx, EnsureProjectOptions{
		InternalID:          req.GetInternalId(),
		LimitsContainers:    req.GetLimitsContainers(),
		AllowedNetworks:     req.GetAllowedNetworks(),
		AllowedStoragePools: req.GetAllowedStoragePools(),
	})
	if err != nil {
		// 参数错误 → InvalidArgument；Incus 瞬时/状态错误按类映射
		//（复查 M7：传输错误不得映射为永久错误）。EnsureProject 幂等，
		// 核验失败等可重试情形映射 Unavailable。
		if errors.Is(err, ErrCondition) {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return nil, status.Error(incusRPCCode(err), err.Error())
	}
	return &executorv1.EnsureProjectResponse{ProjectName: name, Created: created, Updated: updated}, nil
}

// Inventory 返回库存摘要 JSON（refresh=true 强制立即完整读取）。
func (s *grpcServer) Inventory(ctx context.Context, req *executorv1.InventoryRequest) (*executorv1.InventoryResponse, error) {
	if req.GetRefresh() {
		if err := s.e.inv.reconcile(ctx, "manual"); err != nil {
			return nil, status.Error(codes.Unavailable, err.Error())
		}
	}
	summary, collectedAt, err := s.e.inv.summaryJSON()
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return &executorv1.InventoryResponse{Summary: summary, CollectedAt: timestamppb.New(collectedAt)}, nil
}

// GetInstanceState 读取实例实际状态；expected_instance_id 非空时先做
// 归属/类型核验（fail-closed，设计 §4.1）。
func (s *grpcServer) GetInstanceState(ctx context.Context, req *executorv1.GetInstanceStateRequest) (*executorv1.GetInstanceStateResponse, error) {
	project, name := req.GetProject(), req.GetName()
	if project == "" || name == "" {
		return nil, status.Error(codes.InvalidArgument, "project 与 name 必需")
	}
	if want := req.GetExpectedInstanceId(); want != "" {
		inst, err := s.e.client.Instance(ctx, project, name)
		if err != nil {
			// 404 → NotFound；传输错误 → Unavailable（复查 M7：瞬时
			// 故障不得误判实例不存在）。
			return nil, status.Error(incusRPCCode(err), err.Error())
		}
		if err := VerifyOwnership(inst.Config, want); err != nil {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		if err := VerifyManagedType(inst); err != nil {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
	}
	state, err := s.e.client.InstanceState(ctx, project, name)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &executorv1.GetInstanceStateResponse{
		Status:     state.Status,
		StatusCode: int32(state.StatusCode),
		StateJson:  stateJSON,
	}, nil
}

// Execute 执行面（F10 §9 契约映射）：F12 填充实例生命周期四种 kind
// （instance_create/delete/power/rebuild，节点执行参数 schema 见 F12
// 规格 §11）；F13 填充存储与资源（instance_resize/volume_create/delete/
// resize/gpu_assign/unassign/drift_restore，schema 见 F13 规格 §5）。
func (s *grpcServer) Execute(ctx context.Context, req *executorv1.ExecuteRequest) (*executorv1.ExecuteResponse, error) {
	var out *Outcome
	switch req.GetKind() {
	case KindInstanceCreate:
		var p CreateInstanceParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.CreateInstance(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindInstanceDelete:
		var p CleanupParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.CleanupCreatedInstance(ctx, req.GetJobId(), p)
	case KindInstancePower:
		var p PowerParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.PowerInstance(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindInstanceRebuild:
		var p RebuildParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.RebuildInstance(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindInstanceResize:
		var p InstanceResizeParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.ResizeInstance(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindVolumeCreate:
		var p CreateVolumeParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.CreateVolume(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindVolumeDelete:
		var p DeleteVolumeParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.DeleteVolume(ctx, req.GetJobId(), p)
	case KindVolumeResize:
		var p ResizeVolumeParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.ResizeVolume(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindGPUAssign:
		var p GPUAttachParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.AttachGPU(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindGPUUnassign:
		var p GPUDetachParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.DetachGPU(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindDriftRestore:
		var p DriftRestoreParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.DriftRestore(ctx, req.GetJobId(), p, req.GetConfigVersion())
	case KindProjectProvision:
		var p ProjectProvisionParams
		if err := decodeExecParams(req.GetParams(), &p); err != nil {
			return nil, err
		}
		out = s.e.ProvisionProject(ctx, req.GetJobId(), p)
	default:
		return nil, status.Error(codes.Unimplemented, "executor: 未知任务种类 "+req.GetKind())
	}
	return &executorv1.ExecuteResponse{
		Status:    executeStatusProto(out.Status),
		Result:    out.Result,
		Error:     out.Error,
		Submitted: out.Submitted,
	}, nil
}

// decodeExecParams 解析节点执行参数 JSON（非法 → InvalidArgument，
// fail-closed；缺失节点本地字段的请求在执行校验层拒绝）。
func decodeExecParams(raw []byte, dst any) error {
	if len(raw) == 0 {
		return status.Error(codes.InvalidArgument, "executor: 执行参数缺失")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return status.Error(codes.InvalidArgument, "executor: 执行参数 JSON 非法: "+err.Error())
	}
	return nil
}

func executeStatusProto(status int) executorv1.ExecuteStatus {
	switch status {
	case StatusRunning:
		return executorv1.ExecuteStatus_EXECUTE_STATUS_RUNNING
	case StatusSucceeded:
		return executorv1.ExecuteStatus_EXECUTE_STATUS_SUCCEEDED
	case StatusFailed:
		return executorv1.ExecuteStatus_EXECUTE_STATUS_FAILED
	case StatusCancelled:
		return executorv1.ExecuteStatus_EXECUTE_STATUS_CANCELLED
	default:
		return executorv1.ExecuteStatus_EXECUTE_STATUS_UNSPECIFIED
	}
}

// lifecycleResponse 统一生命周期 RPC 响应构造。
func lifecycleResponse(out *Outcome) (executorv1.ExecuteStatus, []byte, string, bool) {
	return executeStatusProto(out.Status), out.Result, out.Error, out.Submitted
}

// CreateInstance 创建并初始化实例（设计 §7.2，F12 规格 §4）。
func (s *grpcServer) CreateInstance(ctx context.Context, req *executorv1.CreateInstanceRequest) (*executorv1.CreateInstanceResponse, error) {
	out := s.e.CreateInstance(ctx, req.GetJobId(), createParamsFromProto(req), req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.CreateInstanceResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// CleanupCreatedInstance 失败清理/删除（设计 §7.3，仅本创建 Job 对象）。
func (s *grpcServer) CleanupCreatedInstance(ctx context.Context, req *executorv1.CleanupCreatedInstanceRequest) (*executorv1.CleanupCreatedInstanceResponse, error) {
	out := s.e.CleanupCreatedInstance(ctx, req.GetJobId(), CleanupParams{
		InstanceID:    req.GetInstanceId(),
		Project:       req.GetProject(),
		Name:          req.GetName(),
		CreationJobID: req.GetCreationJobId(),
		Volume:        volumeRefFromProto(req.GetVolume()),
	})
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.CleanupCreatedInstanceResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// RebuildInstance 原镜像指纹重建（设计 §7.4，保持停止）。
func (s *grpcServer) RebuildInstance(ctx context.Context, req *executorv1.RebuildInstanceRequest) (*executorv1.RebuildInstanceResponse, error) {
	out := s.e.RebuildInstance(ctx, req.GetJobId(), RebuildParams{
		InstanceID:       req.GetInstanceId(),
		Project:          req.GetProject(),
		Name:             req.GetName(),
		ImageFingerprint: req.GetImageFingerprint(),
		Volume:           volumeRefFromProto(req.GetVolume()),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.RebuildInstanceResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// StartInstance 启动（停机核验 + 挂载核验 + 重建后初始化）。
func (s *grpcServer) StartInstance(ctx context.Context, req *executorv1.StartInstanceRequest) (*executorv1.StartInstanceResponse, error) {
	out := s.e.PowerInstance(ctx, req.GetJobId(), PowerParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(),
		Action: "start", Volume: volumeRefFromProto(req.GetVolume()),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.StartInstanceResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// StopInstance 停止（停机保留配置上限与 GPU 授权）。
func (s *grpcServer) StopInstance(ctx context.Context, req *executorv1.StopInstanceRequest) (*executorv1.StopInstanceResponse, error) {
	out := s.e.PowerInstance(ctx, req.GetJobId(), PowerParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(), Action: "stop",
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.StopInstanceResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// RestartInstance 重启（运行核验 + 挂载核验）。
func (s *grpcServer) RestartInstance(ctx context.Context, req *executorv1.RestartInstanceRequest) (*executorv1.RestartInstanceResponse, error) {
	out := s.e.PowerInstance(ctx, req.GetJobId(), PowerParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(),
		Action: "restart", Volume: volumeRefFromProto(req.GetVolume()),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.RestartInstanceResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

func createParamsFromProto(req *executorv1.CreateInstanceRequest) CreateInstanceParams {
	p := CreateInstanceParams{
		InstanceID:        req.GetInstanceId(),
		Project:           req.GetProject(),
		Name:              req.GetName(),
		ImageFingerprint:  req.GetImageFingerprint(),
		IdmapSize:         req.GetIdmapSize(),
		CPULimit:          req.GetCpuLimit(),
		MemoryLimitBytes:  req.GetMemoryLimitBytes(),
		RootDiskPool:      req.GetRootDiskPool(),
		RootDiskSizeBytes: req.GetRootDiskSizeBytes(),
		Volume:            volumeRefFromProto(req.GetVolume()),
		NodeSSHPublicKey:  req.GetNodeSshPublicKey(),
	}
	if acct := req.GetAccount(); acct != nil {
		p.Account = AccountMapping{Username: acct.GetUsername(), UID: acct.GetUid(), GID: acct.GetGid()}
	}
	return p
}

func volumeRefFromProto(v *executorv1.VolumeRef) *VolumeRef {
	if v == nil {
		return nil
	}
	return &VolumeRef{Pool: v.GetPool(), Name: v.GetName(), VolumeID: v.GetVolumeId()}
}

func instanceRefFromProto(r *executorv1.InstanceRef) *InstanceRef {
	if r == nil {
		return nil
	}
	return &InstanceRef{InstanceID: r.GetInstanceId(), Project: r.GetProject(), Name: r.GetName()}
}

// --- F13 存储与资源操作 RPC（规格 docs/specs/F13-storage-resources.md）---

// DiscoverPools 读取 Incus 存储池（驱动/容量/使用），供平台登记。
func (s *grpcServer) DiscoverPools(ctx context.Context, _ *executorv1.DiscoverPoolsRequest) (*executorv1.DiscoverPoolsResponse, error) {
	pools, err := s.e.DiscoverPools(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	out := make([]*executorv1.PoolInfo, 0, len(pools))
	for _, p := range pools {
		out = append(out, &executorv1.PoolInfo{
			Name: p.Name, Driver: p.Driver, Status: p.Status,
			TotalBytes: p.TotalBytes, UsedBytes: p.UsedBytes, AvailableBytes: p.AvailableBytes,
		})
	}
	return &executorv1.DiscoverPoolsResponse{Pools: out}, nil
}

// CreateVolume 创建独立 filesystem 卷（容量上限 + 平台元数据）。
func (s *grpcServer) CreateVolume(ctx context.Context, req *executorv1.CreateVolumeRequest) (*executorv1.CreateVolumeResponse, error) {
	out := s.e.CreateVolume(ctx, req.GetJobId(), CreateVolumeParams{
		VolumeID: req.GetVolumeId(), Project: req.GetProject(), Pool: req.GetPool(),
		Name: req.GetName(), SizeBytes: req.GetSizeBytes(), AllowedPools: req.GetAllowedPools(),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.CreateVolumeResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// DeleteVolume 删除独立卷（持卷锁核验实际引用，仅未使用可删）。
func (s *grpcServer) DeleteVolume(ctx context.Context, req *executorv1.DeleteVolumeRequest) (*executorv1.DeleteVolumeResponse, error) {
	out := s.e.DeleteVolume(ctx, req.GetJobId(), DeleteVolumeParams{
		VolumeID: req.GetVolumeId(), Project: req.GetProject(), Pool: req.GetPool(), Name: req.GetName(),
	})
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.DeleteVolumeResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// ResizeVolume 调整卷容量（相关实例停机核验 + 卷引用重新核验）。
func (s *grpcServer) ResizeVolume(ctx context.Context, req *executorv1.ResizeVolumeRequest) (*executorv1.ResizeVolumeResponse, error) {
	out := s.e.ResizeVolume(ctx, req.GetJobId(), ResizeVolumeParams{
		VolumeID: req.GetVolumeId(), Project: req.GetProject(), Pool: req.GetPool(),
		Name: req.GetName(), SizeBytes: req.GetSizeBytes(), Instance: instanceRefFromProto(req.GetInstance()),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.ResizeVolumeResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// ResizeInstanceCPU 运行时调整 CPU 上限（共用 ResizeInstance 实现）。
func (s *grpcServer) ResizeInstanceCPU(ctx context.Context, req *executorv1.ResizeInstanceCPURequest) (*executorv1.ResizeInstanceCPUResponse, error) {
	limit := req.GetCpuLimit()
	out := s.e.ResizeInstance(ctx, req.GetJobId(), InstanceResizeParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(), CPULimit: &limit,
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.ResizeInstanceCPUResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// ResizeInstanceMemory 运行时调整内存上限（共用 ResizeInstance 实现）。
func (s *grpcServer) ResizeInstanceMemory(ctx context.Context, req *executorv1.ResizeInstanceMemoryRequest) (*executorv1.ResizeInstanceMemoryResponse, error) {
	limit := req.GetMemoryLimitBytes()
	out := s.e.ResizeInstance(ctx, req.GetJobId(), InstanceResizeParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(), MemoryLimitBytes: &limit,
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.ResizeInstanceMemoryResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// ResizeRootDisk 停机核验后调整根盘容量（共用 ResizeInstance 实现）。
func (s *grpcServer) ResizeRootDisk(ctx context.Context, req *executorv1.ResizeRootDiskRequest) (*executorv1.ResizeRootDiskResponse, error) {
	size := req.GetRootDiskSizeBytes()
	out := s.e.ResizeInstance(ctx, req.GetJobId(), InstanceResizeParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(),
		RootDiskSizeBytes: &size, Volume: volumeRefFromProto(req.GetVolume()),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.ResizeRootDiskResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// AttachGPU 附加物理 GPU（稳定标识→当前 PCI 映射解析 + 驱动/运行时核验）。
func (s *grpcServer) AttachGPU(ctx context.Context, req *executorv1.AttachGPURequest) (*executorv1.AttachGPUResponse, error) {
	out := s.e.AttachGPU(ctx, req.GetJobId(), GPUAttachParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(),
		GPUID: req.GetGpuId(), DeviceID: req.GetDeviceId(),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.AttachGPUResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// DetachGPU 移除物理 GPU 设备并核验。
func (s *grpcServer) DetachGPU(ctx context.Context, req *executorv1.DetachGPURequest) (*executorv1.DetachGPUResponse, error) {
	out := s.e.DetachGPU(ctx, req.GetJobId(), GPUDetachParams{
		InstanceID: req.GetInstanceId(), Project: req.GetProject(), Name: req.GetName(),
		GPUID: req.GetGpuId(), DeviceID: req.GetDeviceId(),
	}, req.GetConfigVersion())
	st, result, errMsg, submitted := lifecycleResponse(out)
	return &executorv1.DetachGPUResponse{Status: st, Result: result, Error: errMsg, Submitted: submitted}, nil
}

// TakeoverRecord 读取已有实例真实设备/网络/根盘/Home 位置并持久化。
func (s *grpcServer) TakeoverRecord(ctx context.Context, req *executorv1.TakeoverRecordRequest) (*executorv1.TakeoverRecordResponse, error) {
	rec, err := s.e.RecordTakeover(ctx, req.GetProject(), req.GetName())
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return &executorv1.TakeoverRecordResponse{Record: takeoverProto(rec)}, nil
}

// MarkManaged 显式托管（绑定平台实例标识 + 期望基线登记）。
func (s *grpcServer) MarkManaged(ctx context.Context, req *executorv1.MarkManagedRequest) (*executorv1.MarkManagedResponse, error) {
	rec, err := s.e.MarkManaged(ctx, req.GetProject(), req.GetName(), req.GetInstanceId())
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &executorv1.MarkManagedResponse{Record: takeoverProto(rec)}, nil
}

// LockInfo 返回当前锁持有快照（诊断）。
func (s *grpcServer) LockInfo(context.Context, *executorv1.LockInfoRequest) (*executorv1.LockInfoResponse, error) {
	held := s.e.locks.Held()
	out := make([]*executorv1.LockHeld, 0, len(held))
	for _, h := range held {
		out = append(out, &executorv1.LockHeld{
			Kind:       string(h.Kind),
			Id:         h.ID,
			JobId:      h.JobID,
			AcquiredAt: timestamppb.New(h.AcquiredAt),
		})
	}
	return &executorv1.LockInfoResponse{Held: out}, nil
}

// Metrics 资源监控采样（F18-fix：PSI/内存/OOM/池/GPU/实例观测）。
// 逐来源尽力采集，缺失来源降级标注不伪造；单次采样预算 MetricsTimeout。
func (s *grpcServer) Metrics(ctx context.Context, _ *executorv1.MetricsRequest) (*executorv1.MetricsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, s.e.cfg.MetricsTimeout)
	defer cancel()
	return s.e.CollectMetrics(ctx), nil
}

// WatchEvents 推送库存变化/漂移/对账完成事件（服务端流）。
func (s *grpcServer) WatchEvents(_ *executorv1.WatchEventsRequest, stream executorv1.Executor_WatchEventsServer) error {
	ch := s.e.inv.subscribe()
	defer s.e.inv.unsubscribe(ch)
	ctx := stream.Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-ch:
			if err := stream.Send(ev); err != nil {
				return err
			}
		}
	}
}

func takeoverProto(rec *TakeoverRecord) *executorv1.Takeover {
	out := &executorv1.Takeover{
		Project:      rec.Project,
		Name:         rec.Name,
		InstanceId:   rec.InstanceID,
		DevicesJson:  rec.DevicesJSON,
		NetworksJson: rec.NetworksJSON,
		RootDiskJson: rec.RootDiskJSON,
		HomeLocation: rec.HomeLocation,
		Managed:      rec.Managed,
		RecordedAt:   timestamppb.New(rec.RecordedAt),
	}
	if !rec.ManagedAt.IsZero() {
		out.ManagedAt = timestamppb.New(rec.ManagedAt)
	}
	return out
}
