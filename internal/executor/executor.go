// Package executor 实现节点侧 Incus Executor（设计 §4/§5.1/§7，任务
// F11/F12）：经宿主机 Incus 管理 Unix Socket 执行 Project、实例、设备、
// 存储和初始化操作并获取实际状态；本机 gRPC 服务（Unix Socket，服务端
// 创建并控制权限）；Project 隔离、库存/事件/漂移对账、本机互斥锁、SQLite
// 执行记录与接管记录；实例生命周期执行（F12：创建/初始化/失败清理/重建/
// 启停，持锁核验 + 逐步执行记录 + 幂等）；存储/资源调整执行（F13）；
// 资源监控采样（F18-fix：procfs/Incus/GPU 三来源接口化，Metrics RPC）。
package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"time"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc"
)

// Config 为 Executor 运行配置（cmd/incus-executor 注入，FNX_EX_ 前缀）。
type Config struct {
	IncusSocket       string        // 宿主机 Incus 管理 Unix Socket
	SocketPath        string        // 本机 gRPC Unix Socket（服务端创建，0600）
	StateDir          string        // 持久化目录（executor.db）
	InventoryInterval time.Duration // 周期完整库存读取（缺省 60s）
	RequestTimeout    time.Duration // Incus REST 单次调用超时（缺省 30s）
	OperationTimeout  time.Duration // Incus 操作等待超时（缺省 5m）
	ShutdownTimeout   time.Duration // 优雅退出超时（缺省 10s）
	NetworkBridge     string        // 受管网桥名（F17：创建实例 NIC network=；缺省 incusbr0）
	ProcRoot          string        // procfs 采集根路径（F18-fix：缺省 /proc，测试可注入临时目录）
	NvidiaSmiPath     string        // nvidia-smi 命令路径（F18-fix：缺省 nvidia-smi，GPU 显存只读查询）
	MetricsTimeout    time.Duration // 单次监控采样预算（F18-fix：缺省 8s，小于 Agent 10s 上报周期）
}

func (c *Config) applyDefaults() {
	if c.IncusSocket == "" {
		c.IncusSocket = "/var/lib/incus/unix.socket"
	}
	if c.SocketPath == "" {
		c.SocketPath = "/run/incus-executor/executor.sock"
	}
	if c.StateDir == "" {
		c.StateDir = "state"
	}
	if c.InventoryInterval <= 0 {
		c.InventoryInterval = 60 * time.Second
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 30 * time.Second
	}
	if c.OperationTimeout <= 0 {
		c.OperationTimeout = 5 * time.Minute
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = 10 * time.Second
	}
	if c.NetworkBridge == "" {
		c.NetworkBridge = DefaultNetworkBridge
	}
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	if c.NvidiaSmiPath == "" {
		c.NvidiaSmiPath = "nvidia-smi"
	}
	if c.MetricsTimeout <= 0 {
		c.MetricsTimeout = 8 * time.Second
	}
}

// Executor 为 Incus Executor 服务核心。
type Executor struct {
	cfg    Config
	client *IncusClient
	store  *Store
	locks  *LockManager
	inv    *inventoryManager
	proc   ProcSource // procfs 采样来源（F18-fix，测试注入 fake）
	gpu    GPUSource  // GPU 显存采样来源（F18-fix，构建机无 GPU 测试注入 fake）
}

// New 连接 Incus、打开本地库并组装组件（不启动服务，Run 启动）。
func New(cfg Config) (*Executor, error) {
	cfg.applyDefaults()
	client, err := ConnectIncus(cfg.IncusSocket, cfg.RequestTimeout, cfg.OperationTimeout)
	if err != nil {
		return nil, err
	}
	store, err := openStore(filepath.Join(cfg.StateDir, "executor.db"))
	if err != nil {
		client.Close()
		return nil, err
	}
	inv := newInventoryManager(client, store, cfg.InventoryInterval)
	return &Executor{
		cfg:    cfg,
		client: client,
		store:  store,
		locks:  NewLockManager(inv.metaLookup),
		inv:    inv,
		proc:   procFS{root: cfg.ProcRoot},
		gpu:    nvidiaSMICollector{path: cfg.NvidiaSmiPath},
	}, nil
}

// Run 启动服务：重启恢复（先读持久化记录再核验实际结果，设计 §4.3）→
// 本机 gRPC 监听（启动重建 socket）→ 库存/事件循环。ctx 取消优雅退出。
func (e *Executor) Run(ctx context.Context) error {
	if err := e.RecoverExecutions(ctx); err != nil {
		slog.Error("executor: 重启恢复核验失败", "error", err)
	}

	lis, err := listenSocket(e.cfg.SocketPath)
	if err != nil {
		e.closeResources()
		return err
	}
	srv := e.newGRPCServer()

	invCtx, invCancel := context.WithCancel(ctx)
	defer invCancel()
	go e.inv.run(invCtx)
	go e.reverifyLoop(invCtx)

	slog.Info("incus-executor 启动", "socket", e.cfg.SocketPath, "incus_socket", e.cfg.IncusSocket)
	serveErr := e.serveGRPC(ctx, srv, lis)
	invCancel()
	e.closeResources()
	return serveErr
}

// serveGRPC 运行 gRPC 服务并等待退出完成（复查 M6）：
//   - Serve 提前返回真实错误（如 accept 致命错误）时同样触发 shutdown
//     序列并返回错误，不得永久阻塞等待 ctx 取消；
//   - ctx 取消（含启动早期取消致 GracefulStop 先于 Serve）时，Serve 返回
//     grpc.ErrServerStopped 属优雅退出，不返回错误（退出码 0）。
func (e *Executor) serveGRPC(ctx context.Context, srv *grpc.Server, lis net.Listener) error {
	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = srv.Serve(lis)
		close(serveDone)
	}()
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		select {
		case <-ctx.Done():
		case <-serveDone:
		}
		stopped := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(e.cfg.ShutdownTimeout):
			srv.Stop()
		}
	}()
	<-serveDone
	<-stopDone
	if serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
		return fmt.Errorf("executor: gRPC 服务: %w", serveErr)
	}
	return nil
}

// closeResources 关闭本地库与 Incus 连接（socket 文件随进程退出清理，
// 下次启动重建）。
func (e *Executor) closeResources() {
	if err := e.store.Close(); err != nil {
		slog.Error("executor: 关闭本地库", "error", err)
	}
	e.client.Close()
}

// RecoverExecutions 重启恢复：读未终态执行记录，有 Incus 操作 ID 的经
// GetOperation 核验实际结果（设计 §4.3）。操作已清除（404）→ unknown
// （结果不可核验，保留待对账，不擅自重提交）。多步种类（创建/删除/重建/
// 启停）操作成功不等于整体成功，须重读实际状态确认完成（复查 M4）；
// 未完成记录经续做入口推进（含无操作 ID 的未决记录，不再永久滞留
// RUNNING）。单条核验失败记日志继续处理其余记录（复查 M10：一次瞬时
// 错误不得中止整批核验；失败记录保持原状，fail-closed）。
func (e *Executor) RecoverExecutions(ctx context.Context) error {
	pending, err := e.store.PendingExecutions()
	if err != nil {
		return err
	}
	for _, rec := range pending {
		if rec.OperationID != "" {
			if err := e.verifyPendingRecord(ctx, rec); err != nil {
				slog.Warn("executor: 重启恢复核验失败（保留记录继续其余核验）",
					"job_id", rec.JobID, "operation_id", rec.OperationID, "error", err)
				continue
			}
		}
		e.continueIfPending(ctx, rec.JobID)
	}
	return nil
}

// verifyPendingRecord 核验单条未决记录（须有操作 ID）：终态落库、404 →
// unknown、未终态保留 running。传输错误返回错误（记录保持原状）。
// 多步种类操作成功经 verifyMultiStepSuccess 重读实际状态确认（复查 M4）。
func (e *Executor) verifyPendingRecord(ctx context.Context, rec *ExecutionRecord) error {
	op, err := e.client.Operation(ctx, rec.OperationID)
	if err != nil {
		if IsNotFound(err) {
			rec.Status = StatusUnknown
			rec.Error = "Incus 操作记录已清除，结果不可核验"
			return e.store.UpsertExecution(rec)
		}
		return fmt.Errorf("executor: 核验操作 %s: %w", rec.OperationID, err)
	}
	if !op.StatusCode.IsFinal() {
		return nil // 仍在执行：保留 running，结果待后续核验
	}
	switch op.StatusCode {
	case api.Success:
		return e.verifyMultiStepSuccess(ctx, rec, op)
	case api.Cancelled:
		rec.Status = StatusCancelled
	default:
		rec.Status = StatusFailed
	}
	rec.Error = op.Err
	if op.Metadata != nil {
		rec.Result, _ = json.Marshal(op.Metadata)
	}
	rec.FinishedAt = time.Now()
	return e.store.UpsertExecution(rec)
}

// verifyMultiStepSuccess 操作成功后的整体结果核验（复查 M4）：多步种类
// （创建/删除/重建/启停）记录的 OperationID 仅为最后一步操作（创建为
// start、清理为 delete），操作成功不等于 Job 整体成功——崩溃于 start
// 成功后、初始化完成前时不得虚报 Succeeded（Result 仅操作 metadata，
// 无 host_public_keys/account，Controller 无法生成 SSH 期望配置）。
// 须重读实际状态确认完成；未完成保留 RUNNING 由续做入口推进。单步种类
// （卷/GPU/调整/漂移）操作成功即完成（既有语义）。
func (e *Executor) verifyMultiStepSuccess(ctx context.Context, rec *ExecutionRecord, op *api.Operation) error {
	switch rec.Kind {
	case KindInstanceCreate, KindInstanceDelete, KindInstanceRebuild, KindInstancePower:
	default:
		rec.Status = StatusSucceeded
		rec.Error = op.Err
		if op.Metadata != nil {
			rec.Result, _ = json.Marshal(op.Metadata)
		}
		rec.FinishedAt = time.Now()
		return e.store.UpsertExecution(rec)
	}
	var p struct {
		Project string `json:"project"`
		Name    string `json:"name"`
		Action  string `json:"action"`
	}
	if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil || p.Project == "" || p.Name == "" {
		rec.Status = StatusUnknown
		rec.Error = "执行意图缺失，整体结果不可核验（操作成功不代表多步任务完成）"
		rec.FinishedAt = time.Now()
		return e.store.UpsertExecution(rec)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		if !IsNotFound(err) {
			return fmt.Errorf("executor: 恢复核验读取实例: %w", err)
		}
		inst = nil
	}
	setUnknown := func(msg string) error {
		rec.Status = StatusUnknown
		rec.Error = msg
		rec.FinishedAt = time.Now()
		return e.store.UpsertExecution(rec)
	}
	switch rec.Kind {
	case KindInstanceDelete:
		if inst != nil {
			return nil // 删除未完成（停止阶段成功等）：保留 RUNNING
		}
		rec.Status = StatusSucceeded
		rec.Error = op.Err
		if op.Metadata != nil {
			rec.Result, _ = json.Marshal(op.Metadata)
		}
		rec.FinishedAt = time.Now()
		return e.store.UpsertExecution(rec)
	case KindInstanceCreate:
		if inst == nil {
			if lastStepOK(rec, "delete") {
				rec.Status = StatusFailed
				rec.Error = "创建失败自动清理已完成（恢复核验）"
				rec.FinishedAt = time.Now()
				return e.store.UpsertExecution(rec)
			}
			return setUnknown("恢复核验：实例已不存在，整体结果不可核验")
		}
		if VerifyJobOwnership(inst.Config, rec.JobID) != nil {
			return setUnknown("恢复核验：实例任务归属不符，不得声称为成功")
		}
		if inst.Config[MetaInitState] != InitReady {
			return nil // 初始化未完成：保留 RUNNING，续做入口补做
		}
		return e.finalizeRecoveredCreate(ctx, rec, inst, p.Project, p.Name)
	case KindInstanceRebuild:
		if inst == nil {
			return setUnknown("恢复核验：实例已不存在，整体结果不可核验")
		}
		if inst.Config[MetaInitState] != InitPending {
			return setUnknown("重建操作成功但 init_state=pending 登记未确认，结果不可核验")
		}
		instanceID, _, cv := metadataOf(inst.Config)
		rec.Status = StatusSucceeded
		rec.Error = ""
		rec.Result, _ = json.Marshal(map[string]any{
			"instance_id": instanceID, "project": p.Project, "name": p.Name,
			"status": "Stopped", "image_fingerprint": inst.Config[MetaImageFingerprint],
			"config_version": cv,
		})
		rec.FinishedAt = time.Now()
		return e.store.UpsertExecution(rec)
	case KindInstancePower:
		if inst == nil {
			return setUnknown("恢复核验：实例已不存在，整体结果不可核验")
		}
		if p.Action == "start" {
			if inst.StatusCode != api.Running || inst.Config[MetaInitState] != InitReady {
				return nil // 启动/补做初始化未完成：保留 RUNNING，续做入口推进
			}
			result := map[string]any{
				"instance_id": inst.Config[MetaInstanceID], "project": p.Project, "name": p.Name,
				"action": "start", "status": "Running",
			}
			if st, err := e.client.InstanceState(ctx, p.Project, p.Name); err == nil {
				result["address"] = instanceIPv4(st)
			}
			rec.Status = StatusSucceeded
			rec.Error = ""
			rec.Result, _ = json.Marshal(result)
			rec.FinishedAt = time.Now()
			return e.store.UpsertExecution(rec)
		}
		want := api.Running
		if p.Action == "stop" {
			want = api.Stopped
		}
		if inst.StatusCode != want {
			return setUnknown("恢复核验：启停后置状态不符，结果不可核验")
		}
		rec.Status = StatusSucceeded
		rec.Error = ""
		rec.Result, _ = json.Marshal(map[string]any{
			"instance_id": inst.Config[MetaInstanceID], "project": p.Project, "name": p.Name,
			"action": p.Action, "status": powerStatusAfter(p.Action),
		})
		rec.FinishedAt = time.Now()
		return e.store.UpsertExecution(rec)
	}
	return nil
}

// finalizeRecoveredCreate 创建恢复收尾：实际状态确认完成（init_state=
// ready + 任务归属）后重建结果（账户/Host 公钥/地址，供 Controller 生成
// SSH 期望配置）并补登期望快照（步骤 12 完成；失败不阻断终态，记日志）。
func (e *Executor) finalizeRecoveredCreate(ctx context.Context, rec *ExecutionRecord, inst *api.Instance, project, name string) error {
	if err := e.saveExpected(ctx, project, name); err != nil {
		slog.Warn("executor: 恢复核验期望快照登记失败", "job_id", rec.JobID, "error", err)
	}
	instanceID, _, cv := metadataOf(inst.Config)
	result := map[string]any{
		"instance_id": instanceID, "project": project, "name": name,
		"status": inst.Status, "config_version": cv,
	}
	if acct, _, err := accountFromMeta(inst.Config); err == nil {
		result["account"] = acct
	}
	if keys, err := e.collectHostKeys(ctx, project, name); err == nil && len(keys) > 0 {
		result["host_public_keys"] = keys
	}
	if st, err := e.client.InstanceState(ctx, project, name); err == nil {
		result["address"] = instanceIPv4(st)
	}
	rec.Status = StatusSucceeded
	rec.Error = ""
	rec.Result, _ = json.Marshal(result)
	rec.FinishedAt = time.Now()
	return e.store.UpsertExecution(rec)
}

// lastStepOK 返回执行记录中指定步骤最近一次是否成功（恢复判定清理阶段用）。
func lastStepOK(rec *ExecutionRecord, step string) bool {
	var steps []ExecutionStep
	if len(rec.Steps) == 0 || json.Unmarshal(rec.Steps, &steps) != nil {
		return false
	}
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].Step == step {
			return steps[i].OK
		}
	}
	return false
}

// continueIfPending 多步种类未决记录续做入口（复查 M4，对账驱动）：
// 创建 → CreateInstance（存在性复核 + 任务归属核验保证幂等续做，规格
// §4 步骤 4；无操作 ID 的未决记录不再永久滞留 RUNNING）；启停 start →
// 补做初始化续做。同步卷种类（F13 复查 M2）无 Incus 操作 ID 可核验，
// 经执行路径新鲜实际状态复核续做：创建存在性 + 任务归属辨别；删除
// 404 幂等成功/存在且归属相符未引用才提交；调整绝对值写入幂等。
// 执行路径自行持锁；在途执行持锁时短暂等待后放弃（下轮重试）。
// 实例删除/重建/启停 stop/restart 结果未明禁止重提交（设计 §2.4），
// 不续做，保留待对账核验。
func (e *Executor) continueIfPending(ctx context.Context, jobID string) {
	if e.locks == nil {
		return
	}
	rec, err := e.store.Execution(jobID)
	if err != nil || rec == nil || rec.Terminal() {
		return
	}
	timeout := e.cfg.OperationTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch rec.Kind {
	case KindInstanceCreate:
		var p CreateInstanceParams
		if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil {
			return
		}
		e.CreateInstance(cctx, rec.JobID, p, rec.ConfigVersion)
	case KindInstancePower:
		var p PowerParams
		if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil || p.Action != "start" {
			return
		}
		e.continuePowerStart(cctx, rec, p)
	case KindVolumeCreate:
		var p CreateVolumeParams
		if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil {
			return
		}
		e.CreateVolume(cctx, rec.JobID, p, rec.ConfigVersion)
	case KindVolumeDelete:
		var p DeleteVolumeParams
		if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil {
			return
		}
		e.DeleteVolume(cctx, rec.JobID, p)
	case KindVolumeResize:
		var p ResizeVolumeParams
		if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil {
			return
		}
		e.ResizeVolume(cctx, rec.JobID, p, rec.ConfigVersion)
	case KindProjectProvision:
		var p ProjectProvisionParams
		if len(rec.Intent) == 0 || json.Unmarshal(rec.Intent, &p) != nil {
			return
		}
		e.ProvisionProject(cctx, rec.JobID, p)
	}
}

// continuePowerStart 启停 start 未决记录续做：实例已运行（start 操作
// 成功）而补做初始化/收尾未完成时，持锁复核归属后补做初始化并收尾
// （与 PowerInstance 共用 startReinitAndFinish）。状态异常保留 RUNNING。
func (e *Executor) continuePowerStart(ctx context.Context, rec *ExecutionRecord, p PowerParams) {
	refs := []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}}
	if p.Volume != nil {
		refs = append(refs, ResourceRef{Kind: KindVolume, ID: p.Volume.lockID(p.Project)})
	}
	release, err := e.locks.Acquire(ctx, rec.JobID, refs)
	if err != nil {
		return
	}
	defer release()
	fresh, err := e.store.Execution(rec.JobID)
	if err != nil || fresh == nil || fresh.Terminal() {
		return
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return
	}
	if VerifyOwnership(inst.Config, p.InstanceID) != nil {
		return
	}
	if inst.StatusCode != api.Running {
		return // 状态异常：保留 RUNNING 待对账
	}
	e.startReinitAndFinish(ctx, fresh, p, inst)
}

// reverifyLoop 周期再核验未决执行记录（复查 M10：启动时仍在运行、其后
// 才完成的操作记录不得滞留 running 至下次重启）。间隔同库存周期。
func (e *Executor) reverifyLoop(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.InventoryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.reverifyPending(ctx); err != nil {
				slog.Warn("executor: 周期再核验未决记录失败", "error", err)
			}
		}
	}
}

// reverifyPending 再核验全部未决记录。持锁协调（设计 §4.3）：按执行意图
// 提取可能涉及的资源锁（超集），短暂尝试获取——锁被持有说明该目标有在途
// 执行（F12/F13 全程持锁），跳过待下轮，避免与在途执行竞争写记录；获取
// 成功后重读记录（可能已被刚释放锁的执行终态化）再核验。无意图记录
// （早期测试/遗留）不可能在途执行，直接核验。
func (e *Executor) reverifyPending(ctx context.Context) error {
	pending, err := e.store.PendingExecutions()
	if err != nil {
		return err
	}
	for _, rec := range pending {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		refs := intentLockRefs(rec.Intent)
		if len(refs) > 0 && e.locks != nil {
			tryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			release, err := e.locks.Acquire(tryCtx, rec.JobID, refs)
			cancel()
			if err != nil {
				continue // 在途执行持有锁：跳过待下轮
			}
			fresh, err := e.store.Execution(rec.JobID)
			if err == nil && fresh != nil && !fresh.Terminal() && fresh.OperationID != "" {
				err = e.verifyPendingRecord(ctx, fresh)
			}
			release()
			if err != nil {
				slog.Warn("executor: 周期再核验失败（保留记录）", "job_id", rec.JobID, "error", err)
				continue
			}
			// 复查 M4：多步种类未决记录续做入口（执行路径自行持锁）。
			e.continueIfPending(ctx, rec.JobID)
			continue
		}
		if rec.OperationID != "" {
			if err := e.verifyPendingRecord(ctx, rec); err != nil {
				slog.Warn("executor: 周期再核验失败（保留记录）", "job_id", rec.JobID, "error", err)
				continue
			}
		}
		e.continueIfPending(ctx, rec.JobID)
	}
	return nil
}

// intentLockRefs 从执行意图提取可能涉及的资源锁超集（实例/卷/GPU，覆盖
// 各执行面持锁集合；Acquire 内部去重排序）。解析失败返回空。
func intentLockRefs(intent []byte) []ResourceRef {
	var p struct {
		Project  string       `json:"project"`
		Name     string       `json:"name"`
		Pool     string       `json:"pool"`
		Volume   *VolumeRef   `json:"volume"`
		Instance *InstanceRef `json:"instance"`
		DeviceID string       `json:"device_id"`
		GPUID    string       `json:"gpu_id"`
	}
	if len(intent) == 0 || json.Unmarshal(intent, &p) != nil {
		return nil
	}
	var refs []ResourceRef
	addInst := func(project, name string) {
		if project != "" && name != "" {
			refs = append(refs, ResourceRef{Kind: KindInstance, ID: project + "/" + name})
		}
	}
	addVol := func(pool, project, name string) {
		if pool != "" && project != "" && name != "" {
			refs = append(refs, ResourceRef{Kind: KindVolume, ID: pool + "/" + project + "/" + name})
		}
	}
	addInst(p.Project, p.Name)
	addVol(p.Pool, p.Project, p.Name)
	if p.Volume != nil {
		addVol(p.Volume.Pool, p.Project, p.Volume.Name)
	}
	if p.Instance != nil {
		addInst(p.Instance.Project, p.Instance.Name)
	}
	if p.DeviceID != "" {
		refs = append(refs, ResourceRef{Kind: KindGPU, ID: p.DeviceID})
	}
	if p.GPUID != "" {
		refs = append(refs, ResourceRef{Kind: KindGPU, ID: p.GPUID})
	}
	return refs
}
