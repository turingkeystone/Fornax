package executor

import (
	"context"
	"fmt"
	"strconv"

	"github.com/lxc/incus/v7/shared/api"
)

// 配置漂移恢复执行（设计 §4.2，任务 F13；规格 docs/specs/F13-storage-resources.md）：
// 管理员裁定恢复期望（F09 drift_restore 任务）后，Executor 把平台期望的资源
// 配置重新应用到实际对象。本功能恢复资源上限与容量（实例 limits.cpu/
// limits.memory/根盘容量；卷容量），不改动创建期固定项（镜像/账户/根盘池）
// 与 GPU 分配关系（另行管理）。恢复后写入分发 config_version 并推进期望快照。

// KindDriftRestore 为漂移恢复任务种类（与 F09 nodemgr.KindDriftRestore 一致）。
const KindDriftRestore = "drift_restore"

// DriftRestoreParams 为漂移恢复执行参数。ResourceKind ∈ instance/volume。
// 实例：CPULimit/MemoryLimitBytes 为期望上限（nil=期望无上限，移除）；
// RootDiskSizeBytes 为期望根盘容量。卷：SizeBytes 为期望容量。
type DriftRestoreParams struct {
	ResourceKind      string `json:"resource_kind"`
	InstanceID        string `json:"instance_id,omitempty"`
	VolumeID          string `json:"volume_id,omitempty"`
	Project           string `json:"project"`
	Name              string `json:"name"`
	Pool              string `json:"pool,omitempty"`
	CPULimit          *int64 `json:"cpu_limit,omitempty"`
	MemoryLimitBytes  *int64 `json:"memory_limit_bytes,omitempty"`
	RootDiskSizeBytes int64  `json:"root_disk_size_bytes,omitempty"`
	SizeBytes         int64  `json:"size_bytes,omitempty"`
}

// DriftRestore 按资源种类恢复期望资源配置（持锁 + 归属核验 + 版本守卫）。
func (e *Executor) DriftRestore(ctx context.Context, jobID string, p DriftRestoreParams, configVersion int64) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if p.Project == "" || !instanceNameRE.MatchString(p.Name) {
		return failedOutcome(fmt.Errorf("%w: project 必填、名称非法", ErrCondition), false)
	}
	if configVersion < 0 {
		return failedOutcome(fmt.Errorf("%w: config_version 不得为负", ErrCondition), false)
	}
	switch p.ResourceKind {
	case string(KindInstance):
		return e.driftRestoreInstance(ctx, jobID, p, configVersion)
	case string(KindVolume):
		return e.driftRestoreVolume(ctx, jobID, p, configVersion)
	default:
		return failedOutcome(fmt.Errorf("%w: 未知漂移资源种类 %q", ErrCondition, p.ResourceKind), false)
	}
}

func (e *Executor) driftRestoreInstance(ctx context.Context, jobID string, p DriftRestoreParams, configVersion int64) *Outcome {
	if !validUUID(p.InstanceID) {
		return failedOutcome(fmt.Errorf("%w: instance_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	release, err := e.locks.Acquire(ctx, jobID, []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}})
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	rec, err := e.newRecord(jobID, KindDriftRestore, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "漂移恢复读取实例失败: "+err.Error(), false)
	}
	if err := VerifyOwnership(inst.Config, p.InstanceID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := VerifyManagedType(inst); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := checkResizeVersion(inst.Config, configVersion); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	cfg := make(map[string]string, len(inst.Config)+3)
	for k, v := range inst.Config {
		cfg[k] = v
	}
	// 恢复 CPU/内存期望上限（nil=期望无上限，移除）。
	if p.CPULimit != nil {
		cfg["limits.cpu"] = strconv.FormatInt(*p.CPULimit, 10)
	} else {
		delete(cfg, "limits.cpu")
	}
	if p.MemoryLimitBytes != nil {
		cfg["limits.memory"] = strconv.FormatInt(*p.MemoryLimitBytes, 10)
	} else {
		delete(cfg, "limits.memory")
	}
	devices := make(map[string]map[string]string, len(inst.Devices))
	for k, v := range inst.Devices {
		devices[k] = v
	}
	// 恢复根盘容量（池为创建期固定项，不改动）。
	rootChanged := false
	rootSizeStr := strconv.FormatInt(p.RootDiskSizeBytes, 10)
	if p.RootDiskSizeBytes > 0 {
		root, ok := devices["root"]
		if !ok || root["type"] != "disk" || root["path"] != "/" {
			return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: 根盘设备缺失或非根盘", ErrCondition), false)
		}
		rootChanged = root["size"] != rootSizeStr
		// 根盘容量变更须停机（设计 §5.2，与 ResizeInstance 同口径）：运行中
		// 后端返回 ErrInUse，上游置 volatile.apply_quota 延迟到下次启动并
		// 假性成功，不得在运行中提交根盘容量恢复。
		if rootChanged {
			if err := VerifyStopped(inst); err != nil {
				return e.finish(rec, StatusFailed, nil, "漂移恢复根盘调整前置不满足: "+err.Error(), false)
			}
		}
		newRoot := make(map[string]string, len(root))
		for k, v := range root {
			newRoot[k] = v
		}
		newRoot["size"] = rootSizeStr
		devices["root"] = newRoot
	}
	// dispatched<=0（分发读库失败容忍值）不写版本，保留原基线（F13 复查 M4）。
	if configVersion > 0 {
		cfg[MetaConfigVersion] = strconv.FormatInt(configVersion, 10)
	}
	op, err := e.client.UpdateInstance(ctx, p.Project, p.Name, api.InstancePut{
		Config: cfg, Devices: devices, Profiles: inst.Profiles,
		Description: inst.Description, Ephemeral: inst.Ephemeral, Architecture: inst.Architecture,
	})
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "漂移恢复提交结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "漂移恢复提交失败: "+err.Error(), false)
	}
	if uncertain, err := e.waitOp(ctx, rec, op, "restore"); err != nil {
		if uncertain {
			return e.finish(rec, StatusRunning, nil, "漂移恢复结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "漂移恢复操作失败: "+err.Error(), true)
	}
	// 后置核验根盘容量实际生效：配置 size 为权威记录，另核验上游延迟
	// 应用标记（volatile.root.apply_quota，ErrInUse 延迟到下次启动语义），
	// 未实际生效不得登记期望快照假性消除漂移。
	if rootChanged {
		fresh, err := e.client.Instance(ctx, p.Project, p.Name)
		if err != nil {
			return e.finish(rec, StatusRunning, nil, "漂移恢复后核验读取结果不明: "+err.Error(), true)
		}
		if got := fresh.Devices["root"]["size"]; got != rootSizeStr {
			return e.finish(rec, StatusFailed, nil,
				fmt.Sprintf("%s: 根盘容量未生效（实际 %q）", ErrCondition, got), true)
		}
		if fresh.Config["volatile.root.apply_quota"] == "true" {
			return e.finish(rec, StatusFailed, nil,
				fmt.Sprintf("%s: 根盘容量被上游延迟到下次启动应用（volatile.root.apply_quota），未实际生效", ErrCondition), true)
		}
	}
	if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"resource_kind": KindInstance, "instance_id": p.InstanceID, "project": p.Project, "name": p.Name,
		"config_version": configVersion,
	}, "", true)
}

func (e *Executor) driftRestoreVolume(ctx context.Context, jobID string, p DriftRestoreParams, configVersion int64) *Outcome {
	if !validUUID(p.VolumeID) || p.Pool == "" {
		return failedOutcome(fmt.Errorf("%w: volume_id/pool 必填", ErrCondition), false)
	}
	if p.SizeBytes <= 0 {
		return failedOutcome(fmt.Errorf("%w: 卷期望容量须为正", ErrCondition), false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	release, err := e.locks.Acquire(ctx, jobID, []ResourceRef{{Kind: KindVolume, ID: p.Pool + "/" + p.Project + "/" + p.Name}})
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	rec, err := e.newRecord(jobID, KindDriftRestore, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	vol, err := e.client.Volume(ctx, p.Pool, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "漂移恢复读取卷失败: "+err.Error(), false)
	}
	if err := VerifyVolumeOwnership(vol.Config, p.VolumeID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := checkResizeVersion(vol.Config, configVersion); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	// 执行前重新核验卷引用与关联实例运行状态（设计 §5.2 磁盘停机调整，
	// 与 ResizeVolume 同口径）：运行中/过渡态/非实例引用一律拒绝（未提交）。
	if err := e.verifyVolumeRefsStopped(ctx, p.Project, vol.UsedBy); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	e.recordStep(rec, "precheck", true, "")
	// 共用收尾段：提交 + 结果不明分流 + 拒绝后 quota 恢复 + 实际容量核验
	// （失败 result 携带请求容量，与 ResizeVolume 对称）。
	if out := e.updateVolumeSize(ctx, rec, p.Pool, p.Project, p.Name, vol, p.SizeBytes, configVersion); out != nil {
		return out
	}
	if err := e.saveExpectedVolume(ctx, p.Pool, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"resource_kind": KindVolume, "volume_id": p.VolumeID, "project": p.Project, "pool": p.Pool, "name": p.Name,
		"size_bytes": p.SizeBytes, "config_version": configVersion,
	}, "", true)
}
