package executor

import (
	"context"
	"fmt"
	"strconv"

	"github.com/lxc/incus/v7/shared/api"
)

// 实例资源调整执行（设计 §5.2，任务 F13；规格 docs/specs/F13-storage-resources.md）：
// CPU/内存运行时提交（limits.cpu/limits.memory liveupdate，核验实际生效值）；
// 根盘停机核验后调整（root disk size）。Limit-only 绝对值写入，config_version
// 为平台递增后的新目标版本（checkResizeVersion 守卫回退）。Execute kind=
// instance_resize 与专用 RPC（ResizeInstanceCPU/Memory/RootDisk）共用本实现。

// 任务种类（与 F05 jobs.kind 一致）。
const KindInstanceResize = "instance_resize"

// InstanceResizeParams 为实例资源调整执行参数（至少一项；指针 nil=不调整）。
// Volume 为关联卷（磁盘调整时锁定，与 F05 冲突键一致）。
type InstanceResizeParams struct {
	InstanceID        string     `json:"instance_id"`
	Project           string     `json:"project"`
	Name              string     `json:"name"`
	CPULimit          *int64     `json:"cpu_limit,omitempty"`
	MemoryLimitBytes  *int64     `json:"memory_limit_bytes,omitempty"`
	RootDiskSizeBytes *int64     `json:"root_disk_size_bytes,omitempty"`
	Volume            *VolumeRef `json:"volume,omitempty"`
}

// ResizeInstance 调整实例 CPU/内存/根盘（按请求项）；持锁 + 新鲜归属/版本核验，
// 磁盘调整须停机。CPU/内存运行时提交并核验实际生效值；根盘停机调整后核验。
func (e *Executor) ResizeInstance(ctx context.Context, jobID string, p InstanceResizeParams, configVersion int64) *Outcome {
	if !validUUID(jobID) || !validUUID(p.InstanceID) {
		return failedOutcome(fmt.Errorf("%w: job_id/instance_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if p.Project == "" || !instanceNameRE.MatchString(p.Name) {
		return failedOutcome(fmt.Errorf("%w: project 必填、实例名非法", ErrCondition), false)
	}
	if p.CPULimit == nil && p.MemoryLimitBytes == nil && p.RootDiskSizeBytes == nil {
		return failedOutcome(fmt.Errorf("%w: 至少指定一项调整", ErrCondition), false)
	}
	if (p.CPULimit != nil && *p.CPULimit <= 0) ||
		(p.MemoryLimitBytes != nil && *p.MemoryLimitBytes <= 0) ||
		(p.RootDiskSizeBytes != nil && *p.RootDiskSizeBytes <= 0) {
		return failedOutcome(fmt.Errorf("%w: 资源上限必须为正", ErrCondition), false)
	}
	if configVersion < 0 {
		return failedOutcome(fmt.Errorf("%w: config_version 不得为负", ErrCondition), false)
	}
	if err := validateVolumeRef(p.Volume); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}}
	if p.RootDiskSizeBytes != nil && p.Volume != nil {
		refs = append(refs, ResourceRef{Kind: KindVolume, ID: p.Volume.lockID(p.Project)})
	}
	release, err := e.locks.Acquire(ctx, jobID, refs)
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	rec, err := e.newRecord(jobID, KindInstanceResize, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "调整读取实例失败: "+err.Error(), false)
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
	// 磁盘调整须停机（设计 §5.2，执行前重新核验运行状态）。
	if p.RootDiskSizeBytes != nil {
		if err := VerifyStopped(inst); err != nil {
			return e.finish(rec, StatusFailed, nil, "磁盘调整前置不满足: "+err.Error(), false)
		}
	}
	e.recordStep(rec, "precheck", true, "")

	// 读-改-写配置/设备（保留其余字段），写入新期望版本。
	cfg := make(map[string]string, len(inst.Config)+3)
	for k, v := range inst.Config {
		cfg[k] = v
	}
	devices := make(map[string]map[string]string, len(inst.Devices))
	for k, v := range inst.Devices {
		devices[k] = v
	}
	if p.CPULimit != nil {
		cfg["limits.cpu"] = strconv.FormatInt(*p.CPULimit, 10)
	}
	if p.MemoryLimitBytes != nil {
		cfg["limits.memory"] = strconv.FormatInt(*p.MemoryLimitBytes, 10)
	}
	if p.RootDiskSizeBytes != nil {
		root, ok := devices["root"]
		if !ok || root["type"] != "disk" || root["path"] != "/" {
			return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: 根盘设备缺失或非根盘", ErrCondition), false)
		}
		newRoot := make(map[string]string, len(root))
		for k, v := range root {
			newRoot[k] = v
		}
		newRoot["size"] = strconv.FormatInt(*p.RootDiskSizeBytes, 10)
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
		e.recordStep(rec, "resize", false, err.Error())
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "资源调整提交结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "资源调整提交失败: "+err.Error(), false)
	}
	if uncertain, err := e.waitOp(ctx, rec, op, "resize"); err != nil {
		if uncertain {
			return e.finish(rec, StatusRunning, nil, "资源调整结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "资源调整操作失败（后端实际结果）: "+err.Error(), true)
	}

	// 核验实际生效值（配置为上限权威记录；运行中 CPU/内存 liveupdate 生效）。
	inst, err = e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusRunning, nil, "调整后核验读取结果不明: "+err.Error(), true)
	}
	if p.CPULimit != nil && inst.Config["limits.cpu"] != strconv.FormatInt(*p.CPULimit, 10) {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: CPU 上限未生效（实际 %q）", ErrCondition, inst.Config["limits.cpu"]), true)
	}
	if p.MemoryLimitBytes != nil && inst.Config["limits.memory"] != strconv.FormatInt(*p.MemoryLimitBytes, 10) {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: 内存上限未生效（实际 %q）", ErrCondition, inst.Config["limits.memory"]), true)
	}
	if p.RootDiskSizeBytes != nil && inst.Devices["root"]["size"] != strconv.FormatInt(*p.RootDiskSizeBytes, 10) {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: 根盘容量未生效（实际 %q）", ErrCondition, inst.Devices["root"]["size"]), true)
	}
	if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	result := map[string]any{
		"instance_id": p.InstanceID, "project": p.Project, "name": p.Name, "config_version": configVersion,
	}
	if p.CPULimit != nil {
		result["cpu_limit"] = *p.CPULimit
	}
	if p.MemoryLimitBytes != nil {
		result["memory_limit_bytes"] = *p.MemoryLimitBytes
	}
	if p.RootDiskSizeBytes != nil {
		result["root_disk_size_bytes"] = *p.RootDiskSizeBytes
	}
	return e.finish(rec, StatusSucceeded, result, "", true)
}
