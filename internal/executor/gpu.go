package executor

import (
	"context"
	"fmt"
	"strings"

	"github.com/lxc/incus/v7/shared/api"
)

// GPU 设备附加/移除执行（设计 §5.2，任务 F13；规格
// docs/specs/F13-storage-resources.md）：按物理设备授予，稳定标识→当前 PCI
// 映射解析（GetServerResources），gputype=physical 经 pci 定位（容器支持热更新）；
// NVIDIA 卡核验驱动与 nvidia.runtime 运行时配置。独占冲突由 Controller 受理层
// （F05）与分配关系保证，Executor 复核设备存在。设备名 gpu-<平台GPU UUID hex>
// 确定性命名的，附加/移除幂等。

// 任务种类（与 F05 jobs.kind 一致）。
const (
	KindGPUAssign   = "gpu_assign"
	KindGPUUnassign = "gpu_unassign"
)

// GPUAttachParams 为 GPU 附加执行参数。DeviceID 为稳定标识（NVIDIA UUID 或
// PCI 地址），Executor 解析当前 PCI 映射后附加设备。
type GPUAttachParams struct {
	InstanceID string `json:"instance_id"`
	Project    string `json:"project"`
	Name       string `json:"name"`
	GPUID      string `json:"gpu_id"`
	DeviceID   string `json:"device_id"`
}

// GPUDetachParams 为 GPU 移除执行参数。
type GPUDetachParams struct {
	InstanceID string `json:"instance_id"`
	Project    string `json:"project"`
	Name       string `json:"name"`
	GPUID      string `json:"gpu_id"`
	DeviceID   string `json:"device_id"`
}

// gpuDeviceName 由平台 GPU UUID 生成确定性设备名（gpu-<32hex>，≤64 字符，
// 实例内唯一；附加/移除与期望快照漂移覆盖共用）。
func gpuDeviceName(gpuID string) string {
	return "gpu-" + strings.ReplaceAll(gpuID, "-", "")
}

func validateGPUParams(instanceID, project, name, gpuID, deviceID string) error {
	if !validUUID(instanceID) || !validUUID(gpuID) {
		return fmt.Errorf("%w: instance_id/gpu_id 须为合法非 Nil UUID", ErrCondition)
	}
	if project == "" || !instanceNameRE.MatchString(name) {
		return fmt.Errorf("%w: project 必填、实例名非法", ErrCondition)
	}
	if deviceID == "" {
		return fmt.Errorf("%w: device_id（GPU 稳定标识）必填", ErrCondition)
	}
	return nil
}

// AttachGPU 解析稳定标识→当前 PCI 映射，复核设备/驱动存在后附加 physical GPU
// 设备（容器热更新）；NVIDIA 卡确保 nvidia.runtime=true（运行时库下次启动生效）。
func (e *Executor) AttachGPU(ctx context.Context, jobID string, p GPUAttachParams, configVersion int64) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if err := validateGPUParams(p.InstanceID, p.Project, p.Name, p.GPUID, p.DeviceID); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{
		{Kind: KindInstance, ID: p.Project + "/" + p.Name},
		{Kind: KindGPU, ID: p.DeviceID},
	}
	release, err := e.locks.Acquire(ctx, jobID, refs)
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	rec, err := e.newRecord(jobID, KindGPUAssign, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "GPU 附加读取实例失败: "+err.Error(), false)
	}
	if err := VerifyOwnership(inst.Config, p.InstanceID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := VerifyManagedType(inst); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := VerifyConfigVersion(inst.Config, configVersion); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	// 稳定标识→当前 PCI 映射解析 + 设备/驱动存在复核。
	card, found, err := e.resolveGPU(ctx, p.DeviceID)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if !found {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: GPU 设备不存在（稳定标识 %s 未匹配宿主机设备）", ErrCondition, p.DeviceID), false)
	}
	if card.Driver == "" && card.Nvidia == nil {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: GPU 驱动缺失（设备 %s 无内核驱动）", ErrCondition, p.DeviceID), false)
	}
	// NVIDIA UUID 缺失拒绝（运行时环境不完整）：proc 回退路径 UUID 恒空，
	// nvidia.runtime=true 时上游 startContainer 按 UUID 注入，缺失则启动
	// 确定性失败——附加将留下不可启动实例，fail-closed 拒绝（未提交）。
	if card.Nvidia != nil && card.Nvidia.UUID == "" {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: NVIDIA GPU UUID 缺失（设备 %s，运行时环境不完整，附加将致实例无法启动）", ErrCondition, p.DeviceID), false)
	}
	if card.PCIAddress == "" {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: GPU 无当前 PCI 映射（设备 %s）", ErrCondition, p.DeviceID), false)
	}
	e.recordStep(rec, "resolve", true, card.PCIAddress)

	devName := gpuDeviceName(p.GPUID)
	desiredDev := map[string]string{"type": "gpu", "gputype": "physical", "pci": card.PCIAddress}
	nvidia := card.Nvidia != nil
	runtimeSet := false
	if nvidia && inst.Config["nvidia.runtime"] != "true" {
		runtimeSet = true
	}
	// 已生效（设备与 NVIDIA 运行时配置均符）→ 幂等跳过提交。
	if deviceMatches(inst.Devices[devName], desiredDev) && (!nvidia || inst.Config["nvidia.runtime"] == "true") {
		if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
			return e.finish(rec, StatusFailed, nil, err.Error(), true)
		}
		e.recordStep(rec, "already", true, "")
		return e.finish(rec, StatusSucceeded, gpuAttachResult(p, card.PCIAddress, nvidia, false), "", true)
	}

	cfg := make(map[string]string, len(inst.Config)+1)
	for k, v := range inst.Config {
		cfg[k] = v
	}
	devices := make(map[string]map[string]string, len(inst.Devices)+1)
	for k, v := range inst.Devices {
		devices[k] = v
	}
	devices[devName] = desiredDev
	if runtimeSet {
		cfg["nvidia.runtime"] = "true"
	}
	op, err := e.client.UpdateInstance(ctx, p.Project, p.Name, api.InstancePut{
		Config: cfg, Devices: devices, Profiles: inst.Profiles,
		Description: inst.Description, Ephemeral: inst.Ephemeral, Architecture: inst.Architecture,
	})
	if err != nil {
		e.recordStep(rec, "attach", false, err.Error())
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "GPU 附加提交结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "GPU 附加提交失败: "+err.Error(), false)
	}
	if uncertain, err := e.waitOp(ctx, rec, op, "attach"); err != nil {
		if uncertain {
			return e.finish(rec, StatusRunning, nil, "GPU 附加结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "GPU 附加操作失败: "+err.Error(), true)
	}
	// 热更新核验：设备实际存在且 PCI 映射相符；NVIDIA 运行时配置已登记。
	inst, err = e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusRunning, nil, "GPU 附加后核验读取结果不明: "+err.Error(), true)
	}
	if !deviceMatches(inst.Devices[devName], desiredDev) {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: GPU 设备未生效（%s）", ErrCondition, devName), true)
	}
	if nvidia && inst.Config["nvidia.runtime"] != "true" {
		return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: nvidia.runtime 未生效", ErrCondition), true)
	}
	if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, gpuAttachResult(p, card.PCIAddress, nvidia, runtimeSet), "", true)
}

func gpuAttachResult(p GPUAttachParams, pci string, nvidia, runtimeSet bool) map[string]any {
	out := map[string]any{
		"instance_id": p.InstanceID, "gpu_id": p.GPUID, "device_id": p.DeviceID,
		"pci_address": pci, "device_name": gpuDeviceName(p.GPUID), "nvidia": nvidia,
	}
	if nvidia {
		// nvidia.runtime liveupdate=no：运行时库下次启动生效（设备本身已热更新）。
		out["nvidia_runtime_requires_restart"] = runtimeSet
	}
	return out
}

// deviceMatches 核验实际设备与期望一致（type/gputype/pci 逐键）。
func deviceMatches(actual, desired map[string]string) bool {
	if actual == nil {
		return false
	}
	for k, v := range desired {
		if actual[k] != v {
			return false
		}
	}
	return true
}

// DetachGPU 移除 GPU 设备（按确定性设备名）；设备已不存在幂等成功。移除后
// 核验设备消失。停机保留 GPU 授权语义由平台分配关系承担（本操作仅移除设备）。
func (e *Executor) DetachGPU(ctx context.Context, jobID string, p GPUDetachParams, configVersion int64) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if err := validateGPUParams(p.InstanceID, p.Project, p.Name, p.GPUID, p.DeviceID); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{
		{Kind: KindInstance, ID: p.Project + "/" + p.Name},
		{Kind: KindGPU, ID: p.DeviceID},
	}
	release, err := e.locks.Acquire(ctx, jobID, refs)
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	rec, err := e.newRecord(jobID, KindGPUUnassign, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "GPU 移除读取实例失败: "+err.Error(), false)
	}
	if err := VerifyOwnership(inst.Config, p.InstanceID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := VerifyManagedType(inst); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := VerifyConfigVersion(inst.Config, configVersion); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	devName := gpuDeviceName(p.GPUID)
	if _, ok := inst.Devices[devName]; !ok {
		if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
			return e.finish(rec, StatusFailed, nil, err.Error(), true)
		}
		e.recordStep(rec, "absent", true, "")
		return e.finish(rec, StatusSucceeded, map[string]any{
			"instance_id": p.InstanceID, "gpu_id": p.GPUID, "device_id": p.DeviceID,
			"device_name": devName, "already_absent": true,
		}, "", true)
	}
	devices := make(map[string]map[string]string, len(inst.Devices))
	for k, v := range inst.Devices {
		if k != devName {
			devices[k] = v
		}
	}
	op, err := e.client.UpdateInstance(ctx, p.Project, p.Name, api.InstancePut{
		Config: inst.Config, Devices: devices, Profiles: inst.Profiles,
		Description: inst.Description, Ephemeral: inst.Ephemeral, Architecture: inst.Architecture,
	})
	if err != nil {
		e.recordStep(rec, "detach", false, err.Error())
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "GPU 移除提交结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "GPU 移除提交失败: "+err.Error(), false)
	}
	if uncertain, err := e.waitOp(ctx, rec, op, "detach"); err != nil {
		if uncertain {
			return e.finish(rec, StatusRunning, nil, "GPU 移除结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "GPU 移除操作失败: "+err.Error(), true)
	}
	inst, err = e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusRunning, nil, "GPU 移除后核验读取结果不明: "+err.Error(), true)
	}
	if _, ok := inst.Devices[devName]; ok {
		return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: GPU 设备移除后仍存在", ErrCondition), true)
	}
	if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"instance_id": p.InstanceID, "gpu_id": p.GPUID, "device_id": p.DeviceID,
		"device_name": devName, "already_absent": false,
	}, "", true)
}
