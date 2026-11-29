package executor

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/lxc/incus/v7/shared/api"
)

// 失败清理（设计 §7.3）、重建（§7.4）、启停/重启（§5.2/§4.3）。
// 判定树与核验点见 docs/specs/F12-instance-lifecycle.md §5/§8/§9。

// --- 失败清理 / 删除（设计 §7.3/§6.3）---

// CleanupCreatedInstance 仅清理创建 Job 元数据确认的实例及根盘；预先
// 创建的独立卷保留并核验。creationJobID 为原创建 Job（清理范围限定）。
func (e *Executor) CleanupCreatedInstance(ctx context.Context, jobID string, p CleanupParams) *Outcome {
	if !validUUID(jobID) || !validUUID(p.CreationJobID) {
		return failedOutcome(fmt.Errorf("%w: job_id/creation_job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if p.Project == "" || !instanceNameRE.MatchString(p.Name) {
		return failedOutcome(fmt.Errorf("%w: project 必填、实例名非法", ErrCondition), false)
	}
	if p.InstanceID != "" && !validUUID(p.InstanceID) {
		return failedOutcome(fmt.Errorf("%w: instance_id 非法 UUID", ErrCondition), false)
	}
	if err := validateVolumeRef(p.Volume); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}}
	if p.Volume != nil {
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

	rec, err := e.newRecord(jobID, KindInstanceDelete, 0, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	cleaned, volumeRetained, alreadyAbsent, err := e.cleanupLocked(ctx, rec, p.Project, p.Name, p.CreationJobID, p.InstanceID, p.Volume)
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "清理结果不明（保留待对账）: "+err.Error(), rec.Submitted)
		}
		return e.finish(rec, StatusFailed, map[string]any{
			"cleaned": cleaned, "volume_retained": volumeRetained,
		}, err.Error(), rec.Submitted)
	}
	_ = e.store.DeleteExpected(KindInstance, p.Project, p.Name, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"instance_deleted": cleaned, "volume_retained": volumeRetained, "already_absent": alreadyAbsent,
		"project": p.Project, "name": p.Name,
	}, "", rec.Submitted)
}

// cleanupLocked 持锁清理判定树（规格 §5）：核对创建 Job 元数据 → 核验
// 非依赖挂载 → 停止仍运行实例 → 删除实例及根盘 → 核验卷保留。
// 返回 (已删除?, 卷保留?, 清理前已不存在?, 错误)。
func (e *Executor) cleanupLocked(ctx context.Context, rec *ExecutionRecord, project, name, creationJobID, instanceID string, vol *VolumeRef) (cleaned, volumeRetained, alreadyAbsent bool, err error) {
	inst, err := e.client.Instance(ctx, project, name)
	if err != nil {
		if IsNotFound(err) {
			// 已删除：核验卷仍在（幂等）。
			retained, verr := e.volumeRetained(ctx, project, vol)
			if verr != nil {
				return false, false, true, verr
			}
			e.recordStep(rec, "absent", true, "")
			return false, retained, true, nil
		}
		return false, false, false, fmt.Errorf("清理复核读取实例: %w", err)
	}
	// 1. 核对确由本创建 Job 创建（元数据 fail-closed）。
	if err := VerifyJobOwnership(inst.Config, creationJobID); err != nil {
		return false, false, false, fmt.Errorf("清理拒绝（非本创建 Job 对象）: %w", err)
	}
	if instanceID != "" {
		if err := VerifyOwnership(inst.Config, instanceID); err != nil {
			return false, false, false, fmt.Errorf("清理拒绝（归属不符）: %w", err)
		}
	}
	if err := VerifyManagedType(inst); err != nil {
		return false, false, false, err
	}
	// 2. 核验非依赖挂载（/home disk 设备引用与所选卷一致；防误删）。
	if err := verifyNonDependentMount(inst, vol); err != nil {
		return false, false, false, err
	}
	e.recordStep(rec, "ownership", true, "")
	// 3. 停止仍运行的实例。
	if inst.StatusCode != api.Stopped {
		op, err := e.client.UpdateInstanceState(ctx, project, name, api.InstanceStatePut{
			Action: "stop", Timeout: 30, Force: false,
		})
		if err != nil {
			return false, false, false, fmt.Errorf("清理停止提交失败: %w", err)
		}
		if _, err := e.waitOp(ctx, rec, op, "stop"); err != nil {
			return false, false, false, fmt.Errorf("清理停止操作失败: %w", err)
		}
	}
	// 4. 删除实例及根盘（独立卷不随删）。
	op, err := e.client.DeleteInstance(ctx, project, name)
	if err != nil {
		return false, false, false, fmt.Errorf("删除实例提交失败: %w", err)
	}
	if _, err := e.waitOp(ctx, rec, op, "delete"); err != nil {
		return false, false, false, fmt.Errorf("删除实例操作失败: %w", err)
	}
	// 5. 核验：实例已删除 + 卷保留。
	if _, err := e.client.Instance(ctx, project, name); err == nil {
		return false, false, false, fmt.Errorf("%w: 删除后实例仍存在", ErrCondition)
	} else if !IsNotFound(err) {
		return false, false, false, fmt.Errorf("删除后核验读取实例: %w", err)
	}
	retained, err := e.volumeRetained(ctx, project, vol)
	if err != nil {
		return true, false, false, err
	}
	e.recordStep(rec, "delete", true, "")
	return true, retained, false, nil
}

// verifyNonDependentMount 核验 /home 为非依赖卷挂载（disk pool+source
// 引用所选 custom 卷）；有 home 设备但无卷引用/不符 → 拒绝删除。
func verifyNonDependentMount(inst *api.Instance, vol *VolumeRef) error {
	d, hasHome := inst.Devices["home"]
	if !hasHome {
		if vol != nil {
			return fmt.Errorf("%w: 期望卷挂载缺失（/home 设备不存在）", ErrCondition)
		}
		return nil
	}
	if vol == nil {
		return fmt.Errorf("%w: 实例存在 /home 设备但清理参数未提供卷引用（无法核验非依赖挂载）", ErrCondition)
	}
	if d["type"] != "disk" || d["pool"] != vol.Pool || d["source"] != vol.Name || d["path"] != "/home" {
		return fmt.Errorf("%w: /home 挂载与所选卷引用不符（非依赖核验失败）: %v", ErrCondition, d)
	}
	return nil
}

// volumeRetained 核验独立卷仍存在（清理后卷数据与归属保留，设计 §7.3）。
func (e *Executor) volumeRetained(ctx context.Context, project string, vol *VolumeRef) (bool, error) {
	if vol == nil {
		return true, nil
	}
	if _, err := e.client.Volume(ctx, vol.Pool, project, vol.Name); err != nil {
		if IsNotFound(err) {
			return false, fmt.Errorf("%w: 清理后独立卷丢失（应保留）: %s/%s", ErrCondition, vol.Pool, vol.Name)
		}
		return false, fmt.Errorf("清理后核验卷: %w", err)
	}
	return true, nil
}

// cleanupCreated 创建失败自动清理入口（原创建 Job，持同一锁调用）。
// 复用调用方执行记录 rec（复查 M9）：另读副本写步骤会被外层 finish 以
// 原 rec 覆盖回写，丢失清理步骤与删除操作 ID；读库失败时以空记录 upsert
// 还会瞬态清空原记录。同一 rec 指针贯穿清理与收尾，步骤/操作 ID 完整。
func (e *Executor) cleanupCreated(ctx context.Context, rec *ExecutionRecord, project, name, creationJobID, instanceID string, vol *VolumeRef) (cleaned, volumeRetained bool, err error) {
	cleaned, volumeRetained, _, err = e.cleanupLocked(ctx, rec, project, name, creationJobID, instanceID, vol)
	return cleaned, volumeRetained, err
}

// --- 重建（设计 §7.4）---

// RebuildInstance 停机后以原镜像指纹原生 rebuild 根盘；沿用实例标识/
// Project/设备/上限/原卷；完成后保持停止，init_state=pending（下次启动
// 核验/补做初始化）。重建前置状态核验供 Controller 撤下 Warpgate（F15）。
func (e *Executor) RebuildInstance(ctx context.Context, jobID string, p RebuildParams, configVersion int64) *Outcome {
	if !validUUID(jobID) || !validUUID(p.InstanceID) {
		return failedOutcome(fmt.Errorf("%w: job_id/instance_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if p.Project == "" || !instanceNameRE.MatchString(p.Name) || !fingerprintRE.MatchString(p.ImageFingerprint) {
		return failedOutcome(fmt.Errorf("%w: project/实例名/镜像指纹非法", ErrCondition), false)
	}
	// 复查 M6：config_version 须为正——分发读库失败/缺省字段携带 0 时
	// 不得跳过严格相等核验并把元数据版本清零（版本链破坏后后续操作全拒）。
	if configVersion <= 0 {
		return failedOutcome(fmt.Errorf("%w: config_version 须为正（rebuild 严格相等核验）", ErrCondition), false)
	}
	if err := validateVolumeRef(p.Volume); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}}
	if p.Volume != nil {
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

	rec, err := e.newRecord(jobID, KindInstanceRebuild, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "重建读取实例失败: "+err.Error(), false)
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
	// 停机前置（运行中/过渡态拒绝，设计 §7.4）。
	if err := VerifyStopped(inst); err != nil {
		return e.finish(rec, StatusFailed, nil, "重建前置不满足: "+err.Error(), false)
	}
	// 原卷挂载引用完整（沿用原独立卷）。
	if err := verifyNonDependentMount(inst, p.Volume); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	// 原镜像记录核验（元数据留档与请求指纹一致，原样重建）。
	if recorded := inst.Config[MetaImageFingerprint]; recorded != "" && recorded != p.ImageFingerprint {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: 元数据原镜像指纹 %s 与请求 %s 不符", ErrCondition, recorded, p.ImageFingerprint), false)
	}
	preState := instanceSnapshot(inst.Config, inst.Devices)
	e.recordStep(rec, "precheck", true, "")

	// 原镜像可用性（default project 缓存；不可用报告实际阻断原因）。
	if _, err := e.client.Image(ctx, p.ImageFingerprint); err != nil {
		if IsNotFound(err) {
			return e.finish(rec, StatusFailed, nil,
				fmt.Sprintf("%s: 原镜像不可用（指纹 %s 未在本地缓存）", ErrCondition, p.ImageFingerprint), false)
		}
		return e.finish(rec, StatusFailed, nil, "核验原镜像失败: "+err.Error(), false)
	}
	e.recordStep(rec, "image", true, "")

	op, err := e.client.RebuildInstance(ctx, p.Project, p.Name, api.InstanceRebuildPost{
		Source: api.InstanceSource{Type: "image", Fingerprint: p.ImageFingerprint},
	})
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "重建提交结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "重建提交失败: "+err.Error(), false)
	}
	if uncertain, err := e.waitOp(ctx, rec, op, "rebuild"); err != nil {
		if uncertain {
			return e.finish(rec, StatusRunning, nil, "重建结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "重建操作失败（记在原实例操作结果）: "+err.Error(), true)
	}

	// 重建后保持停止（核验实际状态）。
	inst, err = e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusRunning, nil, "重建后核验读取结果不明: "+err.Error(), true)
	}
	if err := VerifyStopped(inst); err != nil {
		return e.finish(rec, StatusFailed, nil, "重建后状态异常: "+err.Error(), true)
	}
	// 复查 M6：写入前对新鲜读取再次核验 config_version 严格相等（入口
	// 核验与写入之间隔着 rebuild 操作窗口，防版本漂移/清零）。
	fresh, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "重建写入前核验读取结果不明: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "重建写入前核验读取失败: "+err.Error(), true)
	}
	if err := VerifyConfigVersion(fresh.Config, configVersion); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	// init_state=pending（下次启动补做初始化）；config_version 核验相等
	// 后保留（F05 rebuild 受理不递增版本）。
	if err := e.updateInstanceConfig(ctx, p.Project, p.Name, func(cfg map[string]string) {
		cfg[MetaInitState] = InitPending
		cfg[MetaConfigVersion] = fmt.Sprintf("%d", configVersion)
		cfg[MetaImageFingerprint] = p.ImageFingerprint
	}); err != nil {
		// 复查 M5：读取/提交/等待传输错误与 ctx 取消/超时属结果不明，
		// 保留 RUNNING 待对账；一律 FAILED 会使 init_state 仍 ready，
		// 下次启动跳过补做初始化（根盘已替换但无账户/公钥）。
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "重建后登记元数据结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "重建后登记元数据失败: "+err.Error(), true)
	}
	if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
		return e.saveExpectedFailure(ctx, rec, err)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"instance_id": p.InstanceID, "project": p.Project, "name": p.Name,
		"status": "Stopped", "image_fingerprint": p.ImageFingerprint,
		"config_version": configVersion, "pre_state": json.RawMessage(preState),
	}, "", true)
}

// --- 启停/重启（设计 §5.2/§4.3）---

// PowerInstance 启停/重启：持锁 + 新鲜归属/类型/config_version/状态核验；
// start 另锁卷并核验原卷实际挂载，init_state=pending 时补做初始化
// （重建后启动，设计 §7.4）；停机保留配置上限与 GPU 授权（不触碰配置）。
func (e *Executor) PowerInstance(ctx context.Context, jobID string, p PowerParams, configVersion int64) *Outcome {
	if !validUUID(jobID) || !validUUID(p.InstanceID) {
		return failedOutcome(fmt.Errorf("%w: job_id/instance_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if p.Project == "" || !instanceNameRE.MatchString(p.Name) {
		return failedOutcome(fmt.Errorf("%w: project 必填、实例名非法", ErrCondition), false)
	}
	if p.Action != "start" && p.Action != "stop" && p.Action != "restart" {
		return failedOutcome(fmt.Errorf("%w: 未知动作 %q", ErrCondition, p.Action), false)
	}
	// 复查 M6：config_version 须为正（power 严格相等核验，拒绝无版本请求）。
	if configVersion <= 0 {
		return failedOutcome(fmt.Errorf("%w: config_version 须为正（power 严格相等核验）", ErrCondition), false)
	}
	if err := validateVolumeRef(p.Volume); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}}
	if p.Action == "start" && p.Volume != nil {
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

	rec, err := e.newRecord(jobID, KindInstancePower, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "读取实例失败: "+err.Error(), false)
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
	switch p.Action {
	case "start":
		if err := VerifyStopped(inst); err != nil {
			return e.finish(rec, StatusFailed, nil, "启动前置不满足: "+err.Error(), false)
		}
	case "stop", "restart":
		if err := VerifyRunning(inst); err != nil {
			return e.finish(rec, StatusFailed, nil, "操作前置不满足: "+err.Error(), false)
		}
	}
	e.recordStep(rec, "precheck", true, "")

	op, err := e.client.UpdateInstanceState(ctx, p.Project, p.Name, api.InstanceStatePut{
		Action: p.Action, Timeout: 30, Force: false,
	})
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "提交结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "提交失败: "+err.Error(), false)
	}
	if uncertain, err := e.waitOp(ctx, rec, op, p.Action); err != nil {
		if uncertain {
			return e.finish(rec, StatusRunning, nil, "操作结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "操作失败: "+err.Error(), true)
	}

	// 后置核验。
	switch p.Action {
	case "start", "restart":
		if err := e.verifyRunningWithMount(ctx, p.Project, p.Name, p.Volume); err != nil {
			if uncertainErr(ctx, err) {
				return e.finish(rec, StatusRunning, nil, "后置核验结果不明: "+err.Error(), true)
			}
			return e.finish(rec, StatusFailed, nil, "后置核验失败: "+err.Error(), true)
		}
	case "stop":
		inst, err := e.client.Instance(ctx, p.Project, p.Name)
		if err != nil {
			return e.finish(rec, StatusRunning, nil, "停机后核验读取结果不明: "+err.Error(), true)
		}
		if err := VerifyStopped(inst); err != nil {
			return e.finish(rec, StatusFailed, nil, "停机后置核验失败: "+err.Error(), true)
		}
	}

	// start 收尾（补做初始化 + 结果上报）与恢复续做共用（复查 M4）。
	if p.Action == "start" {
		return e.startReinitAndFinish(ctx, rec, p, inst)
	}
	result := map[string]any{
		"instance_id": p.InstanceID, "project": p.Project, "name": p.Name,
		"action": p.Action, "status": powerStatusAfter(p.Action),
	}
	// F15：重启上报新鲜 SSH 地址（读取失败不阻断）。
	if p.Action == "restart" {
		if st, err := e.client.InstanceState(ctx, p.Project, p.Name); err == nil {
			result["address"] = instanceIPv4(st)
		}
	}
	return e.finish(rec, StatusSucceeded, result, "", true)
}

// startReinitAndFinish start 收尾：init_state!=ready 时补做初始化（原卷
// 挂载/UID/GID/账户/SSH 核验，§7.4）→ 置 ready → 期望快照 → 结果上报。
// PowerInstance 与崩溃恢复续做（复查 M4）共用；inst 为持锁新鲜读取。
// F15：补做初始化产生的新 Host 公钥随结果上报（Controller 登记后重新
// 生成 SSH 期望快照，恢复访问）。
func (e *Executor) startReinitAndFinish(ctx context.Context, rec *ExecutionRecord, p PowerParams, inst *api.Instance) *Outcome {
	var reinitKeys []HostKey
	if inst.Config[MetaInitState] != InitReady {
		acct, nodeKey, err := accountFromMeta(inst.Config)
		if err != nil {
			return e.finish(rec, StatusFailed, nil, "重建后初始化: "+err.Error(), true)
		}
		keys, err := e.initializeInstance(ctx, p.Project, p.Name, acct, nodeKey)
		if err != nil {
			if uncertainErr(ctx, err) {
				return e.finish(rec, StatusRunning, nil, "重建后初始化结果不明: "+err.Error(), true)
			}
			return e.finish(rec, StatusFailed, nil, "重建后初始化失败（记在原实例操作结果）: "+err.Error(), true)
		}
		if err := e.updateInstanceConfig(ctx, p.Project, p.Name, func(cfg map[string]string) {
			cfg[MetaInitState] = InitReady
		}); err != nil {
			// 复查 M5：结果不明保留 RUNNING（登记失败而记 FAILED 会
			// 使下次启动重复补做初始化或跳过核验）。
			if uncertainErr(ctx, err) {
				return e.finish(rec, StatusRunning, nil, "登记初始化状态结果不明（保留待对账）: "+err.Error(), true)
			}
			return e.finish(rec, StatusFailed, nil, "登记初始化状态失败: "+err.Error(), true)
		}
		if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
			return e.saveExpectedFailure(ctx, rec, err)
		}
		e.recordStep(rec, "reinit", true, "")
		reinitKeys = keys
	}
	result := map[string]any{
		"instance_id": p.InstanceID, "project": p.Project, "name": p.Name,
		"action": p.Action, "status": powerStatusAfter(p.Action),
	}
	// F15：启动上报新鲜 SSH 地址；补做初始化另上报新 Host 公钥
	//（供 Controller 生成 SSH 期望配置，设计 §7.2/§7.4）。读取失败不阻断。
	if st, err := e.client.InstanceState(ctx, p.Project, p.Name); err == nil {
		result["address"] = instanceIPv4(st)
	}
	if len(reinitKeys) > 0 {
		result["host_public_keys"] = reinitKeys
	}
	return e.finish(rec, StatusSucceeded, result, "", true)
}

func powerStatusAfter(action string) string {
	if action == "stop" {
		return "Stopped"
	}
	return "Running"
}
