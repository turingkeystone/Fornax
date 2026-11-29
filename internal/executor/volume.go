package executor

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/lxc/incus/v7/shared/api"
)

// 独立卷生命周期执行（设计 §6.3/§5.2，任务 F13；规格
// docs/specs/F13-storage-resources.md）：创建（容量上限）、删除（持卷锁核验
// Incus 实际引用，仅未使用可删）、调整（相关实例停止后，执行前重新核验运行
// 状态与卷引用；缩容按后端能力报告实际结果）。持锁 + 新鲜归属/版本核验 +
// 逐步执行记录 + 幂等辨别（executions[job_id]），沿用 F12 执行框架。

// 任务种类（与 F05 jobs.kind 一致）。
const (
	KindVolumeCreate = "volume_create"
	KindVolumeDelete = "volume_delete"
	KindVolumeResize = "volume_resize"
)

// InstanceRef 为实例节点本地引用（卷调整/GPU 操作的关联实例锁定与核验用）。
type InstanceRef struct {
	InstanceID string `json:"instance_id"`
	Project    string `json:"project"`
	Name       string `json:"name"`
}

func (r *InstanceRef) lockID() string { return r.Project + "/" + r.Name }

// CreateVolumeParams 为卷创建执行参数（节点执行参数 schema，规格 §5）。
// AllowedPools 为 Project 获准池名清单（空=不限制，默认允许本节点全部已登记池）。
type CreateVolumeParams struct {
	VolumeID     string   `json:"volume_id"`
	Project      string   `json:"project"`
	Pool         string   `json:"pool"`
	Name         string   `json:"name"`
	SizeBytes    int64    `json:"size_bytes"`
	AllowedPools []string `json:"allowed_pools,omitempty"`
}

// DeleteVolumeParams 为卷删除执行参数。
type DeleteVolumeParams struct {
	VolumeID string `json:"volume_id"`
	Project  string `json:"project"`
	Pool     string `json:"pool"`
	Name     string `json:"name"`
}

// ResizeVolumeParams 为卷容量调整执行参数。Instance 为当前关联实例（可选，
// 锁定与停机核验用）；执行前另按 Incus 实际引用（UsedBy）重新核验。
type ResizeVolumeParams struct {
	VolumeID  string       `json:"volume_id"`
	Project   string       `json:"project"`
	Pool      string       `json:"pool"`
	Name      string       `json:"name"`
	SizeBytes int64        `json:"size_bytes"`
	Instance  *InstanceRef `json:"instance,omitempty"`
}

func validateVolumeTarget(volumeID, project, pool, name string) error {
	if !validUUID(volumeID) {
		return fmt.Errorf("%w: volume_id 须为合法非 Nil UUID", ErrCondition)
	}
	if project == "" || pool == "" || !instanceNameRE.MatchString(name) {
		return fmt.Errorf("%w: project/pool 必填、卷名非法", ErrCondition)
	}
	return nil
}

// checkResizeVersion 调整类操作的版本守卫：分发版本为平台递增后的新目标
// 版本，实际元数据版本为旧基线。拒绝回退（实际 > 分发，说明更新版本已应用，
// 本次分发过期）；实际 <= 分发时允许应用绝对值并写入分发版本（Limit-only
// 绝对值写入对版本间隔幂等，规格 §5 解释项）。元数据缺失/非法 fail-closed
// 拒绝（规格 §8，与 VerifyConfigVersion 同口径；不得经 metadataOf 吞错放行）。
func checkResizeVersion(cfg map[string]string, dispatched int64) error {
	if dispatched <= 0 {
		return nil
	}
	raw, ok := cfg[MetaConfigVersion]
	if !ok || raw == "" {
		return fmt.Errorf("%w: %s 缺失", ErrVersionMismatch, MetaConfigVersion)
	}
	actual, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || actual < 0 {
		return fmt.Errorf("%w: %s=%q 非法", ErrVersionMismatch, MetaConfigVersion, raw)
	}
	if actual > dispatched {
		return fmt.Errorf("%w: 实际版本 %d 新于分发版本 %d（过期分发）", ErrVersionMismatch, actual, dispatched)
	}
	return nil
}

// --- 创建（设计 §6.3）---

// CreateVolume 创建独立 filesystem custom 卷并写入平台元数据；容量上限经
// size 配置（ZFS 默认 dataset quota，规格 §3）。获准池校验（AllowedPools）
// 与池存在性核验 fail-closed。
func (e *Executor) CreateVolume(ctx context.Context, jobID string, p CreateVolumeParams, configVersion int64) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if err := validateVolumeTarget(p.VolumeID, p.Project, p.Pool, p.Name); err != nil {
		return failedOutcome(err, false)
	}
	if p.SizeBytes <= 0 || configVersion < 0 {
		return failedOutcome(fmt.Errorf("%w: 容量须为正、config_version 不得为负", ErrCondition), false)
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

	rec, err := e.newRecord(jobID, KindVolumeCreate, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	// 获准池校验（执行侧，与受理同源；空清单=不限制）。
	if len(p.AllowedPools) > 0 && !containsString(p.AllowedPools, p.Pool) {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: 所选池 %s 不在 Project 获准清单内", ErrCondition, p.Pool), false)
	}
	// 池存在性核验（节点本地已登记池）。
	if _, err := e.client.Pool(ctx, p.Pool); err != nil {
		if IsNotFound(err) {
			return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: 存储池不存在: %s", ErrCondition, p.Pool), false)
		}
		return e.finish(rec, StatusFailed, nil, "核验存储池失败: "+err.Error(), false)
	}
	e.recordStep(rec, "pool", true, "")

	// 复核实际状态：已存在且本 Job 元数据确认 → 续做核验（崩溃恢复/重放）。
	vol, err := e.client.Volume(ctx, p.Pool, p.Project, p.Name)
	if err != nil && !IsNotFound(err) {
		return e.finish(rec, StatusFailed, nil, "复核卷状态失败: "+err.Error(), false)
	}
	created := false
	if vol != nil {
		if err := VerifyJobOwnership(vol.Config, jobID); err != nil {
			return e.finish(rec, StatusFailed, nil, "卷已存在且非本任务创建: "+err.Error(), false)
		}
		e.recordStep(rec, "recheck", true, "卷已由本 Job 创建，续做核验")
	} else {
		if err := e.client.CreateVolume(ctx, p.Pool, p.Project, api.StorageVolumesPost{
			StorageVolumePut: api.StorageVolumePut{Config: volumeCreateConfig(p, jobID, configVersion)},
			Name:             p.Name,
			Type:             "custom",
			ContentType:      "filesystem",
		}); err != nil {
			e.recordStep(rec, "create", false, err.Error())
			if uncertainErr(ctx, err) {
				return e.finish(rec, StatusRunning, nil, "卷创建提交结果不明（保留待对账）: "+err.Error(), true)
			}
			return e.finish(rec, StatusFailed, nil, "创建卷失败: "+err.Error(), false)
		}
		created = true
		e.recordStep(rec, "create", true, "")
	}

	// 收尾核验：容量上限与元数据实际生效。创建已同步成功，收尾读取的
	// 传输错误/取消属结果不明，保留 RUNNING 待对账（不得误判 FAILED 终态
	// 致中央状态失真与孤儿卷）。
	vol, err = e.client.Volume(ctx, p.Pool, p.Project, p.Name)
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "创建后核验读取结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "创建后核验读取卷失败: "+err.Error(), true)
	}
	if err := VerifyVolumeOwnership(vol.Config, p.VolumeID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	if got := vol.Config["size"]; got != strconv.FormatInt(p.SizeBytes, 10) {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: 卷容量未生效（实际 %q，期望 %d）", ErrCondition, got, p.SizeBytes), true)
	}
	if err := e.saveExpectedVolume(ctx, p.Pool, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"volume_id": p.VolumeID, "project": p.Project, "pool": p.Pool, "name": p.Name,
		"size_bytes": p.SizeBytes, "created": created, "config_version": configVersion,
	}, "", true)
}

func volumeCreateConfig(p CreateVolumeParams, jobID string, configVersion int64) map[string]string {
	return map[string]string{
		"size":            strconv.FormatInt(p.SizeBytes, 10),
		MetaVolumeID:      p.VolumeID,
		MetaJobID:         jobID,
		MetaConfigVersion: strconv.FormatInt(configVersion, 10),
	}
}

// --- 删除（设计 §6.3：仅未被使用的卷可删）---

// DeleteVolume 持卷锁核验 Incus 实际引用（UsedBy 为空），仅未使用可删；
// 删除后核验 404 并清除期望快照。归属不符/被引用一律拒绝（fail-closed）。
func (e *Executor) DeleteVolume(ctx context.Context, jobID string, p DeleteVolumeParams) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if err := validateVolumeTarget(p.VolumeID, p.Project, p.Pool, p.Name); err != nil {
		return failedOutcome(err, false)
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

	rec, err := e.newRecord(jobID, KindVolumeDelete, 0, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	vol, err := e.client.Volume(ctx, p.Pool, p.Project, p.Name)
	if err != nil {
		if IsNotFound(err) {
			_ = e.store.DeleteExpected(KindVolume, p.Project, p.Name, p.Pool)
			e.recordStep(rec, "absent", true, "")
			return e.finish(rec, StatusSucceeded, map[string]any{
				"volume_deleted": false, "already_absent": true, "project": p.Project, "pool": p.Pool, "name": p.Name,
			}, "", false)
		}
		return e.finish(rec, StatusFailed, nil, "删除复核读取卷失败: "+err.Error(), false)
	}
	if err := VerifyVolumeOwnership(vol.Config, p.VolumeID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	// Incus 实际引用核验：仅未被使用的卷可删（设计 §6.3）。
	if len(vol.UsedBy) > 0 {
		return e.finish(rec, StatusFailed, nil,
			fmt.Sprintf("%s: 卷仍被引用，不可删除: %s", ErrCondition, strings.Join(vol.UsedBy, ", ")), false)
	}
	e.recordStep(rec, "reference", true, "")

	if err := e.client.DeleteVolume(ctx, p.Pool, p.Project, p.Name); err != nil {
		e.recordStep(rec, "delete", false, err.Error())
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "卷删除结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "删除卷失败: "+err.Error(), true)
	}
	if _, err := e.client.Volume(ctx, p.Pool, p.Project, p.Name); err == nil {
		return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: 删除后卷仍存在", ErrCondition), true)
	} else if !IsNotFound(err) {
		// 删除已同步成功，核验读取的传输错误/取消属结果不明（与创建同口径）。
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "删除后核验读取结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.finish(rec, StatusFailed, nil, "删除后核验读取卷失败: "+err.Error(), true)
	}
	_ = e.store.DeleteExpected(KindVolume, p.Project, p.Name, p.Pool)
	e.recordStep(rec, "delete", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"volume_deleted": true, "already_absent": false, "project": p.Project, "pool": p.Pool, "name": p.Name,
	}, "", true)
}

// --- 调整（设计 §5.2：相关实例停止后调整）---

// ResizeVolume 持卷锁（关联实例另锁）重新核验运行状态与卷引用后调整容量；
// 缩容按后端能力报告实际结果（后端拒绝 → 失败保留新期望，表现为漂移）。
func (e *Executor) ResizeVolume(ctx context.Context, jobID string, p ResizeVolumeParams, configVersion int64) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if err := validateVolumeTarget(p.VolumeID, p.Project, p.Pool, p.Name); err != nil {
		return failedOutcome(err, false)
	}
	if p.SizeBytes <= 0 || configVersion < 0 {
		return failedOutcome(fmt.Errorf("%w: 容量须为正、config_version 不得为负", ErrCondition), false)
	}
	if p.Instance != nil && (p.Instance.Project == "" || !instanceNameRE.MatchString(p.Instance.Name)) {
		return failedOutcome(fmt.Errorf("%w: 关联实例引用非法", ErrCondition), false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{{Kind: KindVolume, ID: p.Pool + "/" + p.Project + "/" + p.Name}}
	if p.Instance != nil {
		refs = append(refs, ResourceRef{Kind: KindInstance, ID: p.Instance.lockID()})
	}
	release, err := e.locks.Acquire(ctx, jobID, refs)
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	rec, err := e.newRecord(jobID, KindVolumeResize, configVersion, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	vol, err := e.client.Volume(ctx, p.Pool, p.Project, p.Name)
	if err != nil {
		return e.finish(rec, StatusFailed, nil, "调整读取卷失败: "+err.Error(), false)
	}
	if err := VerifyVolumeOwnership(vol.Config, p.VolumeID); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	if err := checkResizeVersion(vol.Config, configVersion); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	// 执行前重新核验卷引用与关联实例运行状态（设计 §5.2 磁盘停机调整）。
	if err := e.verifyVolumeRefsStopped(ctx, p.Project, vol.UsedBy); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), false)
	}
	e.recordStep(rec, "precheck", true, "")

	if out := e.updateVolumeSize(ctx, rec, p.Pool, p.Project, p.Name, vol, p.SizeBytes, configVersion); out != nil {
		return out
	}
	if err := e.saveExpectedVolume(ctx, p.Pool, p.Project, p.Name); err != nil {
		return e.finish(rec, StatusFailed, nil, err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"volume_id": p.VolumeID, "project": p.Project, "pool": p.Pool, "name": p.Name,
		"size_bytes": p.SizeBytes, "config_version": configVersion,
	}, "", true)
}

// updateVolumeSize 读-改-写卷容量并核验实际生效（ResizeVolume 与卷漂移恢复
// 共用收尾段，规格 §4.4/§4.7）。返回非 nil Outcome 时调用方直接返回；nil
// 表示容量已实际生效，调用方继续期望快照登记。
//   - 结果不明（传输错误/取消）保留 RUNNING 待对账；
//   - 后端明确拒绝（如 ZFS 缩容低于实际占用）：FAILED（submitted=true，
//     result 含请求容量），期望保留新值表现为漂移；上游 ZFS clear-then-set
//     无回滚，拒绝后实际 quota 可能已清为 none（DB config 不可见），须重写
//     旧容量恢复强制并核验，恢复失败如实告警；
//   - dispatched<=0 不写 MetaConfigVersion（保留原值，不污染版本基线）。
func (e *Executor) updateVolumeSize(ctx context.Context, rec *ExecutionRecord, pool, project, name string, vol *api.StorageVolume, sizeBytes, configVersion int64) *Outcome {
	cfg := make(map[string]string, len(vol.Config)+1)
	for k, v := range vol.Config {
		cfg[k] = v
	}
	newSize := strconv.FormatInt(sizeBytes, 10)
	cfg["size"] = newSize
	if configVersion > 0 {
		cfg[MetaConfigVersion] = strconv.FormatInt(configVersion, 10)
	}
	volumeID := vol.Config[MetaVolumeID]
	if err := e.client.UpdateVolume(ctx, pool, project, name, api.StorageVolumePut{
		Config: cfg, Description: vol.Description,
	}); err != nil {
		e.recordStep(rec, "resize", false, err.Error())
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "卷容量提交结果不明（保留待对账）: "+err.Error(), true)
		}
		errMsg := "卷调整失败（后端实际结果）: " + err.Error()
		if vol.Config["size"] != newSize {
			if rerr := e.restoreVolumeSize(ctx, rec, pool, project, name, vol); rerr != nil {
				errMsg += "；旧容量上限恢复失败，卷容量强制可能已丢失，须人工处置: " + rerr.Error()
			}
		}
		return e.finish(rec, StatusFailed, map[string]any{
			"volume_id": volumeID, "requested_size_bytes": sizeBytes,
		}, errMsg, true)
	}
	// 核验实际生效容量。
	fresh, err := e.client.Volume(ctx, pool, project, name)
	if err != nil {
		return e.finish(rec, StatusRunning, nil, "调整后核验读取结果不明: "+err.Error(), true)
	}
	if got := fresh.Config["size"]; got != newSize {
		return e.finish(rec, StatusFailed, map[string]any{
			"volume_id": volumeID, "requested_size_bytes": sizeBytes, "actual_size": got,
		}, fmt.Sprintf("%s: 卷容量未按期望生效（实际 %q）", ErrCondition, got), true)
	}
	return nil
}

// restoreVolumeSize 容量变更被后端拒绝后重写旧配置恢复容量强制：上游 ZFS
// SetVolumeQuota 先清 quota/refquota/reservation/refreservation 为 none 再置
// 新值，置值被拒时无回滚（driver_zfs_volumes.go:2201-2225），实际容量强制
// 丢失而 DB config 仍显示旧值（平台不可见）。重写旧 size 触发驱动重新应用
// 旧配额（旧配额不低于占用，可应用），并重读核验；失败返回错误由调用方告警。
func (e *Executor) restoreVolumeSize(ctx context.Context, rec *ExecutionRecord, pool, project, name string, old *api.StorageVolume) error {
	cfg := make(map[string]string, len(old.Config))
	for k, v := range old.Config {
		cfg[k] = v
	}
	if err := e.client.UpdateVolume(ctx, pool, project, name, api.StorageVolumePut{
		Config: cfg, Description: old.Description,
	}); err != nil {
		e.recordStep(rec, "quota_restore", false, err.Error())
		return fmt.Errorf("重写旧容量: %w", err)
	}
	fresh, err := e.client.Volume(ctx, pool, project, name)
	if err != nil {
		e.recordStep(rec, "quota_restore", false, err.Error())
		return fmt.Errorf("恢复核验读取: %w", err)
	}
	if fresh.Config["size"] != old.Config["size"] {
		rerr := fmt.Errorf("恢复后容量 %q 与旧值 %q 不符", fresh.Config["size"], old.Config["size"])
		e.recordStep(rec, "quota_restore", false, rerr.Error())
		return rerr
	}
	e.recordStep(rec, "quota_restore", true, "")
	return nil
}

// verifyVolumeRefsStopped 核验卷的全部 Incus 实际引用实例均已停机（过渡态
// 一律拒绝）。引用 URL 解析实例名与 Project（缺省用卷所属 Project）。
func (e *Executor) verifyVolumeRefsStopped(ctx context.Context, volProject string, usedBy []string) error {
	for _, u := range usedBy {
		project, name, ok := parseInstanceURL(u, volProject)
		if !ok {
			return fmt.Errorf("%w: 卷引用非实例对象（无法核验停机）: %s", ErrCondition, u)
		}
		inst, err := e.client.Instance(ctx, project, name)
		if err != nil {
			return fmt.Errorf("核验卷引用实例 %s/%s: %w", project, name, err)
		}
		if err := VerifyStopped(inst); err != nil {
			return fmt.Errorf("%w: 卷关联实例 %s 未停机: %v", ErrCondition, name, err)
		}
	}
	return nil
}

// parseInstanceURL 从 UsedBy URL 解析实例 project/name（/1.0/instances/<name>
// [?project=<proj>]）；非实例 URL 返回 ok=false。
func parseInstanceURL(u, defaultProject string) (project, name string, ok bool) {
	path := u
	if i := strings.IndexByte(path, '?'); i >= 0 {
		query := path[i+1:]
		path = path[:i]
		for _, kv := range strings.Split(query, "&") {
			if strings.HasPrefix(kv, "project=") {
				defaultProject = strings.TrimPrefix(kv, "project=")
			}
		}
	}
	const prefix = "/1.0/instances/"
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	name = strings.TrimPrefix(path, prefix)
	if name == "" || strings.Contains(name, "/") {
		return "", "", false
	}
	return defaultProject, name, true
}

// saveExpectedVolume 以新鲜实际配置登记/推进卷期望快照（F11 §6 漂移覆盖）。
func (e *Executor) saveExpectedVolume(ctx context.Context, pool, project, name string) error {
	vol, err := e.client.Volume(ctx, pool, project, name)
	if err != nil {
		return fmt.Errorf("executor: 登记卷期望快照读取: %w", err)
	}
	_, _, cv := metadataOf(vol.Config)
	return e.store.SaveExpected(ExpectedConfig{
		Kind: KindVolume, Project: project, Name: name, Pool: pool,
		Snapshot: volumeSnapshot(vol.Config), ConfigVersion: cv,
	})
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
