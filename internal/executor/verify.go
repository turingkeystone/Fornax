package executor

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/lxc/incus/v7/shared/api"
)

// 归属/类型/操作条件核验（设计 §4.1：Executor 单独核验目标的归属、类型
// 和操作条件；§4.3：依据实际配置校验更新版本）。元数据规范见
// docs/specs/F11-executor-base.md §3；写入逻辑属 F12（创建时写入）/F13。
// 全部核验 fail-closed：缺失或不符一律拒绝。

// 平台元数据键（Incus user.* 配置）。
const (
	MetaInstanceID    = "user.fornax.instance_id"    // 平台实例 UUID
	MetaJobID         = "user.fornax.job_id"         // 创建任务 job UUID（任务归属）
	MetaConfigVersion = "user.fornax.config_version" // 已应用期望配置版本（十进制整数）
	MetaVolumeID      = "user.fornax.volume_id"      // 平台卷 UUID（F13 写入）
)

// 核验拒绝原因（哨兵错误，调用方按类处置）。
var (
	ErrMetadataMissing   = errors.New("executor: 平台元数据缺失")
	ErrOwnershipMismatch = errors.New("executor: 目标归属不符")
	ErrTypeMismatch      = errors.New("executor: 目标类型不符（受管实例须为容器）")
	ErrVersionMismatch   = errors.New("executor: config_version 与实际配置不符")
	ErrCondition         = errors.New("executor: 操作条件不满足")
)

// VerifyOwnership 核验实例归属：实际配置元数据 user.fornax.instance_id 必须
// 存在且等于期望平台实例标识。
func VerifyOwnership(cfg map[string]string, wantInstanceID string) error {
	got, ok := cfg[MetaInstanceID]
	if !ok || got == "" {
		return fmt.Errorf("%w: %s", ErrMetadataMissing, MetaInstanceID)
	}
	if wantInstanceID == "" {
		return fmt.Errorf("%w: 期望实例标识为空", ErrOwnershipMismatch)
	}
	if got != wantInstanceID {
		return fmt.Errorf("%w: %s=%q", ErrOwnershipMismatch, MetaInstanceID, got)
	}
	return nil
}

// VerifyJobOwnership 核验任务归属（失败清理限定同一创建 Job，设计 §7.3）。
func VerifyJobOwnership(cfg map[string]string, wantJobID string) error {
	got, ok := cfg[MetaJobID]
	if !ok || got == "" {
		return fmt.Errorf("%w: %s", ErrMetadataMissing, MetaJobID)
	}
	if wantJobID == "" || got != wantJobID {
		return fmt.Errorf("%w: %s=%q", ErrOwnershipMismatch, MetaJobID, got)
	}
	return nil
}

// VerifyVolumeOwnership 核验卷归属：实际配置元数据 user.fornax.volume_id 必须
// 存在且等于期望平台卷标识（F13 卷操作归属核验主键）。
func VerifyVolumeOwnership(cfg map[string]string, wantVolumeID string) error {
	got, ok := cfg[MetaVolumeID]
	if !ok || got == "" {
		return fmt.Errorf("%w: %s", ErrMetadataMissing, MetaVolumeID)
	}
	if wantVolumeID == "" {
		return fmt.Errorf("%w: 期望卷标识为空", ErrOwnershipMismatch)
	}
	if got != wantVolumeID {
		return fmt.Errorf("%w: %s=%q", ErrOwnershipMismatch, MetaVolumeID, got)
	}
	return nil
}

// VerifyManagedType 核验受管实例类型：必须为容器（非特权 LXC，设计 §5.1）。
func VerifyManagedType(inst *api.Instance) error {
	if inst == nil {
		return fmt.Errorf("%w: 实例为空", ErrTypeMismatch)
	}
	if inst.Type != "container" {
		return fmt.Errorf("%w: type=%q", ErrTypeMismatch, inst.Type)
	}
	return nil
}

// VerifyConfigVersion 依据实际配置校验更新版本（设计 §4.3）。expected>0
// 时元数据 user.fornax.config_version 必须存在、合法且相等；expected=0 表示
// 无版本化目标，跳过。
func VerifyConfigVersion(cfg map[string]string, expected int64) error {
	if expected == 0 {
		return nil
	}
	raw, ok := cfg[MetaConfigVersion]
	if !ok || raw == "" {
		return fmt.Errorf("%w: %s 缺失", ErrVersionMismatch, MetaConfigVersion)
	}
	got, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: %s=%q 非法", ErrVersionMismatch, MetaConfigVersion, raw)
	}
	if got != expected {
		return fmt.Errorf("%w: 实际 %d，期望 %d", ErrVersionMismatch, got, expected)
	}
	return nil
}

// VerifyStopped 核验实例已停机（磁盘调整等操作条件，设计 §5.2）；
// 过渡态一律拒绝。
func VerifyStopped(inst *api.Instance) error {
	if inst == nil || inst.StatusCode != api.Stopped {
		return fmt.Errorf("%w: 须停机（实际 status_code=%d）", ErrCondition, statusCodeOf(inst))
	}
	return nil
}

// VerifyRunning 核验实例运行中（在线调整等操作条件）；过渡态一律拒绝。
func VerifyRunning(inst *api.Instance) error {
	if inst == nil || inst.StatusCode != api.Running {
		return fmt.Errorf("%w: 须运行中（实际 status_code=%d）", ErrCondition, statusCodeOf(inst))
	}
	return nil
}

func statusCodeOf(inst *api.Instance) int {
	if inst == nil {
		return 0
	}
	return int(inst.StatusCode)
}

// metadataOf 从实际配置提取平台元数据摘要（库存条目用）。
func metadataOf(cfg map[string]string) (instanceID, jobID string, configVersion int64) {
	instanceID = cfg[MetaInstanceID]
	jobID = cfg[MetaJobID]
	if raw := cfg[MetaConfigVersion]; raw != "" {
		configVersion, _ = strconv.ParseInt(raw, 10, 64)
	}
	return instanceID, jobID, configVersion
}
