package nodehub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 分发富化（F12-fix，设计 §2.4/§7.1）：把受理参数中的平台标识解析为
// 节点执行字段（F12 规格 §11 节点执行参数 schema），在分发链路唯一漏斗
// Hub.Send 执行（跨进程内部 dispatch 端点与 Controller 内嵌领取循环共用）。
//
// 富化点选择与字段映射见 docs/specs/F12-fix-enrichment.md。要点：
//   - jobs.params 保持原始受理参数（F05 语义：重试辨别/回执确认解析不变）；
//     富化结果只作为 TaskDispatch.Params 下发载荷；
//   - 账户映射读 linux_accounts（创建受理时同事务分配，分配后不变）；
//   - 节点 SSH Client 公钥读 node_ssh_material，缺失/非法 fail-closed；
//   - 富化失败返回错误，Send 包装为 jobs.ErrNotSubmitted（确定未提交，
//     任务按设计 §3.4 取消并携带明确原因；创建登记同事务撤销）。
//
// 下方执行参数结构为 Executor 节点执行参数 schema 的 Controller 侧镜像
//（internal/executor CreateInstanceParams/CleanupParams/PowerParams/
// RebuildParams，F12 规格 §11；F13 存储与资源参数，F13 规格 §5）——JSON
// 字段须与 Executor 保持同步。F13 种类（instance_resize/volume_*/gpu_*/
// drift_restore）富化分支见文末（F12-fix 规格 §5 预留已接入）。

type execVolumeRef struct {
	Pool     string `json:"pool"`
	Name     string `json:"name"`
	VolumeID string `json:"volume_id,omitempty"`
}

type execAccount struct {
	Username string `json:"username"`
	UID      int32  `json:"uid"`
	GID      int32  `json:"gid"`
}

type execCreateParams struct {
	InstanceID        string         `json:"instance_id"`
	Project           string         `json:"project"`
	Name              string         `json:"name"`
	ImageFingerprint  string         `json:"image_fingerprint"`
	CPULimit          int64          `json:"cpu_limit,omitempty"`
	MemoryLimitBytes  int64          `json:"memory_limit_bytes,omitempty"`
	RootDiskPool      string         `json:"root_disk_pool"`
	RootDiskSizeBytes int64          `json:"root_disk_size_bytes"`
	Volume            *execVolumeRef `json:"volume,omitempty"`
	Account           execAccount    `json:"account"`
	NodeSSHPublicKey  string         `json:"node_ssh_public_key"`
}

type execCleanupParams struct {
	InstanceID    string         `json:"instance_id"`
	Project       string         `json:"project"`
	Name          string         `json:"name"`
	CreationJobID string         `json:"creation_job_id"`
	Volume        *execVolumeRef `json:"volume,omitempty"`
}

type execPowerParams struct {
	InstanceID string         `json:"instance_id"`
	Project    string         `json:"project"`
	Name       string         `json:"name"`
	Action     string         `json:"action"`
	Volume     *execVolumeRef `json:"volume,omitempty"`
}

type execRebuildParams struct {
	InstanceID       string         `json:"instance_id"`
	Project          string         `json:"project"`
	Name             string         `json:"name"`
	ImageFingerprint string         `json:"image_fingerprint"`
	Volume           *execVolumeRef `json:"volume,omitempty"`
}

// --- F13 节点执行参数结构（internal/executor 对应 schema 的 Controller 侧
// 镜像，JSON 字段须与 Executor 保持同步，规格 docs/specs/F13-storage-resources.md §5）---

type execInstanceRef struct {
	InstanceID string `json:"instance_id"`
	Project    string `json:"project"`
	Name       string `json:"name"`
}

type execInstanceResizeParams struct {
	InstanceID        string         `json:"instance_id"`
	Project           string         `json:"project"`
	Name              string         `json:"name"`
	CPULimit          *int64         `json:"cpu_limit,omitempty"`
	MemoryLimitBytes  *int64         `json:"memory_limit_bytes,omitempty"`
	RootDiskSizeBytes *int64         `json:"root_disk_size_bytes,omitempty"`
	Volume            *execVolumeRef `json:"volume,omitempty"`
}

type execVolumeCreateParams struct {
	VolumeID     string   `json:"volume_id"`
	Project      string   `json:"project"`
	Pool         string   `json:"pool"`
	Name         string   `json:"name"`
	SizeBytes    int64    `json:"size_bytes"`
	AllowedPools []string `json:"allowed_pools,omitempty"`
}

type execVolumeDeleteParams struct {
	VolumeID string `json:"volume_id"`
	Project  string `json:"project"`
	Pool     string `json:"pool"`
	Name     string `json:"name"`
}

type execVolumeResizeParams struct {
	VolumeID  string           `json:"volume_id"`
	Project   string           `json:"project"`
	Pool      string           `json:"pool"`
	Name      string           `json:"name"`
	SizeBytes int64            `json:"size_bytes"`
	Instance  *execInstanceRef `json:"instance,omitempty"`
}

type execGPUParams struct {
	InstanceID string `json:"instance_id"`
	Project    string `json:"project"`
	Name       string `json:"name"`
	GPUID      string `json:"gpu_id"`
	DeviceID   string `json:"device_id"`
}

type execDriftRestoreParams struct {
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

// EnrichJobParams 把已领取任务的平台标识参数解析为节点执行参数 JSON。
// F12 实例生命周期四种 kind + F13 存储与资源种类（instance_resize/
// volume_create/delete/resize/gpu_assign/unassign/drift_restore）且携带
// 目标资源的任务富化；其他种类与无目标任务原样透传（Executor 对缺失
// 节点本地字段的请求 fail-closed 拒绝，纵深防御不变）。
// project_provision 受理参数即节点执行参数（internal_id/limits_containers/
// allowed_storage_pools/allowed_networks 均为节点本地标识，受理层已解析
// 池名），走 default 透传，无需富化。
func EnrichJobParams(ctx context.Context, st *store.Store, job *store.Job) (json.RawMessage, error) {
	if job.TargetID == nil || job.NodeID == nil {
		return job.Params, nil
	}
	nodeID := *job.NodeID
	switch job.Kind {
	case jobs.KindInstanceCreate, jobs.KindInstanceDelete, jobs.KindInstancePower, jobs.KindInstanceRebuild,
		jobs.KindInstanceResize, jobs.KindGPUAssign, jobs.KindGPUUnassign:
		return enrichInstanceKind(ctx, st, job, nodeID)
	case jobs.KindVolumeCreate, jobs.KindVolumeDelete, jobs.KindVolumeResize:
		return enrichVolumeKind(ctx, st, job, nodeID)
	case "drift_restore":
		return enrichDriftRestore(ctx, st, job, nodeID)
	default:
		return job.Params, nil
	}
}

// enrichInstanceKind 富化目标为实例的种类（F12 生命周期 + F13 resize/GPU）。
func enrichInstanceKind(ctx context.Context, st *store.Store, job *store.Job, nodeID uuid.UUID) (json.RawMessage, error) {
	inst, err := st.InstanceDetailByID(ctx, *job.TargetID)
	if err != nil {
		return nil, fmt.Errorf("富化读取实例: %w", err)
	}
	if inst.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: 实例 %s 不属于任务目标节点", inst.ID)
	}
	proj, err := st.ProjectByID(ctx, inst.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("富化读取 Project: %w", err)
	}
	if proj.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: Project %s 不属于任务目标节点", proj.ID)
	}
	if proj.IncusName == "" {
		return nil, fmt.Errorf("富化拒绝: Project %s 无 Incus project 名", proj.ID)
	}

	switch job.Kind {
	case jobs.KindInstanceCreate:
		return enrichCreate(ctx, st, job, inst, proj, nodeID)
	case jobs.KindInstanceDelete:
		return enrichDelete(ctx, st, inst, proj, nodeID)
	case jobs.KindInstancePower:
		return enrichPower(ctx, st, job, inst, proj, nodeID)
	case jobs.KindInstanceRebuild:
		return enrichRebuild(ctx, st, inst, proj, nodeID)
	case jobs.KindInstanceResize:
		return enrichInstanceResize(ctx, st, job, inst, proj, nodeID)
	default: // KindGPUAssign / KindGPUUnassign
		return enrichGPU(ctx, st, job, inst, proj, nodeID)
	}
}

// enrichVolumeKind 富化目标为卷的种类（F13 卷创建/删除/调整）。
func enrichVolumeKind(ctx context.Context, st *store.Store, job *store.Job, nodeID uuid.UUID) (json.RawMessage, error) {
	vol, err := st.VolumeDetailByID(ctx, *job.TargetID)
	if err != nil {
		return nil, fmt.Errorf("富化读取卷: %w", err)
	}
	if vol.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: 卷 %s 不属于任务目标节点", vol.ID)
	}
	proj, err := st.ProjectByID(ctx, vol.ProjectID)
	if err != nil {
		return nil, fmt.Errorf("富化读取 Project: %w", err)
	}
	if proj.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: Project %s 不属于任务目标节点", proj.ID)
	}
	if proj.IncusName == "" {
		return nil, fmt.Errorf("富化拒绝: Project %s 无 Incus project 名", proj.ID)
	}
	pool, err := st.StoragePoolByID(ctx, vol.PoolID)
	if err != nil {
		return nil, fmt.Errorf("富化读取卷池: %w", err)
	}
	if pool.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: 卷池 %s 不属于任务目标节点", pool.ID)
	}

	switch job.Kind {
	case jobs.KindVolumeCreate:
		return enrichVolumeCreate(ctx, st, job, vol, proj, pool, nodeID)
	case jobs.KindVolumeDelete:
		return json.Marshal(execVolumeDeleteParams{
			VolumeID: vol.ID.String(), Project: proj.IncusName, Pool: pool.Name, Name: vol.Name,
		})
	default: // KindVolumeResize
		return enrichVolumeResize(ctx, st, vol, proj, pool, nodeID)
	}
}

func enrichCreate(ctx context.Context, st *store.Store, job *store.Job, inst store.InstanceDetail, proj store.Project, nodeID uuid.UUID) (json.RawMessage, error) {
	// 期望配置为权威（受理已解析缺省根盘池并写入）。
	var cfg jobs.InstanceDesiredConfig
	if err := json.Unmarshal(inst.DesiredConfig, &cfg); err != nil {
		return nil, fmt.Errorf("富化解析期望配置: %w", err)
	}
	if cfg.Image == nil || cfg.Image.Fingerprint == "" {
		return nil, fmt.Errorf("富化拒绝: 实例期望配置无镜像指纹记录")
	}
	if cfg.RootDisk == nil || cfg.RootDisk.PoolID == nil || cfg.RootDisk.SizeBytes <= 0 {
		return nil, fmt.Errorf("富化拒绝: 实例期望配置无根盘池/容量记录")
	}
	rootPool, err := st.StoragePoolByID(ctx, *cfg.RootDisk.PoolID)
	if err != nil {
		return nil, fmt.Errorf("富化读取根盘池: %w", err)
	}
	if rootPool.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: 根盘池 %s 不属于目标节点", rootPool.ID)
	}

	// 所选卷取原始受理参数（与受理校验同源）。
	var raw jobs.InstanceCreateParams
	if err := json.Unmarshal(job.Params, &raw); err != nil {
		return nil, fmt.Errorf("富化解析受理参数: %w", err)
	}
	var vol *execVolumeRef
	if raw.VolumeID != nil {
		vol, err = enrichVolumeRef(ctx, st, *raw.VolumeID, nodeID)
		if err != nil {
			return nil, err
		}
	}

	// 账户映射（创建受理时同事务分配；缺失 fail-closed）。
	acct, err := st.LinuxAccountByNodeUser(ctx, nodeID, proj.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("富化拒绝: 节点账户映射缺失（linux_accounts，用户 %s）", proj.UserID)
		}
		return nil, fmt.Errorf("富化读取账户映射: %w", err)
	}

	// 节点 SSH Client 公钥（缺失/非法 fail-closed；生成登记属 F20）。
	key, err := nodeSSHKey(ctx, st, nodeID)
	if err != nil {
		return nil, err
	}

	p := execCreateParams{
		InstanceID:        inst.ID.String(),
		Project:           proj.IncusName,
		Name:              inst.Name,
		ImageFingerprint:  cfg.Image.Fingerprint,
		RootDiskPool:      rootPool.Name,
		RootDiskSizeBytes: cfg.RootDisk.SizeBytes,
		Volume:            vol,
		Account:           execAccount{Username: acct.Username, UID: acct.UID, GID: acct.GID},
		NodeSSHPublicKey:  key,
	}
	if cfg.CPULimit != nil {
		p.CPULimit = *cfg.CPULimit
	}
	if cfg.MemoryLimitBytes != nil {
		p.MemoryLimitBytes = *cfg.MemoryLimitBytes
	}
	return json.Marshal(p)
}

func enrichDelete(ctx context.Context, st *store.Store, inst store.InstanceDetail, proj store.Project, nodeID uuid.UUID) (json.RawMessage, error) {
	if inst.CreatedJobID == nil {
		return nil, fmt.Errorf("富化拒绝: 实例 %s 无创建任务记录（creation_job_id，清理范围无法限定）", inst.ID)
	}
	vol, err := enrichAttachedVolume(ctx, st, inst.ID, nodeID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(execCleanupParams{
		InstanceID:    inst.ID.String(),
		Project:       proj.IncusName,
		Name:          inst.Name,
		CreationJobID: inst.CreatedJobID.String(),
		Volume:        vol,
	})
}

func enrichPower(ctx context.Context, st *store.Store, job *store.Job, inst store.InstanceDetail, proj store.Project, nodeID uuid.UUID) (json.RawMessage, error) {
	var raw struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal(job.Params, &raw); err != nil {
		return nil, fmt.Errorf("富化解析启停参数: %w", err)
	}
	if raw.Action != jobs.PowerStart && raw.Action != jobs.PowerStop && raw.Action != jobs.PowerRestart {
		return nil, fmt.Errorf("富化拒绝: 未知启停动作 %q", raw.Action)
	}
	vol, err := enrichAttachedVolume(ctx, st, inst.ID, nodeID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(execPowerParams{
		InstanceID: inst.ID.String(),
		Project:    proj.IncusName,
		Name:       inst.Name,
		Action:     raw.Action,
		Volume:     vol,
	})
}

func enrichRebuild(ctx context.Context, st *store.Store, inst store.InstanceDetail, proj store.Project, nodeID uuid.UUID) (json.RawMessage, error) {
	var cfg jobs.InstanceDesiredConfig
	if err := json.Unmarshal(inst.DesiredConfig, &cfg); err != nil {
		return nil, fmt.Errorf("富化解析期望配置: %w", err)
	}
	if cfg.Image == nil || cfg.Image.Fingerprint == "" {
		return nil, fmt.Errorf("富化拒绝: 实例期望配置无原镜像指纹记录")
	}
	vol, err := enrichAttachedVolume(ctx, st, inst.ID, nodeID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(execRebuildParams{
		InstanceID:       inst.ID.String(),
		Project:          proj.IncusName,
		Name:             inst.Name,
		ImageFingerprint: cfg.Image.Fingerprint,
		Volume:           vol,
	})
}

// enrichVolumeRef 把平台卷 UUID 解析为节点本地卷引用（pool 名 + 卷名）。
func enrichVolumeRef(ctx context.Context, st *store.Store, volumeID, nodeID uuid.UUID) (*execVolumeRef, error) {
	vol, err := st.VolumeDetailByID(ctx, volumeID)
	if err != nil {
		return nil, fmt.Errorf("富化读取卷: %w", err)
	}
	if vol.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: 卷 %s 不属于目标节点", vol.ID)
	}
	pool, err := st.StoragePoolByID(ctx, vol.PoolID)
	if err != nil {
		return nil, fmt.Errorf("富化读取卷池: %w", err)
	}
	if pool.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: 卷池 %s 不属于目标节点", pool.ID)
	}
	return &execVolumeRef{Pool: pool.Name, Name: vol.Name, VolumeID: vol.ID.String()}, nil
}

// enrichAttachedVolume 解析实例当前关联卷；无关联返回 nil（可选字段）。
func enrichAttachedVolume(ctx context.Context, st *store.Store, instanceID, nodeID uuid.UUID) (*execVolumeRef, error) {
	vol, err := st.VolumeByAttachedInstance(ctx, instanceID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("富化读取关联卷: %w", err)
	}
	return enrichVolumeRef(ctx, st, vol.ID, nodeID)
}

// nodeSSHKey 读取并校验节点 SSH Client 公钥（authorized_keys 单行格式，
// 与 Executor validateNodeSSHPublicKey 同款规则，F12 规格 §7——两处须同步）。
func nodeSSHKey(ctx context.Context, st *store.Store, nodeID uuid.UUID) (string, error) {
	key, err := st.NodeSSHClientKey(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("富化拒绝: 节点 SSH Client 公钥未登记（node_ssh_material，节点 %s；生成登记属 F20）", nodeID)
		}
		return "", fmt.Errorf("富化读取节点 SSH 公钥: %w", err)
	}
	if err := validateNodeSSHKey(key); err != nil {
		return "", fmt.Errorf("富化拒绝: 节点 SSH Client 公钥非法: %w", err)
	}
	return key, nil
}

// SSH 公钥类型白名单（拒绝 options 前缀/换行/控制字符，防 authorized_keys 注入）。
var sshKeyTypeRE = regexp.MustCompile(`^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$`)

func validateNodeSSHKey(key string) error {
	if key == "" || strings.ContainsAny(key, "\r\n\x00") {
		return fmt.Errorf("须为单行")
	}
	fields := strings.Fields(key)
	if len(fields) < 2 || len(fields) > 3 {
		return fmt.Errorf("格式非法（<类型> <base64> [注释]）")
	}
	if !sshKeyTypeRE.MatchString(fields[0]) {
		return fmt.Errorf("类型不在白名单: %q", fields[0])
	}
	if _, err := base64.StdEncoding.DecodeString(fields[1]); err != nil {
		return fmt.Errorf("base64 非法")
	}
	return nil
}

// --- F13 富化分支（规格 docs/specs/F13-storage-resources.md §5）---

// enrichInstanceResize 富化实例资源调整：请求项取原始受理参数，磁盘调整
// 另解析关联卷（锁定，与 F05 冲突键一致）。
func enrichInstanceResize(ctx context.Context, st *store.Store, job *store.Job, inst store.InstanceDetail, proj store.Project, nodeID uuid.UUID) (json.RawMessage, error) {
	var raw jobs.InstanceResizeParams
	if err := json.Unmarshal(job.Params, &raw); err != nil {
		return nil, fmt.Errorf("富化解析调整参数: %w", err)
	}
	if raw.CPULimit == nil && raw.MemoryLimitBytes == nil && raw.RootDiskSizeBytes == nil {
		return nil, fmt.Errorf("富化拒绝: 资源调整无请求项")
	}
	p := execInstanceResizeParams{
		InstanceID:        inst.ID.String(),
		Project:           proj.IncusName,
		Name:              inst.Name,
		CPULimit:          raw.CPULimit,
		MemoryLimitBytes:  raw.MemoryLimitBytes,
		RootDiskSizeBytes: raw.RootDiskSizeBytes,
	}
	if raw.RootDiskSizeBytes != nil {
		vol, err := enrichAttachedVolume(ctx, st, inst.ID, nodeID)
		if err != nil {
			return nil, err
		}
		p.Volume = vol
	}
	return json.Marshal(p)
}

// enrichGPU 富化 GPU 附加/移除：gpu_id 取原始受理参数，device_id（稳定标识）
// 经 gpus 登记解析；GPU 须属于任务目标节点。
func enrichGPU(ctx context.Context, st *store.Store, job *store.Job, inst store.InstanceDetail, proj store.Project, nodeID uuid.UUID) (json.RawMessage, error) {
	var raw struct {
		GPUID string `json:"gpu_id"`
	}
	if err := json.Unmarshal(job.Params, &raw); err != nil {
		return nil, fmt.Errorf("富化解析 GPU 参数: %w", err)
	}
	gpuID, err := uuid.Parse(raw.GPUID)
	if err != nil || gpuID == uuid.Nil {
		return nil, fmt.Errorf("富化拒绝: gpu_id 非法")
	}
	g, err := st.GPUByID(ctx, gpuID)
	if err != nil {
		return nil, fmt.Errorf("富化读取 GPU: %w", err)
	}
	if g.NodeID != nodeID {
		return nil, fmt.Errorf("富化拒绝: GPU %s 不属于任务目标节点", g.ID)
	}
	if g.DeviceID == "" {
		return nil, fmt.Errorf("富化拒绝: GPU %s 无稳定标识（device_id）", g.ID)
	}
	return json.Marshal(execGPUParams{
		InstanceID: inst.ID.String(), Project: proj.IncusName, Name: inst.Name,
		GPUID: g.ID.String(), DeviceID: g.DeviceID,
	})
}

// enrichVolumeCreate 富化卷创建：容量取卷登记期望值，获准池清单经
// project_pool_grants 解析（未配置=空清单，Executor 不限制）。
func enrichVolumeCreate(ctx context.Context, st *store.Store, job *store.Job, vol store.VolumeDetail, proj store.Project, pool store.StoragePool, nodeID uuid.UUID) (json.RawMessage, error) {
	allowed, err := projectAllowedPools(ctx, st, proj.ID, nodeID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(execVolumeCreateParams{
		VolumeID: vol.ID.String(), Project: proj.IncusName, Pool: pool.Name,
		Name: vol.Name, SizeBytes: vol.SizeBytes, AllowedPools: allowed,
	})
}

// enrichVolumeResize 富化卷调整：容量取卷登记期望值，关联实例解析为节点
// 本地引用（锁定与停机核验用）。
func enrichVolumeResize(ctx context.Context, st *store.Store, vol store.VolumeDetail, proj store.Project, pool store.StoragePool, nodeID uuid.UUID) (json.RawMessage, error) {
	p := execVolumeResizeParams{
		VolumeID: vol.ID.String(), Project: proj.IncusName, Pool: pool.Name,
		Name: vol.Name, SizeBytes: vol.SizeBytes,
	}
	if vol.AttachedInstanceID != nil {
		inst, err := st.InstanceDetailByID(ctx, *vol.AttachedInstanceID)
		if err != nil {
			return nil, fmt.Errorf("富化读取卷关联实例: %w", err)
		}
		if inst.NodeID != nodeID {
			return nil, fmt.Errorf("富化拒绝: 卷关联实例 %s 不属于任务目标节点", inst.ID)
		}
		p.Instance = &execInstanceRef{InstanceID: inst.ID.String(), Project: proj.IncusName, Name: inst.Name}
	}
	return json.Marshal(p)
}

// enrichDriftRestore 富化漂移恢复：期望取任务 desired_changes（F09 下发
// 平台期望配置），解析为节点本地资源字段。实例恢复 CPU/内存/根盘容量；
// 卷恢复容量。
func enrichDriftRestore(ctx context.Context, st *store.Store, job *store.Job, nodeID uuid.UUID) (json.RawMessage, error) {
	switch job.TargetKind {
	case "instance":
		inst, err := st.InstanceDetailByID(ctx, *job.TargetID)
		if err != nil {
			return nil, fmt.Errorf("富化读取实例: %w", err)
		}
		if inst.NodeID != nodeID {
			return nil, fmt.Errorf("富化拒绝: 实例 %s 不属于任务目标节点", inst.ID)
		}
		proj, err := st.ProjectByID(ctx, inst.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("富化读取 Project: %w", err)
		}
		if proj.NodeID != nodeID || proj.IncusName == "" {
			return nil, fmt.Errorf("富化拒绝: Project %s 归属/名称不符", proj.ID)
		}
		var cfg jobs.InstanceDesiredConfig
		dec := json.NewDecoder(bytes.NewReader(job.DesiredChanges))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("富化解析漂移期望配置: %w", err)
		}
		// 形状/存在性校验（与卷分支 size_bytes 正数校验对称，fail-closed）：
		// root_disk 须存在且容量为正，未知字段拒绝。错误形状（如 Incus 实际
		// 快照 config/devices）否则被静默解析为全 nil → 执行侧移除 CPU/内存
		// 上限并跳过根盘，与恢复语义相反。
		if cfg.RootDisk == nil || cfg.RootDisk.SizeBytes <= 0 {
			return nil, fmt.Errorf("富化拒绝: 实例漂移期望须含正整数 root_disk.size_bytes")
		}
		p := execDriftRestoreParams{
			ResourceKind: "instance", InstanceID: inst.ID.String(),
			Project: proj.IncusName, Name: inst.Name,
			CPULimit: cfg.CPULimit, MemoryLimitBytes: cfg.MemoryLimitBytes,
			RootDiskSizeBytes: cfg.RootDisk.SizeBytes,
		}
		return json.Marshal(p)
	case "volume":
		vol, err := st.VolumeDetailByID(ctx, *job.TargetID)
		if err != nil {
			return nil, fmt.Errorf("富化读取卷: %w", err)
		}
		if vol.NodeID != nodeID {
			return nil, fmt.Errorf("富化拒绝: 卷 %s 不属于任务目标节点", vol.ID)
		}
		proj, err := st.ProjectByID(ctx, vol.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("富化读取 Project: %w", err)
		}
		if proj.NodeID != nodeID || proj.IncusName == "" {
			return nil, fmt.Errorf("富化拒绝: Project %s 归属/名称不符", proj.ID)
		}
		pool, err := st.StoragePoolByID(ctx, vol.PoolID)
		if err != nil {
			return nil, fmt.Errorf("富化读取卷池: %w", err)
		}
		if pool.NodeID != nodeID {
			return nil, fmt.Errorf("富化拒绝: 卷池 %s 不属于任务目标节点", pool.ID)
		}
		var desired struct {
			SizeBytes int64 `json:"size_bytes"`
		}
		if err := json.Unmarshal(job.DesiredChanges, &desired); err != nil || desired.SizeBytes <= 0 {
			return nil, fmt.Errorf("富化拒绝: 卷漂移期望无正整数 size_bytes")
		}
		return json.Marshal(execDriftRestoreParams{
			ResourceKind: "volume", VolumeID: vol.ID.String(),
			Project: proj.IncusName, Pool: pool.Name, Name: vol.Name, SizeBytes: desired.SizeBytes,
		})
	default:
		return nil, fmt.Errorf("富化拒绝: 漂移恢复不支持的目标种类 %q", job.TargetKind)
	}
}

// projectAllowedPools 解析 Project 获准池名清单（project_pool_grants）。
// 未配置任何行返回 nil（默认允许本节点全部已登记池，Executor 不限制）。
func projectAllowedPools(ctx context.Context, st *store.Store, projectID, nodeID uuid.UUID) ([]string, error) {
	grants, err := st.ListProjectPoolGrants(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("富化读取 Project 获准池: %w", err)
	}
	if len(grants) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(grants))
	for _, pid := range grants {
		pool, err := st.StoragePoolByID(ctx, pid)
		if err != nil {
			return nil, fmt.Errorf("富化读取获准池: %w", err)
		}
		if pool.NodeID != nodeID {
			return nil, fmt.Errorf("富化拒绝: 获准池 %s 不属于任务目标节点", pool.ID)
		}
		names = append(names, pool.Name)
	}
	return names, nil
}
