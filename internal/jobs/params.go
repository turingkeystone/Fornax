package jobs

import (
	"encoding/json"
	"regexp"

	"github.com/google/uuid"
)

// 任务种类（沿用 F02 规格 §5 登记的 kind，不设 DB CHECK）。
const (
	KindInstanceCreate  = "instance_create"
	KindInstanceDelete  = "instance_delete"
	KindInstancePower   = "instance_power"
	KindInstanceRebuild = "instance_rebuild"
	KindInstanceResize  = "instance_resize"
	KindVolumeCreate    = "volume_create"
	KindVolumeDelete    = "volume_delete"
	KindVolumeResize    = "volume_resize"
	KindGPUAssign       = "gpu_assign"
	KindGPUUnassign     = "gpu_unassign"
	// KindProjectProvision 为管理员显式开通受管 Project（设计 §5.1：
	// 每用户每节点一个，名 fornax-u-<用户UUID去横线hex>，固定隔离配置）。
	KindProjectProvision = "project_provision"
)

// 启停类动作（instance_power 的 params.action；rebuild 单独成种类）。
const (
	PowerStart   = "start"
	PowerStop    = "stop"
	PowerRestart = "restart"
)

// ImageParams 为镜像选择（设计 §7.1：受信任来源 + 实际使用指纹 + 架构）。
type ImageParams struct {
	SourceID     uuid.UUID `json:"source_id"`
	Fingerprint  string    `json:"fingerprint"`
	Architecture string    `json:"architecture"`
}

// RootDiskParams 为根盘配置（池可选，缺省用节点默认根盘池；容量上限必填）。
type RootDiskParams struct {
	PoolID    *uuid.UUID `json:"pool_id,omitempty"`
	SizeBytes int64      `json:"size_bytes"`
}

// AccountMapping 为平台下发的 Linux 账户映射（设计 §7.1：ZITADEL 原始
// 用户名 + 稳定 UID/GID；中央持久化于 linux_accounts，F12-fix）。
// JSON 结构与 Executor 执行参数 account 字段一致（F12 规格 §11）。
type AccountMapping struct {
	Username string `json:"username"`
	UID      int32  `json:"uid"`
	GID      int32  `json:"gid"`
}

// InstanceDesiredConfig 为实例期望配置（instances.desired_config 的 JSON 结构）。
// Limit-only 语义（设计 §5.2）：各项为使用上限；cpu_limit/memory_limit_bytes
// 缺省表示不设上限（沿用 Incus 默认）。GPU 授权以 gpu_assignments 为准，不在此重复。
// Account 为创建受理时分配/复用的账户映射（F12-fix；权威记录 linux_accounts）。
type InstanceDesiredConfig struct {
	Image            *ImageParams    `json:"image,omitempty"`
	CPULimit         *int64          `json:"cpu_limit,omitempty"`
	MemoryLimitBytes *int64          `json:"memory_limit_bytes,omitempty"`
	RootDisk         *RootDiskParams `json:"root_disk,omitempty"`
	Account          *AccountMapping `json:"account,omitempty"`
}

// InstanceCreateParams 为实例创建受理参数（原始参数原样存入 jobs.params）。
type InstanceCreateParams struct {
	ProjectID        uuid.UUID      `json:"project_id"`
	Name             string         `json:"name"`
	Image            ImageParams    `json:"image"`
	VolumeID         *uuid.UUID     `json:"volume_id,omitempty"`
	CPULimit         *int64         `json:"cpu_limit,omitempty"`
	MemoryLimitBytes *int64         `json:"memory_limit_bytes,omitempty"`
	RootDisk         RootDiskParams `json:"root_disk"`
}

// InstanceResizeParams 为资源调整参数：至少一项；磁盘调整需实例停机（设计 §5.2）。
type InstanceResizeParams struct {
	CPULimit          *int64 `json:"cpu_limit,omitempty"`
	MemoryLimitBytes  *int64 `json:"memory_limit_bytes,omitempty"`
	RootDiskSizeBytes *int64 `json:"root_disk_size_bytes,omitempty"`
}

// VolumeCreateParams 为独立卷创建受理参数。
type VolumeCreateParams struct {
	ProjectID uuid.UUID `json:"project_id"`
	Name      string    `json:"name"`
	PoolID    uuid.UUID `json:"pool_id"`
	SizeBytes int64     `json:"size_bytes"`
}

// VolumeResizeParams 为卷容量调整参数。
type VolumeResizeParams struct {
	SizeBytes int64 `json:"size_bytes"`
}

// ProjectProvisionParams 为管理员开通受管 Project 的受理参数。
// IncusName 由受理层经 executor.ProjectName(UserID) 派生（调用方不传入，
// 不开放自定义命名/隔离配置）；AllowedStoragePools 为存储池 UUID 字符串
// 清单（受理层核验存在性/节点归属后解析为节点本地池名下发 Executor，
// 并写入 project_pool_grants）；AllowedNetworks 为受管网络名清单（可选，
// 空=不限制）。InstanceLimit 传 nil 表示不设上限（重复开通时清除既有上限）。
type ProjectProvisionParams struct {
	NodeID              uuid.UUID `json:"node_id"`
	UserID              uuid.UUID `json:"user_id"`
	IncusName           string    `json:"incus_name"`
	InstanceLimit       *int32    `json:"instance_limit,omitempty"`
	AllowedStoragePools []string  `json:"allowed_storage_pools,omitempty"`
	AllowedNetworks     []string  `json:"allowed_networks,omitempty"`
}

// 资源冲突键（F02 规格 §3.3）。
func instanceKey(id uuid.UUID) string { return "instance:" + id.String() }
func volumeKey(id uuid.UUID) string   { return "volume:" + id.String() }
func gpuKey(id uuid.UUID) string      { return "gpu:" + id.String() }

// projectCreateKey 串行化同 Project 的创建受理，保证容器数量上限校验不竞态。
func projectCreateKey(id uuid.UUID) string { return "project:" + id.String() + ":create" }

// projectProvisionKey 串行化同 Project 的开通受理（同 node+user 重复开通
// 复用既有行；在途开通未确认前拒绝并发开通）。
func projectProvisionKey(id uuid.UUID) string { return "project:" + id.String() + ":provision" }

// 实例/卷名称校验：1–63 字符，字母开头，字母/数字/连字符，字母或数字结尾
// （Incus 命名规则，Executor 执行前复核，F11）。
var nameRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$|^[a-zA-Z]$`)

func validName(name string) bool { return nameRE.MatchString(name) }

// namespacedIdempotencyKey 把调用方幂等键限定到提交者作用域，
// 避免跨用户重放他人任务（F02 幂等键全局唯一）。
func namespacedIdempotencyKey(actorID uuid.UUID, key string) string {
	if key == "" {
		return ""
	}
	return "u:" + actorID.String() + ":" + key
}

// validIdempotencyKey 校验 Idempotency-Key 头：1–128 个可见 ASCII 字符。
func validIdempotencyKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for _, c := range key {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic("jobs: 序列化内部参数失败: " + err.Error())
	}
	return b
}
