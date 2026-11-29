// Package authz 实现平台授权模型（设计 §2.2，任务 F04）：
// 平台/Project/实例三级作用域的逐项授权判定、角色模板批量授予、
// 授权管理（仅 platform_admin）与有效权限查询。
//
// 权限枚举与作用域×权限组合见 internal/store/roles.go 与迁移 00005/00008：
// 资源调整权限常量名为 resize；instance_delete 登记在实例作用域（设计 §2.2
// 删除列在实例行，F04-fix 迁移 00008 调整），删除实例时校验目标实例自身的
// instance_delete 授权。Project view 授予项目内实例与卷的只读可见性，
// 不隐含任何操作能力（规格解释项 E4）。
// 本包只做授权；业务操作受理与 Job 校验属后续功能（F05+）。
package authz

import (
	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// Action 为逐项授权的动作枚举。覆盖后续 Job 种类对应的用户操作
// （instance_create/delete/start/stop/restart/rebuild/resize、
// volume_create/delete/resize/attach/detach、gpu_attach/detach、SSH 授权查看）
// 与平台管理操作。ssh_apply（SSH 快照应用）属节点内部行为，不经用户授权，
// 不在本表内（设计 §9.2）。
type Action string

const (
	// 平台动作（目标：平台）。
	ActionNodeRegister   Action = "node_register"   // 节点登记
	ActionNodeManage     Action = "node_manage"     // 节点启停/禁用等管理（F09）
	ActionAuditView      Action = "audit_view"      // 管理操作审计查看
	ActionPlatformConfig Action = "platform_config" // 全局配置
	ActionGrantManage    Action = "grant_manage"    // 授权管理（授予/撤销/列出）

	// Project 动作（目标：Project）。
	ActionProjectView    Action = "project_view"    // 查看 Project 资源
	ActionInstanceCreate Action = "instance_create" // 实例创建（单独授予）
	ActionVolumeCreate   Action = "volume_create"   // 独立卷创建（单独授予）

	// 实例动作（目标：实例）。
	ActionInstanceView    Action = "instance_view"    // 查看
	ActionInstanceSSH     Action = "instance_ssh"     // SSH 接入
	ActionInstanceStart   Action = "instance_start"   // 启动（power）
	ActionInstanceStop    Action = "instance_stop"    // 停止（power）
	ActionInstanceRestart Action = "instance_restart" // 重启（power）
	ActionInstanceRebuild Action = "instance_rebuild" // 重建（power，设计 §7.4）
	ActionInstanceResize  Action = "instance_resize"  // CPU/内存/磁盘资源调整（resize）
	ActionInstanceDelete  Action = "instance_delete"  // 删除（校验实例自身的 instance_delete）
	ActionGPUAttach       Action = "gpu_attach"       // GPU 附加（资源调整，设计 §5.2）
	ActionGPUDetach       Action = "gpu_detach"       // GPU 移除（资源调整）
	ActionSSHGrantView    Action = "ssh_grant_view"   // 查看实例 SSH 授权（查看类）

	// 卷动作（目标：独立卷；权限登记在其归属 Project 上）。
	ActionVolumeView   Action = "volume_view"   // 查看卷（Project view）
	ActionVolumeDelete Action = "volume_delete" // 删除卷（volume_manage，设计 §6.3）
	ActionVolumeResize Action = "volume_resize" // 卷容量调整（volume_manage）
	ActionVolumeAttach Action = "volume_attach" // 卷关联实例（volume_manage）
	ActionVolumeDetach Action = "volume_detach" // 卷解除关联（volume_manage）
)

// TargetKind 为授权目标对象种类。
type TargetKind string

const (
	TargetPlatform TargetKind = "platform"
	TargetProject  TargetKind = "project"
	TargetInstance TargetKind = "instance"
	TargetVolume   TargetKind = "volume"
)

// Target 为授权目标。平台目标 ID 为零值；其余必须携带内部 UUID。
// 只携带对象标识，不携带归属声明——归属一律经存储层读取（设计 §2.2）。
type Target struct {
	Kind TargetKind
	ID   uuid.UUID
}

// PlatformTarget 返回平台目标。
func PlatformTarget() Target { return Target{Kind: TargetPlatform} }

// ProjectTarget 返回 Project 目标。
func ProjectTarget(id uuid.UUID) Target { return Target{Kind: TargetProject, ID: id} }

// InstanceTarget 返回实例目标。
func InstanceTarget(id uuid.UUID) Target { return Target{Kind: TargetInstance, ID: id} }

// VolumeTarget 返回独立卷目标。
func VolumeTarget(id uuid.UUID) Target { return Target{Kind: TargetVolume, ID: id} }

// Requirement 描述动作所需的授权：目标种类、权限登记作用域与权限。
// Scope 为 project 且 TargetKind 为 volume 时，
// 权限校验落在卷的归属 Project 上（经存储层解析）。
// 实例作用域的查看类权限（view）另可由归属 Project 的 view 满足
// （只读可见性，引擎判定，规格解释项 E4）。
type Requirement struct {
	TargetKind TargetKind
	Scope      store.Scope
	Permission store.Permission
}

// actionRequirements 为动作→所需权限/作用域映射表（规格见 docs/specs/F04-authorization.md）。
var actionRequirements = map[Action]Requirement{
	ActionNodeRegister:   {TargetPlatform, store.ScopePlatform, store.PermissionPlatformAdmin},
	ActionNodeManage:     {TargetPlatform, store.ScopePlatform, store.PermissionPlatformAdmin},
	ActionAuditView:      {TargetPlatform, store.ScopePlatform, store.PermissionPlatformAdmin},
	ActionPlatformConfig: {TargetPlatform, store.ScopePlatform, store.PermissionPlatformAdmin},
	ActionGrantManage:    {TargetPlatform, store.ScopePlatform, store.PermissionPlatformAdmin},

	ActionProjectView:    {TargetProject, store.ScopeProject, store.PermissionView},
	ActionInstanceCreate: {TargetProject, store.ScopeProject, store.PermissionInstanceCreate},
	ActionVolumeCreate:   {TargetProject, store.ScopeProject, store.PermissionVolumeManage},

	ActionInstanceView:    {TargetInstance, store.ScopeInstance, store.PermissionView},
	ActionInstanceSSH:     {TargetInstance, store.ScopeInstance, store.PermissionSSH},
	ActionInstanceStart:   {TargetInstance, store.ScopeInstance, store.PermissionPower},
	ActionInstanceStop:    {TargetInstance, store.ScopeInstance, store.PermissionPower},
	ActionInstanceRestart: {TargetInstance, store.ScopeInstance, store.PermissionPower},
	ActionInstanceRebuild: {TargetInstance, store.ScopeInstance, store.PermissionPower},
	ActionInstanceResize:  {TargetInstance, store.ScopeInstance, store.PermissionResize},
	ActionInstanceDelete:  {TargetInstance, store.ScopeInstance, store.PermissionInstanceDelete},
	ActionGPUAttach:       {TargetInstance, store.ScopeInstance, store.PermissionResize},
	ActionGPUDetach:       {TargetInstance, store.ScopeInstance, store.PermissionResize},
	ActionSSHGrantView:    {TargetInstance, store.ScopeInstance, store.PermissionView},

	ActionVolumeView:   {TargetVolume, store.ScopeProject, store.PermissionView},
	ActionVolumeDelete: {TargetVolume, store.ScopeProject, store.PermissionVolumeManage},
	ActionVolumeResize: {TargetVolume, store.ScopeProject, store.PermissionVolumeManage},
	ActionVolumeAttach: {TargetVolume, store.ScopeProject, store.PermissionVolumeManage},
	ActionVolumeDetach: {TargetVolume, store.ScopeProject, store.PermissionVolumeManage},
}

// ActionRequirement 返回动作的授权需求；未知动作 ok=false。
func ActionRequirement(action Action) (req Requirement, ok bool) {
	req, ok = actionRequirements[action]
	return req, ok
}
