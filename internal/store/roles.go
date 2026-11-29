package store

// Permission 为逐项授权权限枚举（设计 §2.2）。
// 启停、重启与重建共用 power；平台管理（节点登记/管理员分配/审计查看）为 platform_admin；
// 实例删除 instance_delete 为实例作用域权限（设计 §2.2 删除列在实例行，迁移 00008）。
type Permission string

const (
	PermissionView           Permission = "view"
	PermissionSSH            Permission = "ssh"
	PermissionPower          Permission = "power"
	PermissionResize         Permission = "resize"
	PermissionInstanceCreate Permission = "instance_create"
	PermissionInstanceDelete Permission = "instance_delete"
	PermissionVolumeManage   Permission = "volume_manage"
	PermissionPlatformAdmin  Permission = "platform_admin"
)

// Scope 为授权作用域枚举（设计 §2.2）。
type Scope string

const (
	ScopePlatform Scope = "platform"
	ScopeProject  Scope = "project"
	ScopeInstance Scope = "instance"
)

// RoleTemplate 为权限组合模板。模板只是初始组合，逐项授权仍以 grants 表为准；
// 实例创建、删除与卷管理单独授予，不包含在模板内（设计 §2.2）。
type RoleTemplate struct {
	Name        string
	Permissions []Permission
}

var (
	// RoleViewer 查看档：仅查看。
	RoleViewer = RoleTemplate{Name: "viewer", Permissions: []Permission{PermissionView}}
	// RoleOperator 运维档：查看 + SSH + 启停/重启/重建。
	RoleOperator = RoleTemplate{Name: "operator", Permissions: []Permission{
		PermissionView, PermissionSSH, PermissionPower,
	}}
	// RoleManager 管理档：运维档 + 资源调整。
	RoleManager = RoleTemplate{Name: "manager", Permissions: []Permission{
		PermissionView, PermissionSSH, PermissionPower, PermissionResize,
	}}
)

// RoleTemplates 返回全部角色模板（按查看/运维/管理顺序）。
func RoleTemplates() []RoleTemplate {
	return []RoleTemplate{RoleViewer, RoleOperator, RoleManager}
}

// ScopePermissions 返回作用域内允许的权限（与 grants 表 CHECK 约束一致，
// 含迁移 00008：instance_delete 登记在实例作用域，设计 §2.2 删除列在实例行）。
func ScopePermissions(scope Scope) []Permission {
	switch scope {
	case ScopePlatform:
		return []Permission{PermissionPlatformAdmin}
	case ScopeProject:
		return []Permission{PermissionView, PermissionInstanceCreate, PermissionVolumeManage}
	case ScopeInstance:
		return []Permission{PermissionView, PermissionSSH, PermissionPower, PermissionResize, PermissionInstanceDelete}
	default:
		return nil
	}
}
