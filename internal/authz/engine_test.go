package authz

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// instancePermActions 为实例作用域动作→所需权限（含 instance_delete：
// 迁移 00008 起其授权登记在实例本身，设计 §2.2 删除列在实例行）。
var instancePermActions = map[Action]store.Permission{
	ActionInstanceView:    store.PermissionView,
	ActionSSHGrantView:    store.PermissionView,
	ActionInstanceSSH:     store.PermissionSSH,
	ActionInstanceStart:   store.PermissionPower,
	ActionInstanceStop:    store.PermissionPower,
	ActionInstanceRestart: store.PermissionPower,
	ActionInstanceRebuild: store.PermissionPower,
	ActionInstanceResize:  store.PermissionResize,
	ActionInstanceDelete:  store.PermissionInstanceDelete,
	ActionGPUAttach:       store.PermissionResize,
	ActionGPUDetach:       store.PermissionResize,
}

// TestRoleTemplateInstanceMatrix 逐条断言角色模板×实例动作的允许/拒绝。
func TestRoleTemplateInstanceMatrix(t *testing.T) {
	for _, tmpl := range store.RoleTemplates() {
		t.Run(tmpl.Name, func(t *testing.T) {
			e, st := newTestEngine(t)
			user := mustUser(t, st)
			node := mustNode(t, st)
			project := mustProject(t, st, node, user)
			inst := mustInstance(t, st, project, node)
			for _, perm := range tmpl.Permissions {
				mustGrant(t, st, user, store.ScopeInstance, &inst, perm)
			}
			held := make(map[store.Permission]bool)
			for _, perm := range tmpl.Permissions {
				held[perm] = true
			}
			// 实例创建/删除/卷管理不进模板：模板未含 instance_delete，删除一律拒绝。
			for action, perm := range instancePermActions {
				assertDecision(t, e, user, action, InstanceTarget(inst), held[perm], DenyNoGrant)
			}
		})
	}
}

// TestProjectActionMatrix 逐条断言 Project 作用域动作（单独授予语义）。
func TestProjectActionMatrix(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)

	items := []struct {
		action Action
		perm   store.Permission
	}{
		{ActionProjectView, store.PermissionView},
		{ActionInstanceCreate, store.PermissionInstanceCreate},
		{ActionVolumeCreate, store.PermissionVolumeManage},
	}
	held := make(map[store.Permission]bool)
	// 逐项单独授予：每步只有已授予的动作放开，其余拒绝。
	for _, it := range items {
		for _, other := range items {
			assertDecision(t, e, user, other.action, ProjectTarget(project), held[other.perm], DenyNoGrant)
		}
		mustGrant(t, st, user, store.ScopeProject, &project, it.perm)
		held[it.perm] = true
	}
	for _, it := range items {
		assertDecision(t, e, user, it.action, ProjectTarget(project), true, "")
	}
}

// TestVolumeActionMatrix 逐条断言卷动作（权限登记在归属 Project）。
func TestVolumeActionMatrix(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	vol := mustVolume(t, st, project, node)

	manageActions := []Action{ActionVolumeDelete, ActionVolumeResize, ActionVolumeAttach, ActionVolumeDetach}
	// 无授权：查看与管理全部拒绝。
	assertDecision(t, e, user, ActionVolumeView, VolumeTarget(vol), false, DenyNoGrant)
	for _, action := range manageActions {
		assertDecision(t, e, user, action, VolumeTarget(vol), false, DenyNoGrant)
	}
	// Project view → 仅查看放开。
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionView)
	assertDecision(t, e, user, ActionVolumeView, VolumeTarget(vol), true, "")
	for _, action := range manageActions {
		assertDecision(t, e, user, action, VolumeTarget(vol), false, DenyNoGrant)
	}
	// volume_manage → 管理动作放开。
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionVolumeManage)
	for _, action := range manageActions {
		assertDecision(t, e, user, action, VolumeTarget(vol), true, "")
	}
}

// TestPlatformActionMatrix 平台动作仅 platform_admin 允许。
func TestPlatformActionMatrix(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	platformActions := []Action{ActionNodeRegister, ActionNodeManage, ActionAuditView, ActionPlatformConfig, ActionGrantManage}
	for _, action := range platformActions {
		assertDecision(t, e, user, action, PlatformTarget(), false, DenyNoGrant)
	}
	mustGrant(t, st, user, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	for _, action := range platformActions {
		assertDecision(t, e, user, action, PlatformTarget(), true, "")
	}
}

// TestCrossUserIsolation 无授权时用户 A 对用户 B 的 project/instance/volume 一律拒绝。
func TestCrossUserIsolation(t *testing.T) {
	e, st := newTestEngine(t)
	userA := mustUser(t, st)
	userB := mustUser(t, st)
	node := mustNode(t, st)
	projectB := mustProject(t, st, node, userB)
	instB := mustInstance(t, st, projectB, node)
	volB := mustVolume(t, st, projectB, node)

	// A 在自己的资源上有全量授权，仍不得触及 B 的资源。
	projectA := mustProject(t, st, node, userA)
	instA := mustInstance(t, st, projectA, node)
	mustGrant(t, st, userA, store.ScopeProject, &projectA, store.PermissionView)
	mustGrant(t, st, userA, store.ScopeProject, &projectA, store.PermissionInstanceCreate)
	mustGrant(t, st, userA, store.ScopeProject, &projectA, store.PermissionVolumeManage)
	// 实例作用域全量权限（含 instance_delete，迁移 00008）。
	for _, perm := range store.ScopePermissions(store.ScopeInstance) {
		mustGrant(t, st, userA, store.ScopeInstance, &instA, perm)
	}

	for _, action := range []Action{ActionProjectView, ActionInstanceCreate, ActionVolumeCreate} {
		assertDecision(t, e, userA, action, ProjectTarget(projectB), false, DenyNoGrant)
	}
	for action := range instancePermActions {
		assertDecision(t, e, userA, action, InstanceTarget(instB), false, DenyNoGrant)
	}
	for _, action := range []Action{ActionVolumeView, ActionVolumeDelete, ActionVolumeResize, ActionVolumeAttach, ActionVolumeDetach} {
		assertDecision(t, e, userA, action, VolumeTarget(volB), false, DenyNoGrant)
	}
}

// TestSeparateGrantSemantics 单独授予语义：
// 有 ssh+power 无 instance_delete → 删除拒绝；有 volume_manage 无 instance_create → 创建拒绝。
func TestSeparateGrantSemantics(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst := mustInstance(t, st, project, node)

	// 实例 ssh+power（运维能力），无实例级 instance_delete。
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionSSH)
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionPower)
	assertDecision(t, e, user, ActionInstanceSSH, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionInstanceDelete, InstanceTarget(inst), false, DenyNoGrant)
	// 单独补授实例级 instance_delete → 删除放开，其余不变。
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	assertDecision(t, e, user, ActionInstanceDelete, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionInstanceResize, InstanceTarget(inst), false, DenyNoGrant)

	// Project volume_manage 无 instance_create → 卷创建放开、实例创建拒绝。
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionVolumeManage)
	assertDecision(t, e, user, ActionVolumeCreate, ProjectTarget(project), true, "")
	assertDecision(t, e, user, ActionInstanceCreate, ProjectTarget(project), false, DenyNoGrant)
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionInstanceCreate)
	assertDecision(t, e, user, ActionInstanceCreate, ProjectTarget(project), true, "")
}

// TestRevokeImmediate 撤销即时生效（判定无缓存，每次读库）。
func TestRevokeImmediate(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst := mustInstance(t, st, project, node)
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionPower)
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionResize)

	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst), true, "")
	if err := st.DeleteGrant(context.Background(), user, store.ScopeInstance, &inst, store.PermissionPower); err != nil {
		t.Fatalf("撤销: %v", err)
	}
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst), false, DenyNoGrant)
	assertDecision(t, e, user, ActionInstanceStop, InstanceTarget(inst), false, DenyNoGrant)
	assertDecision(t, e, user, ActionInstanceRebuild, InstanceTarget(inst), false, DenyNoGrant)
	// 未撤销的权限不受影响。
	assertDecision(t, e, user, ActionInstanceResize, InstanceTarget(inst), true, "")

	// 平台管理员撤销后全通失效。
	mustGrant(t, st, user, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst), true, "")
	if err := st.DeleteGrant(context.Background(), user, store.ScopePlatform, nil, store.PermissionPlatformAdmin); err != nil {
		t.Fatalf("撤销平台管理员: %v", err)
	}
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst), false, DenyNoGrant)
	assertDecision(t, e, user, ActionGrantManage, PlatformTarget(), false, DenyNoGrant)
}

// TestTemplatePlusIndividualStacking 模板授予与单独授予叠加。
func TestTemplatePlusIndividualStacking(t *testing.T) {
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst := mustInstance(t, st, project, node)

	// operator 模板 + 单独实例级 instance_delete（不进模板，单独授予）。
	if _, err := e.GrantRole(context.Background(), admin, user, inst, "operator"); err != nil {
		t.Fatalf("GrantRole: %v", err)
	}
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)
	assertDecision(t, e, user, ActionInstanceSSH, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionInstanceRebuild, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionInstanceDelete, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionInstanceResize, InstanceTarget(inst), false, DenyNoGrant)
	// 再单独补授实例 resize → 叠加放开。
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionResize)
	assertDecision(t, e, user, ActionInstanceResize, InstanceTarget(inst), true, "")
	assertDecision(t, e, user, ActionGPUAttach, InstanceTarget(inst), true, "")
}

// TestPlatformAdminAllAccess platform_admin 全通与普通用户对照。
func TestPlatformAdminAllAccess(t *testing.T) {
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	owner := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, owner)
	inst := mustInstance(t, st, project, node)
	vol := mustVolume(t, st, project, node)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	// 管理员对他人资源与平台操作全通（未持有任何 project/instance 显式授权）。
	assertDecision(t, e, admin, ActionProjectView, ProjectTarget(project), true, "")
	assertDecision(t, e, admin, ActionInstanceCreate, ProjectTarget(project), true, "")
	assertDecision(t, e, admin, ActionVolumeCreate, ProjectTarget(project), true, "")
	for action := range instancePermActions {
		assertDecision(t, e, admin, action, InstanceTarget(inst), true, "")
	}
	assertDecision(t, e, admin, ActionInstanceDelete, InstanceTarget(inst), true, "")
	assertDecision(t, e, admin, ActionVolumeDelete, VolumeTarget(vol), true, "")
	assertDecision(t, e, admin, ActionGrantManage, PlatformTarget(), true, "")
	assertDecision(t, e, admin, ActionNodeRegister, PlatformTarget(), true, "")
	assertDecision(t, e, admin, ActionAuditView, PlatformTarget(), true, "")

	// 普通用户（资源属主但无授权）对照：一律拒绝。
	for action := range instancePermActions {
		assertDecision(t, e, owner, action, InstanceTarget(inst), false, DenyNoGrant)
	}
	assertDecision(t, e, owner, ActionInstanceDelete, InstanceTarget(inst), false, DenyNoGrant)
	assertDecision(t, e, owner, ActionProjectView, ProjectTarget(project), false, DenyNoGrant)
	assertDecision(t, e, owner, ActionGrantManage, PlatformTarget(), false, DenyNoGrant)
}

// TestUnauthenticated 未认证（零值用户）一律拒绝。
func TestUnauthenticated(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst := mustInstance(t, st, project, node)
	mustGrant(t, st, user, store.ScopeInstance, &inst, store.PermissionView)

	assertDecision(t, e, uuid.Nil, ActionInstanceView, InstanceTarget(inst), false, DenyUnauthenticated)
	assertDecision(t, e, uuid.Nil, ActionGrantManage, PlatformTarget(), false, DenyUnauthenticated)
	assertDecision(t, e, uuid.Nil, ActionProjectView, ProjectTarget(project), false, DenyUnauthenticated)
}

// TestTargetNotFound 目标不存在（普通用户与管理员一致 404 语义）。
func TestTargetNotFound(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	mustGrant(t, st, user, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	regular := mustUser(t, st)

	for _, uid := range []uuid.UUID{user, regular} {
		assertDecision(t, e, uid, ActionProjectView, ProjectTarget(uuid.New()), false, DenyTargetNotFound)
		assertDecision(t, e, uid, ActionInstanceView, InstanceTarget(uuid.New()), false, DenyTargetNotFound)
		assertDecision(t, e, uid, ActionInstanceDelete, InstanceTarget(uuid.New()), false, DenyTargetNotFound)
		assertDecision(t, e, uid, ActionVolumeDelete, VolumeTarget(uuid.New()), false, DenyTargetNotFound)
	}
}

// TestScopeMismatch 动作与目标种类不匹配、未知动作、缺失目标标识。
func TestScopeMismatch(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst := mustInstance(t, st, project, node)

	assertDecision(t, e, user, ActionInstanceView, ProjectTarget(project), false, DenyScopeMismatch)
	assertDecision(t, e, user, ActionProjectView, InstanceTarget(inst), false, DenyScopeMismatch)
	assertDecision(t, e, user, ActionGrantManage, ProjectTarget(project), false, DenyScopeMismatch)
	assertDecision(t, e, user, ActionVolumeDelete, InstanceTarget(inst), false, DenyScopeMismatch)
	assertDecision(t, e, user, Action("bogus_action"), InstanceTarget(inst), false, DenyScopeMismatch)
	assertDecision(t, e, user, ActionInstanceView, InstanceTarget(uuid.Nil), false, DenyScopeMismatch)
	assertDecision(t, e, user, ActionProjectView, ProjectTarget(uuid.Nil), false, DenyScopeMismatch)
}

// TestOwnershipResolvedFromStore 归属经存储层解析：
// 实例授权不泄漏到同 Project 其他实例；instance_delete 为实例粒度，
// 不覆盖同 Project 其他实例（迁移 00008，设计 §2.2 删除列在实例行）。
func TestOwnershipResolvedFromStore(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst1 := mustInstance(t, st, project, node)
	inst2 := mustInstance(t, st, project, node)

	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionPower)
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst1), true, "")
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst2), false, DenyNoGrant)

	// 实例级 instance_delete 仅覆盖被授权实例本身。
	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionInstanceDelete)
	assertDecision(t, e, user, ActionInstanceDelete, InstanceTarget(inst1), true, "")
	assertDecision(t, e, user, ActionInstanceDelete, InstanceTarget(inst2), false, DenyNoGrant)
}

// TestProjectViewReadOnlyVisibility Project view 授予项目内实例与卷的只读可见性
// （设计 §2.2"查看 Project 资源"，解释项 E4）：查看类动作放开，
// ssh/power/resize/delete 等操作仍须逐项显式授权，view 不隐含任何操作能力。
func TestProjectViewReadOnlyVisibility(t *testing.T) {
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst1 := mustInstance(t, st, project, node)
	inst2 := mustInstance(t, st, project, node)
	vol := mustVolume(t, st, project, node)

	// 无授权：查看与操作全部拒绝。
	assertDecision(t, e, user, ActionInstanceView, InstanceTarget(inst1), false, DenyNoGrant)
	assertDecision(t, e, user, ActionVolumeView, VolumeTarget(vol), false, DenyNoGrant)

	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionView)
	assertDecision(t, e, user, ActionProjectView, ProjectTarget(project), true, "")
	// 项目内全部实例与卷的只读可见性（列表/详情查看）。
	for _, inst := range []uuid.UUID{inst1, inst2} {
		assertDecision(t, e, user, ActionInstanceView, InstanceTarget(inst), true, "")
		assertDecision(t, e, user, ActionSSHGrantView, InstanceTarget(inst), true, "")
		// 操作类动作不隐含，仍逐项拒绝。
		for _, action := range []Action{
			ActionInstanceSSH, ActionInstanceStart, ActionInstanceStop, ActionInstanceRestart,
			ActionInstanceRebuild, ActionInstanceResize, ActionInstanceDelete,
			ActionGPUAttach, ActionGPUDetach,
		} {
			assertDecision(t, e, user, action, InstanceTarget(inst), false, DenyNoGrant)
		}
	}
	assertDecision(t, e, user, ActionVolumeView, VolumeTarget(vol), true, "")
	for _, action := range []Action{ActionVolumeDelete, ActionVolumeResize, ActionVolumeAttach, ActionVolumeDetach} {
		assertDecision(t, e, user, action, VolumeTarget(vol), false, DenyNoGrant)
	}
	assertDecision(t, e, user, ActionInstanceCreate, ProjectTarget(project), false, DenyNoGrant)
	assertDecision(t, e, user, ActionVolumeCreate, ProjectTarget(project), false, DenyNoGrant)

	// 逐项补授操作权限后放开（view 之外仍须显式授权）。
	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionPower)
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst1), true, "")
	assertDecision(t, e, user, ActionInstanceStart, InstanceTarget(inst2), false, DenyNoGrant)

	// 实例作用域 view 仍用于把单个实例的可见性授予他人：
	// 另一用户仅获 inst1 的实例级 view，只见 inst1，不见 inst2/卷。
	other := mustUser(t, st)
	mustGrant(t, st, other, store.ScopeInstance, &inst1, store.PermissionView)
	assertDecision(t, e, other, ActionInstanceView, InstanceTarget(inst1), true, "")
	assertDecision(t, e, other, ActionInstanceView, InstanceTarget(inst2), false, DenyNoGrant)
	assertDecision(t, e, other, ActionVolumeView, VolumeTarget(vol), false, DenyNoGrant)
	assertDecision(t, e, other, ActionProjectView, ProjectTarget(project), false, DenyNoGrant)

	// Project view 不跨项目泄漏：他人项目的实例仍拒绝。
	otherProject := mustProject(t, st, node, other)
	otherInst := mustInstance(t, st, otherProject, node)
	assertDecision(t, e, user, ActionInstanceView, InstanceTarget(otherInst), false, DenyNoGrant)
}

// TestNoImplicitOwnerPermissions 归属不隐含授权：Project 属主无授权时同样拒绝（解释项）。
func TestNoImplicitOwnerPermissions(t *testing.T) {
	e, st := newTestEngine(t)
	owner := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, owner)
	inst := mustInstance(t, st, project, node)

	assertDecision(t, e, owner, ActionProjectView, ProjectTarget(project), false, DenyNoGrant)
	assertDecision(t, e, owner, ActionInstanceCreate, ProjectTarget(project), false, DenyNoGrant)
	assertDecision(t, e, owner, ActionInstanceView, InstanceTarget(inst), false, DenyNoGrant)
}
