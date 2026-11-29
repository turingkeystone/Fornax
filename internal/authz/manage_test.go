package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

func TestGrantRequiresAdmin(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	regular := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, regular)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	p := store.CreateGrantParams{UserID: regular, Scope: store.ScopeProject, TargetID: &project, Permission: store.PermissionView}
	if _, err := e.Grant(ctx, regular, p); !errors.Is(err, ErrForbidden) {
		t.Fatalf("非管理员授予应 ErrForbidden，得到 %v", err)
	}
	if _, err := e.Grant(ctx, uuid.Nil, p); !errors.Is(err, ErrForbidden) {
		t.Fatalf("未认证授予应 ErrForbidden，得到 %v", err)
	}
	if _, err := e.GrantRole(ctx, regular, regular, mustInstance(t, st, project, node), "viewer"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("非管理员模板授予应 ErrForbidden，得到 %v", err)
	}
	if err := e.Revoke(ctx, regular, regular, store.ScopeProject, &project, store.PermissionView); !errors.Is(err, ErrForbidden) {
		t.Fatalf("非管理员撤销应 ErrForbidden，得到 %v", err)
	}
	if _, err := e.ListGrants(ctx, regular, store.GrantFilter{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("非管理员列出应 ErrForbidden，得到 %v", err)
	}
	// 管理员授予成功，granted_by 记录管理员。
	g, err := e.Grant(ctx, admin, p)
	if err != nil {
		t.Fatalf("管理员授予: %v", err)
	}
	if g.GrantedBy == nil || *g.GrantedBy != admin {
		t.Fatalf("granted_by 应为管理员: %+v", g)
	}
}

func TestGrantValidationAndNotFound(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	missing := uuid.New()
	// 作用域×权限组合非法（project 作用域 instance_delete，迁移 00008 起拒绝）→ ErrInvalid。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeProject, TargetID: &project, Permission: store.PermissionInstanceDelete,
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法组合应 ErrInvalid，得到 %v", err)
	}
	// 实例级 instance_delete 为合法组合：目标不存在 → ErrNotFound（而非 ErrInvalid）。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeInstance, TargetID: &missing, Permission: store.PermissionInstanceDelete,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("实例级删除授权目标不存在应 ErrNotFound，得到 %v", err)
	}
	// 目标不存在 → store.ErrNotFound。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeProject, TargetID: &missing, Permission: store.PermissionView,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("目标不存在应 ErrNotFound，得到 %v", err)
	}
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeInstance, TargetID: &missing, Permission: store.PermissionView,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("实例不存在应 ErrNotFound，得到 %v", err)
	}
	// 授予对象不存在 → ErrNotFound。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: uuid.New(), Scope: store.ScopeProject, TargetID: &project, Permission: store.PermissionView,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("用户不存在应 ErrNotFound，得到 %v", err)
	}
}

func TestGrantRoleTemplates(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	inst := mustInstance(t, st, project, node)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	for _, tmpl := range store.RoleTemplates() {
		grants, err := e.GrantRole(ctx, admin, user, inst, tmpl.Name)
		if err != nil {
			t.Fatalf("GrantRole(%s): %v", tmpl.Name, err)
		}
		if len(grants) != len(tmpl.Permissions) {
			t.Fatalf("模板 %s 应授予 %d 条，得到 %d", tmpl.Name, len(tmpl.Permissions), len(grants))
		}
		// 幂等重放：返回既有记录，不新增。
		grants2, err := e.GrantRole(ctx, admin, user, inst, tmpl.Name)
		if err != nil {
			t.Fatalf("重复 GrantRole(%s): %v", tmpl.Name, err)
		}
		for i := range grants {
			if grants2[i].ID != grants[i].ID {
				t.Fatalf("模板 %s 重放应返回既有记录", tmpl.Name)
			}
		}
	}
	// manager 模板最终状态：实例作用域 4 条。
	grants, err := e.ListGrants(ctx, admin, store.GrantFilter{UserID: &user})
	if err != nil || len(grants) != 4 {
		t.Fatalf("模板叠加应共 4 条实例授权: %v, %d", err, len(grants))
	}

	// 未知模板 → ErrInvalid。
	if _, err := e.GrantRole(ctx, admin, user, inst, "superadmin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("未知模板应 ErrInvalid，得到 %v", err)
	}
	// 实例不存在 → ErrNotFound。
	if _, err := e.GrantRole(ctx, admin, user, uuid.New(), "viewer"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("实例不存在应 ErrNotFound，得到 %v", err)
	}
}

func TestRevokeNotFoundAndInvalid(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	if err := e.Revoke(ctx, admin, user, store.ScopeProject, &project, store.PermissionView); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("撤销未授予应 ErrNotFound，得到 %v", err)
	}
	if err := e.Revoke(ctx, admin, user, store.ScopeProject, &project, store.PermissionInstanceDelete); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法组合撤销应 ErrInvalid，得到 %v", err)
	}
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionView)
	if err := e.Revoke(ctx, admin, user, store.ScopeProject, &project, store.PermissionView); err != nil {
		t.Fatalf("撤销: %v", err)
	}
	assertDecision(t, e, user, ActionProjectView, ProjectTarget(project), false, DenyNoGrant)
}

func TestEffectivePermissions(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	other := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	otherProject := mustProject(t, st, node, other)
	inst1 := mustInstance(t, st, project, node)
	inst2 := mustInstance(t, st, project, node)
	otherInst := mustInstance(t, st, otherProject, node)

	// 用户授权：project view+volume_manage；inst1 operator 组合 + 实例级 instance_delete。
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionView)
	mustGrant(t, st, user, store.ScopeProject, &project, store.PermissionVolumeManage)
	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionView)
	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionSSH)
	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionPower)
	mustGrant(t, st, user, store.ScopeInstance, &inst1, store.PermissionInstanceDelete)
	// 他人授权不应出现在本人摘要。
	mustGrant(t, st, other, store.ScopeInstance, &otherInst, store.PermissionView)

	sum, err := e.EffectivePermissions(ctx, user)
	if err != nil {
		t.Fatalf("EffectivePermissions: %v", err)
	}
	if sum.PlatformAdmin {
		t.Fatal("普通用户 platform_admin 应为 false")
	}
	if len(sum.Projects) != 1 || sum.Projects[0].ProjectID != project {
		t.Fatalf("Project 摘要不符: %+v", sum.Projects)
	}
	if got := permSet(sum.Projects[0].Permissions); !got[store.PermissionView] || !got[store.PermissionVolumeManage] || len(got) != 2 {
		t.Fatalf("Project 权限不符: %v", sum.Projects[0].Permissions)
	}
	// inst1：实例授权（含实例级 instance_delete）；inst2：仅 Project view 派生的只读可见性。
	if len(sum.Instances) != 2 {
		t.Fatalf("实例摘要应含 inst1/inst2，得到 %+v", sum.Instances)
	}
	byID := make(map[uuid.UUID]InstancePermissions)
	for _, i := range sum.Instances {
		byID[i.InstanceID] = i
	}
	i1, ok := byID[inst1]
	if !ok || i1.ProjectID != project {
		t.Fatalf("inst1 摘要缺失或归属不符: %+v", i1)
	}
	if got := permSet(i1.Permissions); !got[store.PermissionView] || !got[store.PermissionSSH] || !got[store.PermissionPower] || !got[store.PermissionInstanceDelete] || len(got) != 4 {
		t.Fatalf("inst1 权限不符: %v", i1.Permissions)
	}
	i2, ok := byID[inst2]
	if !ok {
		t.Fatal("inst2 应因 Project view 只读可见性出现在摘要")
	}
	if got := permSet(i2.Permissions); !got[store.PermissionView] || len(got) != 1 {
		t.Fatalf("inst2 权限应仅 view（Project view 派生，不隐含操作）: %v", i2.Permissions)
	}
	if _, ok := byID[otherInst]; ok {
		t.Fatal("他人实例不应出现在摘要")
	}

	// 已删除实例不出现在摘要。
	if _, err := st.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state = 'deleted' WHERE id = $1`, inst2); err != nil {
		t.Fatalf("置删除态: %v", err)
	}
	sum, err = e.EffectivePermissions(ctx, user)
	if err != nil {
		t.Fatalf("EffectivePermissions: %v", err)
	}
	if len(sum.Instances) != 1 || sum.Instances[0].InstanceID != inst1 {
		t.Fatalf("已删除实例应被过滤: %+v", sum.Instances)
	}

	// platform_admin 摘要。
	mustGrant(t, st, user, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	sum, err = e.EffectivePermissions(ctx, user)
	if err != nil || !sum.PlatformAdmin {
		t.Fatalf("管理员摘要 platform_admin 应为 true: %v, %+v", err, sum)
	}

	// 无授权用户：空摘要。
	empty, err := e.EffectivePermissions(ctx, other)
	if err != nil {
		t.Fatalf("EffectivePermissions(other): %v", err)
	}
	if empty.PlatformAdmin || len(empty.Projects) != 0 {
		t.Fatalf("other 摘要应为空: %+v", empty)
	}
	if len(empty.Instances) != 1 || empty.Instances[0].InstanceID != otherInst {
		t.Fatalf("other 实例摘要不符: %+v", empty.Instances)
	}
}

// projects 摘要须以目标存在性兜底（规格 §8）：grants.target_id 为多态引用
// 无外键，Project 删除后残留授权不得出现在摘要。当前无 Project 删除业务
// 路径，测试直接删行模拟未来删除功能产生的残留状态。
func TestEffectivePermissionsProjectExistence(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	user := mustUser(t, st)
	node1 := mustNode(t, st)
	node2 := mustNode(t, st)
	projectA := mustProject(t, st, node1, user)
	projectB := mustProject(t, st, node2, user)
	instB := mustInstance(t, st, projectB, node2)

	mustGrant(t, st, user, store.ScopeProject, &projectA, store.PermissionView)
	mustGrant(t, st, user, store.ScopeProject, &projectB, store.PermissionView)
	mustGrant(t, st, user, store.ScopeInstance, &instB, store.PermissionSSH)

	sum, err := e.EffectivePermissions(ctx, user)
	if err != nil {
		t.Fatalf("EffectivePermissions: %v", err)
	}
	if len(sum.Projects) != 2 {
		t.Fatalf("删除前应含 2 个 Project: %+v", sum.Projects)
	}

	// 模拟 Project 硬删除（实例级联删除；grants 无外键残留）。
	if _, err := st.Pool().Exec(ctx, `DELETE FROM projects WHERE id = $1`, projectB); err != nil {
		t.Fatalf("删除 Project: %v", err)
	}
	sum, err = e.EffectivePermissions(ctx, user)
	if err != nil {
		t.Fatalf("EffectivePermissions: %v", err)
	}
	if len(sum.Projects) != 1 || sum.Projects[0].ProjectID != projectA {
		t.Fatalf("已删除 Project 的残留授权应被过滤: %+v", sum.Projects)
	}
	if len(sum.Instances) != 0 {
		t.Fatalf("已删除 Project 下实例不应出现在摘要: %+v", sum.Instances)
	}
	// 判定侧兜底不受影响：残留授权的操作仍被目标不存在拦截。
	assertDecision(t, e, user, ActionProjectView, ProjectTarget(projectB), false, DenyTargetNotFound)
}

func permSet(perms []store.Permission) map[store.Permission]bool {
	set := make(map[store.Permission]bool)
	for _, p := range perms {
		set[p] = true
	}
	return set
}
