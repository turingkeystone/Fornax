package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func mustVolume(t *testing.T, s *Store, projectID, nodeID, poolID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824) RETURNING id`,
		projectID, nodeID, poolID, "vol-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	return id
}

func grantParams(userID uuid.UUID, scope Scope, targetID *uuid.UUID, perm Permission, by uuid.UUID) CreateGrantParams {
	return CreateGrantParams{UserID: userID, Scope: scope, TargetID: targetID, Permission: perm, GrantedBy: by}
}

func TestCreateGrantAndIdempotent(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)

	g1, err := s.CreateGrant(ctx, grantParams(user, ScopeProject, &project, PermissionView, admin))
	if err != nil {
		t.Fatalf("CreateGrant: %v", err)
	}
	if g1.UserID != user || g1.Scope != ScopeProject || g1.TargetID == nil || *g1.TargetID != project ||
		g1.Permission != PermissionView || g1.GrantedBy == nil || *g1.GrantedBy != admin {
		t.Fatalf("授权字段不符: %+v", g1)
	}
	// 幂等：重复授予返回既有记录（同一 ID）。
	g2, err := s.CreateGrant(ctx, grantParams(user, ScopeProject, &project, PermissionView, admin))
	if err != nil {
		t.Fatalf("重复 CreateGrant: %v", err)
	}
	if g2.ID != g1.ID {
		t.Fatalf("重复授予应返回既有记录: %s != %s", g2.ID, g1.ID)
	}
	grants, err := s.ListGrants(ctx, GrantFilter{UserID: &user})
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	if len(grants) != 1 {
		t.Fatalf("重复授予不应新增记录，得到 %d 条", len(grants))
	}
}

func TestCreateGrantPlatformNullTarget(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)

	g1, err := s.CreateGrant(ctx, grantParams(user, ScopePlatform, nil, PermissionPlatformAdmin, admin))
	if err != nil {
		t.Fatalf("平台授予: %v", err)
	}
	if g1.TargetID != nil {
		t.Fatal("平台授权 target_id 应为 NULL")
	}
	g2, err := s.CreateGrant(ctx, grantParams(user, ScopePlatform, nil, PermissionPlatformAdmin, admin))
	if err != nil {
		t.Fatalf("重复平台授予: %v", err)
	}
	if g2.ID != g1.ID {
		t.Fatal("平台授权 NULL 目标应参与唯一比较（NULLS NOT DISTINCT）")
	}
}

// TestCreateGrantInstanceDelete 实例删除授权登记在实例作用域（设计 §2.2，迁移 00008）：
// 实例级授予成功且可撤销；Project 级组合被预校验拒绝。
func TestCreateGrantInstanceDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	inst := mustInstance(t, s, project, node)

	g, err := s.CreateGrant(ctx, grantParams(user, ScopeInstance, &inst, PermissionInstanceDelete, admin))
	if err != nil {
		t.Fatalf("实例级删除授权应成功: %v", err)
	}
	if g.Scope != ScopeInstance || g.TargetID == nil || *g.TargetID != inst || g.Permission != PermissionInstanceDelete {
		t.Fatalf("授权字段不符: %+v", g)
	}
	has, err := s.HasGrant(ctx, user, ScopeInstance, &inst, PermissionInstanceDelete)
	if err != nil || !has {
		t.Fatalf("HasGrant 应命中实例级删除授权: %v, %v", has, err)
	}
	// Project 作用域不再允许 instance_delete。
	if _, err := s.CreateGrant(ctx, grantParams(user, ScopeProject, &project, PermissionInstanceDelete, admin)); err == nil {
		t.Fatal("project 作用域 instance_delete 应被拒绝")
	}
	if err := s.DeleteGrant(ctx, user, ScopeInstance, &inst, PermissionInstanceDelete); err != nil {
		t.Fatalf("撤销实例级删除授权: %v", err)
	}
}

func TestCreateGrantValidation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	inst := mustInstance(t, s, project, node)

	cases := []struct {
		name string
		p    CreateGrantParams
	}{
		{"未知作用域", grantParams(user, Scope("bogus"), &project, PermissionView, admin)},
		{"平台作用域带目标", grantParams(user, ScopePlatform, &project, PermissionPlatformAdmin, admin)},
		{"平台作用域错误权限", grantParams(user, ScopePlatform, nil, PermissionView, admin)},
		{"project 作用域缺目标", grantParams(user, ScopeProject, nil, PermissionView, admin)},
		{"project 作用域实例权限", grantParams(user, ScopeProject, &project, PermissionSSH, admin)},
		{"project 作用域删除权限", grantParams(user, ScopeProject, &project, PermissionInstanceDelete, admin)},
		{"instance 作用域创建权限", grantParams(user, ScopeInstance, &inst, PermissionInstanceCreate, admin)},
		{"空用户", grantParams(uuid.Nil, ScopeProject, &project, PermissionView, admin)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.CreateGrant(ctx, tc.p); err == nil {
				t.Fatal("非法组合应报错")
			}
		})
	}
}

func TestCreateGrantMissingFK(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)

	// 用户不存在（外键 23503）→ ErrNotFound。
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	if _, err := s.CreateGrant(ctx, grantParams(uuid.New(), ScopeProject, &project, PermissionView, admin)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("用户不存在应返回 ErrNotFound，得到 %v", err)
	}
	// target_id 为多态引用（无外键）：目标存在性由 authz 层授予前核验，
	// 存储层不拒绝未知目标 ID。
	missing := uuid.New()
	if _, err := s.CreateGrant(ctx, grantParams(user, ScopeProject, &missing, PermissionView, admin)); err != nil {
		t.Fatalf("存储层不做目标存在性校验: %v", err)
	}
}

func TestCreateGrantsBatchAtomic(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	inst := mustInstance(t, s, project, node)

	// 批量中第二条用户不存在（外键失败）→ 事务整体回滚，第一条不落库。
	missing := uuid.New()
	_, err := s.CreateGrants(ctx, []CreateGrantParams{
		grantParams(user, ScopeInstance, &inst, PermissionView, admin),
		grantParams(missing, ScopeInstance, &inst, PermissionSSH, admin),
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("目标不存在应 ErrNotFound，得到 %v", err)
	}
	grants, err := s.ListGrants(ctx, GrantFilter{UserID: &user})
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("批量失败应整体回滚，得到 %d 条", len(grants))
	}

	// 非法作用域×权限组合（project 作用域 instance_delete，迁移 00008 起拒绝）：
	// 预校验拒绝，不写库。
	_, err = s.CreateGrants(ctx, []CreateGrantParams{
		grantParams(user, ScopeInstance, &inst, PermissionView, admin),
		grantParams(user, ScopeProject, &project, PermissionInstanceDelete, admin),
	})
	if err == nil {
		t.Fatal("非法组合批量应报错")
	}
	if grants, err := s.ListGrants(ctx, GrantFilter{UserID: &user}); err != nil || len(grants) != 0 {
		t.Fatalf("预校验失败不应写库: %v, %d 条", err, len(grants))
	}

	// 合法批量（模板组合）一次写入。
	batch := []CreateGrantParams{
		grantParams(user, ScopeInstance, &inst, PermissionView, admin),
		grantParams(user, ScopeInstance, &inst, PermissionSSH, admin),
		grantParams(user, ScopeInstance, &inst, PermissionPower, admin),
	}
	grants, err = s.CreateGrants(ctx, batch)
	if err != nil {
		t.Fatalf("CreateGrants: %v", err)
	}
	if len(grants) != 3 {
		t.Fatalf("应写入 3 条，得到 %d", len(grants))
	}
	// 幂等重放：同批再授予不新增。
	grants2, err := s.CreateGrants(ctx, batch)
	if err != nil {
		t.Fatalf("重复批量: %v", err)
	}
	for i := range grants {
		if grants2[i].ID != grants[i].ID {
			t.Fatal("重复批量应返回既有记录")
		}
	}
}

func TestDeleteGrant(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)

	if _, err := s.CreateGrant(ctx, grantParams(user, ScopeProject, &project, PermissionVolumeManage, admin)); err != nil {
		t.Fatalf("CreateGrant: %v", err)
	}
	if err := s.DeleteGrant(ctx, user, ScopeProject, &project, PermissionVolumeManage); err != nil {
		t.Fatalf("DeleteGrant: %v", err)
	}
	// 再撤销 → ErrNotFound。
	if err := s.DeleteGrant(ctx, user, ScopeProject, &project, PermissionVolumeManage); !errors.Is(err, ErrNotFound) {
		t.Fatalf("重复撤销应 ErrNotFound，得到 %v", err)
	}
	// 撤销不存在的权限 → ErrNotFound。
	if err := s.DeleteGrant(ctx, user, ScopeProject, &project, PermissionView); !errors.Is(err, ErrNotFound) {
		t.Fatalf("撤销未授予权限应 ErrNotFound，得到 %v", err)
	}
	// 平台授权撤销（NULL 目标）。
	if _, err := s.CreateGrant(ctx, grantParams(user, ScopePlatform, nil, PermissionPlatformAdmin, admin)); err != nil {
		t.Fatalf("平台授予: %v", err)
	}
	if err := s.DeleteGrant(ctx, user, ScopePlatform, nil, PermissionPlatformAdmin); err != nil {
		t.Fatalf("平台撤销: %v", err)
	}
	// 形态不符 → 错误。
	if err := s.DeleteGrant(ctx, user, ScopePlatform, &project, PermissionPlatformAdmin); err == nil {
		t.Fatal("平台作用域带目标应报错")
	}
}

func TestListGrantsFiltersAndHasGrant(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	userA := mustUser(t, s)
	userB := mustUser(t, s)
	node := mustNode(t, s)
	projectA := mustProject(t, s, node, userA)
	projectB := mustProject(t, s, node, userB)
	instA := mustInstance(t, s, projectA, node)

	must := func(p CreateGrantParams) {
		t.Helper()
		if _, err := s.CreateGrant(ctx, p); err != nil {
			t.Fatalf("CreateGrant: %v", err)
		}
	}
	must(grantParams(userA, ScopeProject, &projectA, PermissionView, admin))
	must(grantParams(userA, ScopeInstance, &instA, PermissionSSH, admin))
	must(grantParams(userB, ScopeProject, &projectB, PermissionView, admin))
	must(grantParams(userA, ScopePlatform, nil, PermissionPlatformAdmin, admin))

	all, err := s.ListGrants(ctx, GrantFilter{})
	if err != nil || len(all) != 4 {
		t.Fatalf("全量列表: %v, %d 条", err, len(all))
	}
	byUser, err := s.ListGrants(ctx, GrantFilter{UserID: &userA})
	if err != nil || len(byUser) != 3 {
		t.Fatalf("按用户过滤: %v, %d 条", err, len(byUser))
	}
	scope := ScopeProject
	byScope, err := s.ListGrants(ctx, GrantFilter{UserID: &userA, Scope: &scope})
	if err != nil || len(byScope) != 1 || *byScope[0].TargetID != projectA {
		t.Fatalf("按作用域过滤: %v, %+v", err, byScope)
	}
	platform := ScopePlatform
	byPlatform, err := s.ListGrants(ctx, GrantFilter{Scope: &platform})
	if err != nil || len(byPlatform) != 1 || byPlatform[0].TargetID != nil {
		t.Fatalf("平台过滤应隐含 NULL 目标: %v, %+v", err, byPlatform)
	}
	byTarget, err := s.ListGrants(ctx, GrantFilter{TargetID: &instA})
	if err != nil || len(byTarget) != 1 {
		t.Fatalf("按目标过滤: %v, %d 条", err, len(byTarget))
	}
	badScope := Scope("bogus")
	if _, err := s.ListGrants(ctx, GrantFilter{Scope: &badScope}); err == nil {
		t.Fatal("未知作用域过滤应报错")
	}

	has, err := s.HasGrant(ctx, userA, ScopeInstance, &instA, PermissionSSH)
	if err != nil || !has {
		t.Fatalf("HasGrant 应命中: %v, %v", has, err)
	}
	has, err = s.HasGrant(ctx, userB, ScopeInstance, &instA, PermissionSSH)
	if err != nil || has {
		t.Fatalf("跨用户不应命中: %v, %v", has, err)
	}
	has, err = s.HasGrant(ctx, userA, ScopePlatform, nil, PermissionPlatformAdmin)
	if err != nil || !has {
		t.Fatalf("平台 HasGrant 应命中: %v, %v", has, err)
	}
}
