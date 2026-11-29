package store

import (
	"slices"
	"testing"
)

func TestRoleTemplates(t *testing.T) {
	templates := RoleTemplates()
	if len(templates) != 3 {
		t.Fatalf("期望 3 个角色模板，得到 %d", len(templates))
	}
	if !slices.Equal(RoleViewer.Permissions, []Permission{PermissionView}) {
		t.Fatalf("查看档权限异常: %v", RoleViewer.Permissions)
	}
	if !slices.Equal(RoleOperator.Permissions, []Permission{PermissionView, PermissionSSH, PermissionPower}) {
		t.Fatalf("运维档权限异常: %v", RoleOperator.Permissions)
	}
	if !slices.Equal(RoleManager.Permissions, []Permission{PermissionView, PermissionSSH, PermissionPower, PermissionResize}) {
		t.Fatalf("管理档权限异常: %v", RoleManager.Permissions)
	}
	// 实例创建/删除与卷管理不在模板内，须单独授予（设计 §2.2）。
	for _, tmpl := range templates {
		for _, p := range tmpl.Permissions {
			if p == PermissionInstanceCreate || p == PermissionInstanceDelete || p == PermissionVolumeManage {
				t.Fatalf("模板 %s 不应包含单独授予的权限 %s", tmpl.Name, p)
			}
		}
	}
}

func TestScopePermissions(t *testing.T) {
	// 迁移 00008 起 instance_delete 登记在实例作用域（设计 §2.2 删除列在实例行）。
	cases := map[Scope][]Permission{
		ScopePlatform: {PermissionPlatformAdmin},
		ScopeProject:  {PermissionView, PermissionInstanceCreate, PermissionVolumeManage},
		ScopeInstance: {PermissionView, PermissionSSH, PermissionPower, PermissionResize, PermissionInstanceDelete},
	}
	for scope, want := range cases {
		if got := ScopePermissions(scope); !slices.Equal(got, want) {
			t.Fatalf("作用域 %s 权限异常: %v", scope, got)
		}
	}
	if ScopePermissions(Scope("bogus")) != nil {
		t.Fatal("未知作用域应返回 nil")
	}
}
