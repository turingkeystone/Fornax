package authz

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// F15 SSH 授权变化触发点：实例 ssh 授权授予/撤销/含 ssh 的角色模板
// 即时通知目标节点快照刷新；非 ssh 权限不通知。

func TestSSHRefreshHook(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	regular := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, regular)
	inst := mustInstance(t, st, project, node)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	var notified []uuid.UUID
	e.SetSSHRefresh(func(_ context.Context, nodeID uuid.UUID) { notified = append(notified, nodeID) })

	// 授予 ssh → 通知目标节点。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: regular, Scope: store.ScopeInstance, TargetID: &inst, Permission: store.PermissionSSH,
	}); err != nil {
		t.Fatal(err)
	}
	if len(notified) != 1 || notified[0] != node {
		t.Fatalf("ssh 授予应通知节点: %+v", notified)
	}

	// 授予 view（非 ssh）→ 不通知。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: regular, Scope: store.ScopeInstance, TargetID: &inst, Permission: store.PermissionView,
	}); err != nil {
		t.Fatal(err)
	}
	if len(notified) != 1 {
		t.Fatalf("view 授予不应通知: %+v", notified)
	}

	// 撤销 ssh → 通知。
	if err := e.Revoke(ctx, admin, regular, store.ScopeInstance, &inst, store.PermissionSSH); err != nil {
		t.Fatal(err)
	}
	if len(notified) != 2 {
		t.Fatalf("ssh 撤销应通知: %+v", notified)
	}

	// operator 模板（含 ssh）→ 通知；viewer 模板（无 ssh）→ 不通知。
	if _, err := e.GrantRole(ctx, admin, regular, inst, "operator"); err != nil {
		t.Fatal(err)
	}
	if len(notified) != 3 {
		t.Fatalf("operator 模板应通知: %+v", notified)
	}
	inst2 := mustInstance(t, st, project, node)
	if _, err := e.GrantRole(ctx, admin, regular, inst2, "viewer"); err != nil {
		t.Fatal(err)
	}
	if len(notified) != 3 {
		t.Fatalf("viewer 模板不应通知: %+v", notified)
	}

	// 未注入钩子时不 panic（关闭通知）。
	e.SetSSHRefresh(nil)
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: regular, Scope: store.ScopeInstance, TargetID: &inst2, Permission: store.PermissionSSH,
	}); err != nil {
		t.Fatal(err)
	}
}
