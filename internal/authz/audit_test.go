package authz

import (
	"context"
	"testing"

	"github.com/turingkeystone/fornax/internal/store"
)

// captureRecorder 为测试用审计钩子，捕获写入事件供逐条断言。
type captureRecorder struct{ events []store.AuditEvent }

func (r *captureRecorder) RecordAudit(_ context.Context, ev store.AuditEvent) {
	r.events = append(r.events, ev)
}

func (r *captureRecorder) byAction(action string) []store.AuditEvent {
	var out []store.AuditEvent
	for _, ev := range r.events {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

// TestAuditGrantHooks 验证授权变更审计钩子（授予/角色批量/撤销，关键路径逐条）。
func TestAuditGrantHooks(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	rec := &captureRecorder{}
	e.SetAuditRecorder(rec)
	admin := mustUser(t, st)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	instance := mustInstance(t, st, project, node)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)

	// 单条授予 → grant_create。
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeProject, TargetID: &project, Permission: store.PermissionView,
	}); err != nil {
		t.Fatalf("授予: %v", err)
	}
	creates := rec.byAction(store.AuditGrantCreate)
	if len(creates) != 1 {
		t.Fatalf("应记录 1 条 grant_create，得到 %d", len(creates))
	}
	ev := creates[0]
	if ev.ActorID == nil || *ev.ActorID != admin || ev.AuthorizationResult != store.AuditAuthAllowed {
		t.Fatalf("grant_create 操作者/授权结果不符: %+v", ev)
	}
	if ev.TargetKind != string(store.ScopeProject) || ev.TargetID == nil || *ev.TargetID != project {
		t.Fatalf("grant_create 目标不符: %+v", ev)
	}

	// 角色模板批量授予 → grant_role。
	if _, err := e.GrantRole(ctx, admin, user, instance, "operator"); err != nil {
		t.Fatalf("角色授予: %v", err)
	}
	roles := rec.byAction(store.AuditGrantRole)
	if len(roles) != 1 || roles[0].TargetID == nil || *roles[0].TargetID != instance {
		t.Fatalf("应记录 1 条 grant_role 关联实例，得到 %+v", roles)
	}

	// 撤销 → grant_revoke。
	if err := e.Revoke(ctx, admin, user, store.ScopeProject, &project, store.PermissionView); err != nil {
		t.Fatalf("撤销: %v", err)
	}
	revokes := rec.byAction(store.AuditGrantRevoke)
	if len(revokes) != 1 || revokes[0].ActorID == nil || *revokes[0].ActorID != admin {
		t.Fatalf("应记录 1 条 grant_revoke，得到 %+v", revokes)
	}

	// 非管理员授予被拒 → 不记录成功审计。
	before := len(rec.events)
	if _, err := e.Grant(ctx, user, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeProject, TargetID: &project, Permission: store.PermissionView,
	}); err == nil {
		t.Fatal("非管理员授予应拒绝")
	}
	if len(rec.events) != before {
		t.Fatalf("拒绝的授予不应记录成功审计，事件数 %d→%d", before, len(rec.events))
	}
}

// TestAuditDisabled 验证未注入审计钩子时不影响授权管理（兼容）。
func TestAuditDisabled(t *testing.T) {
	ctx := context.Background()
	e, st := newTestEngine(t)
	admin := mustUser(t, st)
	user := mustUser(t, st)
	node := mustNode(t, st)
	project := mustProject(t, st, node, user)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	if _, err := e.Grant(ctx, admin, store.CreateGrantParams{
		UserID: user, Scope: store.ScopeProject, TargetID: &project, Permission: store.PermissionView,
	}); err != nil {
		t.Fatalf("未注入审计钩子授予应正常: %v", err)
	}
}
