package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// F19-fix：首任平台管理员自举存储层（授予与审计同事务、幂等）。

func bootstrapGrantCount(t *testing.T, s *Store, userID uuid.UUID) int {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM grants WHERE user_id = $1 AND scope = 'platform' AND permission = 'platform_admin'`,
		userID).Scan(&n); err != nil {
		t.Fatalf("统计授权: %v", err)
	}
	return n
}

func bootstrapAuditCount(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = 'bootstrap_admin'`).Scan(&n); err != nil {
		t.Fatalf("统计审计: %v", err)
	}
	return n
}

func TestBootstrapPlatformAdminGrantAndAudit(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)

	granted, err := s.BootstrapPlatformAdmin(ctx, user)
	if err != nil || !granted {
		t.Fatalf("首次自举应授予: %v %v", granted, err)
	}
	// grants：平台作用域、无目标、granted_by NULL（系统自举）。
	var scope, permission string
	var targetID, grantedBy *uuid.UUID
	if err := s.Pool().QueryRow(ctx,
		`SELECT scope, target_id, permission, granted_by FROM grants WHERE user_id = $1`, user).
		Scan(&scope, &targetID, &permission, &grantedBy); err != nil {
		t.Fatalf("读取授权: %v", err)
	}
	if scope != "platform" || targetID != nil || permission != "platform_admin" || grantedBy != nil {
		t.Fatalf("自举授权字段不符: scope=%s target=%v perm=%s by=%v", scope, targetID, permission, grantedBy)
	}
	// 审计：action=bootstrap_admin、操作者为空、not_applicable、details 含 user_id。
	var actorID *uuid.UUID
	var targetKind, authResult, details string
	if err := s.Pool().QueryRow(ctx,
		`SELECT actor_id, target_kind, authorization_result, details::text FROM audit_events WHERE action = 'bootstrap_admin'`).
		Scan(&actorID, &targetKind, &authResult, &details); err != nil {
		t.Fatalf("读取审计: %v", err)
	}
	if actorID != nil || targetKind != "platform" || authResult != "not_applicable" {
		t.Fatalf("自举审计字段不符: actor=%v kind=%s result=%s", actorID, targetKind, authResult)
	}
	if !strings.Contains(details, user.String()) || !strings.Contains(details, "platform_admin") {
		t.Fatalf("审计 details 应含 user_id 与权限: %s", details)
	}
}

func TestBootstrapPlatformAdminIdempotent(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)

	if granted, err := s.BootstrapPlatformAdmin(ctx, user); err != nil || !granted {
		t.Fatalf("首次自举: %v %v", granted, err)
	}
	granted, err := s.BootstrapPlatformAdmin(ctx, user)
	if err != nil || granted {
		t.Fatalf("重复自举应不授予: %v %v", granted, err)
	}
	if n := bootstrapGrantCount(t, s, user); n != 1 {
		t.Fatalf("授权应仅一条: %d", n)
	}
	if n := bootstrapAuditCount(t, s); n != 1 {
		t.Fatalf("审计应仅一条（幂等不重写）: %d", n)
	}
}

func TestBootstrapPlatformAdminExistingGrantUntouched(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	admin := mustUser(t, s)
	user := mustUser(t, s)

	// 既有授权来自正常管理路径（granted_by 非空）：自举不得重复授予或改写。
	g, err := s.CreateGrant(ctx, grantParams(user, ScopePlatform, nil, PermissionPlatformAdmin, admin))
	if err != nil {
		t.Fatalf("CreateGrant: %v", err)
	}
	granted, err := s.BootstrapPlatformAdmin(ctx, user)
	if err != nil || granted {
		t.Fatalf("已有授权时自举应不授予: %v %v", granted, err)
	}
	if n := bootstrapGrantCount(t, s, user); n != 1 {
		t.Fatalf("授权应仍仅一条: %d", n)
	}
	if n := bootstrapAuditCount(t, s); n != 0 {
		t.Fatalf("既有授权不应写自举审计: %d", n)
	}
	var grantedBy *uuid.UUID
	if err := s.Pool().QueryRow(ctx, `SELECT granted_by FROM grants WHERE id = $1`, g.ID).Scan(&grantedBy); err != nil {
		t.Fatal(err)
	}
	if grantedBy == nil || *grantedBy != admin {
		t.Fatalf("既有授权 granted_by 不应被改写: %v", grantedBy)
	}
}

func TestBootstrapPlatformAdminUserNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.BootstrapPlatformAdmin(context.Background(), uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("用户不存在应 ErrNotFound: %v", err)
	}
	if _, err := s.BootstrapPlatformAdmin(context.Background(), uuid.Nil); err == nil {
		t.Fatal("空用户 ID 应报错")
	}
}

func TestBootstrapPlatformAdminAtomicRollback(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)

	// 审计写入失败（表缺失）时授予须整体回滚（同事务语义）。
	if _, err := s.Pool().Exec(ctx, `DROP TABLE audit_events`); err != nil {
		t.Fatalf("移除审计表: %v", err)
	}
	if _, err := s.BootstrapPlatformAdmin(ctx, user); err == nil {
		t.Fatal("审计写入失败应返回错误")
	}
	if n := bootstrapGrantCount(t, s, user); n != 0 {
		t.Fatalf("审计失败时授予应回滚: %d", n)
	}
}
