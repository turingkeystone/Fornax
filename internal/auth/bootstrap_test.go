package auth

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// F19-fix：首任平台管理员自举（登录回调命中部署清单 → 同事务授予 + 审计）。

func newBootstrapHandler(t *testing.T, f *fakeOIDC, st *store.Store, subjects string) (*Handler, Config) {
	t.Helper()
	cfg := testConfig(f.issuer()).withDefaults()
	cfg.ServicePAT = "pat-" + randomTestString(t)
	cfg.BootstrapAdminSubjects = subjects
	h, err := NewHandler(context.Background(), cfg, st)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h, cfg
}

func platformAdminCount(t *testing.T, st *store.Store, userID uuid.UUID) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM grants WHERE user_id = $1 AND scope = 'platform' AND permission = 'platform_admin'`,
		userID).Scan(&n); err != nil {
		t.Fatalf("统计平台授权: %v", err)
	}
	return n
}

func bootstrapAuditCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = 'bootstrap_admin'`).Scan(&n); err != nil {
		t.Fatalf("统计自举审计: %v", err)
	}
	return n
}

func loginUser(t *testing.T, st *store.Store, f *fakeOIDC) store.User {
	t.Helper()
	u, err := st.UserByIdentity(context.Background(), f.issuer(), f.getSubject())
	if err != nil {
		t.Fatalf("登录用户应已登记: %v", err)
	}
	return u
}

func TestBootstrapAdminGrantedOnLogin(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newBootstrapHandler(t, f, st, f.getSubject())
	mux := newAuthMux(h)

	if rec := performLogin(t, mux, f); rec.Code != http.StatusFound {
		t.Fatalf("自举登录应成功: %d %s", rec.Code, rec.Body.String())
	}
	u := loginUser(t, st, f)
	if n := platformAdminCount(t, st, u.ID); n != 1 {
		t.Fatalf("命中清单应授予 platform_admin: %d", n)
	}
	// granted_by NULL（系统自举）+ 审计事件落库。
	var grantedBy *uuid.UUID
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT granted_by FROM grants WHERE user_id = $1`, u.ID).Scan(&grantedBy); err != nil {
		t.Fatal(err)
	}
	if grantedBy != nil {
		t.Fatalf("自举授予 granted_by 应为 NULL: %v", grantedBy)
	}
	var actorID *uuid.UUID
	var targetKind, authResult string
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT actor_id, target_kind, authorization_result FROM audit_events WHERE action = 'bootstrap_admin'`).
		Scan(&actorID, &targetKind, &authResult); err != nil {
		t.Fatalf("应有 bootstrap_admin 审计: %v", err)
	}
	if actorID != nil || targetKind != "platform" || authResult != "not_applicable" {
		t.Fatalf("自举审计字段不符: actor=%v kind=%s result=%s", actorID, targetKind, authResult)
	}
}

func TestBootstrapAdminIdempotentSecondLogin(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newBootstrapHandler(t, f, st, f.getSubject())
	mux := newAuthMux(h)

	performLogin(t, mux, f)
	if rec := performLogin(t, mux, f); rec.Code != http.StatusFound {
		t.Fatalf("第二次登录应成功: %d", rec.Code)
	}
	u := loginUser(t, st, f)
	if n := platformAdminCount(t, st, u.ID); n != 1 {
		t.Fatalf("重复登录不应重复授予: %d", n)
	}
	if n := bootstrapAuditCount(t, st); n != 1 {
		t.Fatalf("重复登录不应重复写审计: %d", n)
	}
}

func TestBootstrapAdminNotListedOrEmptyList(t *testing.T) {
	for _, tc := range []struct{ name, subjects string }{
		{"清单外身份", "some-other-subject"},
		{"空清单", ""},
		{"仅空白与逗号", " , ,, "},
		{"多条目均不命中", "aaa,bbb,ccc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newAuthTestStore(t)
			f := newFakeOIDC(t, testClientID)
			h, _ := newBootstrapHandler(t, f, st, tc.subjects)
			mux := newAuthMux(h)
			if rec := performLogin(t, mux, f); rec.Code != http.StatusFound {
				t.Fatalf("登录应正常成功: %d", rec.Code)
			}
			u := loginUser(t, st, f)
			if n := platformAdminCount(t, st, u.ID); n != 0 {
				t.Fatalf("未命中清单不应授予: %d", n)
			}
			if n := bootstrapAuditCount(t, st); n != 0 {
				t.Fatalf("未命中清单不应写审计: %d", n)
			}
		})
	}
}

func TestBootstrapAdminIssuerQualified(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	subject := f.getSubject()

	t.Run("issuer 匹配", func(t *testing.T) {
		h, _ := newBootstrapHandler(t, f, st, f.issuer()+"|"+subject)
		if rec := performLogin(t, newAuthMux(h), f); rec.Code != http.StatusFound {
			t.Fatalf("登录应成功: %d", rec.Code)
		}
		u := loginUser(t, st, f)
		if n := platformAdminCount(t, st, u.ID); n != 1 {
			t.Fatalf("issuer 限定匹配应授予: %d", n)
		}
	})

	t.Run("issuer 不匹配", func(t *testing.T) {
		st2 := newAuthTestStore(t)
		f2 := newFakeOIDC(t, testClientID)
		h, _ := newBootstrapHandler(t, f2, st2, "https://other-issuer.example.test|"+f2.getSubject())
		if rec := performLogin(t, newAuthMux(h), f2); rec.Code != http.StatusFound {
			t.Fatalf("登录应成功: %d", rec.Code)
		}
		u := loginUser(t, st2, f2)
		if n := platformAdminCount(t, st2, u.ID); n != 0 {
			t.Fatalf("issuer 不匹配不应授予: %d", n)
		}
		if n := bootstrapAuditCount(t, st2); n != 0 {
			t.Fatalf("issuer 不匹配不应写审计: %d", n)
		}
	})

	t.Run("多条目命中其一", func(t *testing.T) {
		st3 := newAuthTestStore(t)
		f3 := newFakeOIDC(t, testClientID)
		h, _ := newBootstrapHandler(t, f3, st3, "other-sub, "+f3.issuer()+"|"+f3.getSubject())
		if rec := performLogin(t, newAuthMux(h), f3); rec.Code != http.StatusFound {
			t.Fatalf("登录应成功: %d", rec.Code)
		}
		u := loginUser(t, st3, f3)
		if n := platformAdminCount(t, st3, u.ID); n != 1 {
			t.Fatalf("多条目命中其一应授予: %d", n)
		}
	})
}

func TestBootstrapAdminExistingGrantNoRegrant(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	ctx := context.Background()
	// 预先经正常管理路径授予（granted_by 非空）：登录不得重复授予或写自举审计。
	admin, err := st.UpsertUser(ctx, f.issuer(), "admin-sub", "admin-user")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertUser(ctx, f.issuer(), f.getSubject(), f.getUsername())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
		UserID: u.ID, Scope: store.ScopePlatform, Permission: store.PermissionPlatformAdmin, GrantedBy: admin.ID,
	}); err != nil {
		t.Fatal(err)
	}

	h, _ := newBootstrapHandler(t, f, st, f.getSubject())
	if rec := performLogin(t, newAuthMux(h), f); rec.Code != http.StatusFound {
		t.Fatalf("登录应成功: %d", rec.Code)
	}
	if n := platformAdminCount(t, st, u.ID); n != 1 {
		t.Fatalf("既有授权不应重复授予: %d", n)
	}
	if n := bootstrapAuditCount(t, st); n != 0 {
		t.Fatalf("既有授权不应写自举审计: %d", n)
	}
	var grantedBy *uuid.UUID
	if err := st.Pool().QueryRow(ctx, `SELECT granted_by FROM grants WHERE user_id = $1`, u.ID).Scan(&grantedBy); err != nil {
		t.Fatal(err)
	}
	if grantedBy == nil || *grantedBy != admin.ID {
		t.Fatalf("既有授权 granted_by 不应被改写: %v", grantedBy)
	}
}

func TestBootstrapAdminRegrantsAfterRevokeWhileListed(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	h, _ := newBootstrapHandler(t, f, st, f.getSubject())
	mux := newAuthMux(h)
	ctx := context.Background()

	performLogin(t, mux, f)
	u := loginUser(t, st, f)
	// 撤销走正常管理路径；清单仍含该身份 → 下次登录再次自举（部署手册要求先移除清单）。
	if err := st.DeleteGrant(ctx, u.ID, store.ScopePlatform, nil, store.PermissionPlatformAdmin); err != nil {
		t.Fatal(err)
	}
	if rec := performLogin(t, mux, f); rec.Code != http.StatusFound {
		t.Fatalf("重新登录应成功: %d", rec.Code)
	}
	if n := platformAdminCount(t, st, u.ID); n != 1 {
		t.Fatalf("清单仍在时撤销后登录应再次自举: %d", n)
	}
	if n := bootstrapAuditCount(t, st); n != 2 {
		t.Fatalf("两次实际授予应各写一条审计: %d", n)
	}
}

func TestBootstrapAdminDegradedLoginPath(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	ctx := context.Background()
	// 已有用户、用户名同步失败（降级登录）：命中清单同样自举。
	if _, err := st.UpsertUser(ctx, f.issuer(), f.getSubject(), f.getUsername()); err != nil {
		t.Fatal(err)
	}
	f.setUserBehavior(http.StatusInternalServerError, "")
	h, _ := newBootstrapHandler(t, f, st, f.getSubject())
	if rec := performLogin(t, newAuthMux(h), f); rec.Code != http.StatusFound {
		t.Fatalf("降级登录应成功: %d %s", rec.Code, rec.Body.String())
	}
	u := loginUser(t, st, f)
	if n := platformAdminCount(t, st, u.ID); n != 1 {
		t.Fatalf("降级路径命中清单应授予: %d", n)
	}
	if n := bootstrapAuditCount(t, st); n != 1 {
		t.Fatalf("降级路径授予应写审计: %d", n)
	}
}

func TestParseBootstrapAdmins(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []BootstrapAdminEntry
	}{
		{"空串", "", nil},
		{"空白", "   ", nil},
		{"仅逗号与空白", " , ,, ", nil},
		{"单 subject", "sub-1", []BootstrapAdminEntry{{Subject: "sub-1"}}},
		{"多 subject 与空白", " sub-1 , sub-2 ,", []BootstrapAdminEntry{{Subject: "sub-1"}, {Subject: "sub-2"}}},
		{"issuer 限定", "https://id.example.test|sub-1", []BootstrapAdminEntry{{Issuer: "https://id.example.test", Subject: "sub-1"}}},
		{"混合与段内空白", "sub-1, https://id.example.test | sub-2 ", []BootstrapAdminEntry{
			{Subject: "sub-1"}, {Issuer: "https://id.example.test", Subject: "sub-2"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseBootstrapAdmins(tc.raw)
			if err != nil {
				t.Fatalf("ParseBootstrapAdmins(%q): %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("解析结果不符: got %+v want %+v", got, tc.want)
			}
		})
	}
	invalid := []struct{ name, raw string }{
		{"缺 subject", "https://id.example.test|"},
		{"缺 issuer", "|sub-1"},
		{"多个分隔符", "https://id.example.test|sub-1|extra"},
		{"issuer 非 URL", "not-a-url|sub-1"},
		{"issuer 非 http(s)", "ftp://id.example.test|sub-1"},
		{"合法条目后跟非法条目", "sub-1,|sub-2"},
	}
	for _, tc := range invalid {
		t.Run("非法/"+tc.name, func(t *testing.T) {
			if _, err := ParseBootstrapAdmins(tc.raw); err == nil {
				t.Fatalf("ParseBootstrapAdmins(%q) 应报错", tc.raw)
			}
		})
	}
}

func TestNewHandlerInvalidBootstrapList(t *testing.T) {
	st := newAuthTestStore(t)
	f := newFakeOIDC(t, testClientID)
	cfg := testConfig(f.issuer()).withDefaults()
	cfg.ServicePAT = "pat-" + randomTestString(t)
	cfg.BootstrapAdminSubjects = "https://id.example.test|"
	if _, err := NewHandler(context.Background(), cfg, st); err == nil {
		t.Fatal("非法自举清单应启动失败")
	}
}
