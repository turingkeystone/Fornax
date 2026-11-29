package adapter

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// F14 复查应修项（M1–M9）回归测试。验证先行：各用例在修复前实际运行失败，
// 修复后通过（记录见 docs/reviews/F14-fix.md）。

// seedBuiltinObjects 预置 Warpgate 既有非平台对象（内置管理员用户 admin +
// 同名常规角色 + 默认角色），模拟真实部署的 Warpgate 初始状态（v0.30.4
// setup.rs bootstrap；docs/deployment/node.md §7）。
func seedBuiltinObjects(f *fakeWarpgate) (adminUID, adminRoleID, defaultRoleID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	adminRoleID = uuid.NewString()
	f.roles[adminRoleID] = WGRole{ID: adminRoleID, Name: "admin"}
	defaultRoleID = uuid.NewString()
	f.roles[defaultRoleID] = WGRole{ID: defaultRoleID, Name: "wg-default", IsDefault: true}
	adminUID = uuid.NewString()
	f.users[adminUID] = WGUser{ID: adminUID, Username: "admin"}
	f.keys[adminUID] = map[string]WGPublicKey{}
	f.userRoles[adminUID] = map[string]bool{adminRoleID: true}
	return
}

// M1：版本状态读失败必须 fail-closed 拒绝应用，不得以零值绕过版本守卫
// 触发任何 Warpgate 变更。
func TestApplyStateReadFailureFailClosed(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	v2 := baseSnapshot()
	v2.Version = 2
	if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" {
		t.Fatalf("v2 预登记: %+v", res)
	}
	// 使 apply_state 不可读（模拟瞬时读故障）。
	if _, err := a.store.db.Exec(`DROP TABLE apply_state`); err != nil {
		t.Fatalf("注入读故障: %v", err)
	}
	baseline := len(f.callsSnapshot()) // 扣除预登记调用
	res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot()))
	if res.Error == "" {
		t.Fatalf("版本状态读失败应拒绝应用: %+v", res)
	}
	calls := f.callsSnapshot()
	if len(calls) != baseline {
		t.Fatalf("读失败不得触发任何 Warpgate 调用（fail-open），新增 %d 次: %v", len(calls)-baseline, calls[baseline:])
	}
}

// M2：自然键采纳不得误纳 Warpgate 非平台对象（内置管理员/默认角色）。
func TestAdoptionExcludesNonPlatformObjects(t *testing.T) {
	ctx := context.Background()

	t.Run("映射库全新时同名碰撞拒绝采纳", func(t *testing.T) {
		f := newFakeWarpgate(testToken)
		defer f.close()
		adminUID, adminRoleID, defaultRoleID := seedBuiltinObjects(f)
		a := newTestAdapter(t, f, nil)
		s := Snapshot{
			Version: 1,
			Roles:   []Role{{ID: "r1", Name: "admin"}},
			Users:   []User{{ID: "u1", Username: "admin", Roles: []string{"r1"}}},
		}
		res := a.ApplySnapshot(ctx, 1, snapJSON(t, s))
		if res.Error == "" || res.Verified {
			t.Fatalf("全新映射库遇非平台同名对象应 fail-closed（不得采纳）: %+v", res)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if _, ok := f.users[adminUID]; !ok {
			t.Fatal("内置管理员用户不得被删除/波及")
		}
		if !f.userRoles[adminUID][adminRoleID] {
			t.Fatal("内置管理员角色授权不得被撤销")
		}
		if !f.roles[defaultRoleID].IsDefault {
			t.Fatal("默认角色 is_default 不得被改动")
		}
	})

	t.Run("有历史登记时内置管理员用户名仍排除采纳", func(t *testing.T) {
		f := newFakeWarpgate(testToken)
		defer f.close()
		adminUID, adminRoleID, _ := seedBuiltinObjects(f)
		a := newTestAdapter(t, f, nil)
		if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
			t.Fatalf("v1: %+v", res)
		}
		v2 := baseSnapshot()
		v2.Version = 2
		v2.Users = append(v2.Users, User{ID: "u9", Username: "admin", Roles: []string{"r1"}})
		res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
		if res.Error == "" || res.Verified {
			t.Fatalf("与内置管理员同名应 fail-closed（不得采纳管理员）: %+v", res)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if _, ok := f.users[adminUID]; !ok || !f.userRoles[adminUID][adminRoleID] {
			t.Fatal("内置管理员用户/授权不得被波及")
		}
	})

	t.Run("有历史登记时默认角色仍排除采纳", func(t *testing.T) {
		f := newFakeWarpgate(testToken)
		defer f.close()
		_, _, defaultRoleID := seedBuiltinObjects(f)
		a := newTestAdapter(t, f, nil)
		if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
			t.Fatalf("v1: %+v", res)
		}
		v2 := baseSnapshot()
		v2.Version = 2
		v2.Roles = append(v2.Roles, Role{ID: "r9", Name: "wg-default"})
		res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
		if res.Error == "" || res.Verified {
			t.Fatalf("与默认角色同名应 fail-closed（不得采纳默认角色）: %+v", res)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.roles[defaultRoleID].IsDefault {
			t.Fatal("默认角色 is_default 不得被改动")
		}
	})

	t.Run("更新角色保留原 is_default", func(t *testing.T) {
		f := newFakeWarpgate(testToken)
		defer f.close()
		a := newTestAdapter(t, f, nil)
		if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
			t.Fatalf("v1: %+v", res)
		}
		r1wid := a.store.roleMappingForTest(t, "r1")
		f.mu.Lock()
		role := f.roles[r1wid]
		role.IsDefault = true // 外部改动
		f.roles[r1wid] = role
		f.mu.Unlock()
		v2 := baseSnapshot()
		v2.Version = 2
		v2.Roles[0].Description = "updated"
		if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" {
			t.Fatalf("v2: %+v", res)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.roles[r1wid].IsDefault {
			t.Fatal("UpdateRole 不得将既有 is_default=true 置 false")
		}
	})
}

// M3：DELETE 谎报（204 但对象仍在）时核验必须失败、不登记版本。
func TestVerifyRevokedObjectsDeleteLie(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	f.mu.Lock()
	f.noopDelete = true
	f.mu.Unlock()
	v2 := Snapshot{
		Version: 2,
		Roles:   []Role{{ID: "r1", Name: "dev"}},
		Users:   []User{{ID: "u1", Username: "alice", PublicKeys: []PublicKey{{ID: "k1", Label: "laptop", OpenSSHPublicKey: "ssh-ed25519 AAAAalice"}}, Roles: []string{"r1"}}},
		Targets: baseSnapshot().Targets,
	}
	res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
	if res.Error == "" || res.Verified {
		t.Fatalf("撤下谎报应核验失败（不登记版本）: %+v", res)
	}
	if res.AppliedVersion != 1 || res.LastValidVersion != 1 {
		t.Fatalf("核验失败版本应保持 1: %+v", res)
	}
	if !strings.Contains(res.Error, "未撤下") {
		t.Fatalf("核验差异应点名未撤下对象: %s", res.Error)
	}
	st, _ := a.store.ApplyState()
	if st.AppliedVersion != 1 || st.LastError == "" {
		t.Fatalf("持久化版本应保持 1 且记录错误: %+v", st)
	}
}

// M4：公钥平台 ID 为快照级全局唯一（跨用户重复拒绝）。
func TestSnapshotCrossUserKeyIDUnique(t *testing.T) {
	s := baseSnapshot()
	s.Users[1].PublicKeys[0].ID = s.Users[0].PublicKeys[0].ID // 跨用户重复 k1
	if err := s.Validate(); err == nil {
		t.Fatal("跨用户重复公钥平台 ID 应校验失败")
	}
}

// M5：目标地址变更/异地址采纳后旧 host:port Host Key 信任必须清理。
func TestTargetAddressChangeCleansOldKnownHost(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	v2 := baseSnapshot()
	v2.Version = 2
	v2.Targets[0].Host = "10.0.0.9"
	if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" {
		t.Fatalf("v2: %+v", res)
	}
	assertNoKnownHost(t, f, "10.0.0.2", 22)
	assertKnownHost(t, f, "10.0.0.9", 22, "BBBBhost1")

	// 采纳路径：映射失效后按名称采纳异地址同名目标，旧地址信任同样清理。
	if err := a.store.DeleteMapping(KindTarget, "t1"); err != nil {
		t.Fatalf("删除目标映射: %v", err)
	}
	v3 := baseSnapshot()
	v3.Version = 3
	v3.Targets[0].Host = "10.0.0.7"
	if res := a.ApplySnapshot(ctx, 3, snapJSON(t, v3)); res.Error != "" {
		t.Fatalf("v3（采纳+地址变更）: %+v", res)
	}
	assertNoKnownHost(t, f, "10.0.0.9", 22)
	assertKnownHost(t, f, "10.0.0.7", 22, "BBBBhost1")
}

func assertNoKnownHost(t *testing.T, f *fakeWarpgate, host string, port int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, kh := range f.knownHosts {
		if kh.Host == host && kh.Port == port {
			t.Fatalf("旧地址 %s:%d Host Key 信任应已清理，仍在: %+v", host, port, kh)
		}
	}
}

func assertKnownHost(t *testing.T, f *fakeWarpgate, host string, port int, keyBase64 string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, kh := range f.knownHosts {
		if kh.Host == host && kh.Port == port && kh.KeyBase64 == keyBase64 {
			return
		}
	}
	t.Fatalf("地址 %s:%d 期望 Host Key %s 未登记", host, port, keyBase64)
}

// M6：公钥换属主后旧属主下凭据必须撤销（不得成无映射孤儿）。
func TestKeyOwnerChangeRevokesOldCredential(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	u1wid := a.store.userMappingForTest(t, "u1")
	u2wid := a.store.userMappingForTest(t, "u2")
	// v2：k1 从 u1 移至 u2（平台公钥 ID 不变，快照内仍全局唯一）。
	v2 := baseSnapshot()
	v2.Version = 2
	v2.Users[0].PublicKeys = nil
	v2.Users[1].PublicKeys = append(v2.Users[1].PublicKeys,
		PublicKey{ID: "k1", Label: "laptop", OpenSSHPublicKey: "ssh-ed25519 AAAAalice"})
	if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" || !res.Verified {
		t.Fatalf("v2（换属主）: %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.keys[u1wid]) != 0 {
		t.Fatalf("旧属主 u1 下凭据应已撤销，仍余 %d: %v", len(f.keys[u1wid]), f.keys[u1wid])
	}
	moved := false
	for _, k := range f.keys[u2wid] {
		if k.OpenSSHPublicKey == "ssh-ed25519 AAAAalice" {
			moved = true
		}
	}
	if !moved {
		t.Fatal("新属主 u2 下应重建 k1 凭据")
	}
}

// M7：目标安全配置漂移（allow_insecure_algos/auth.key_id/ticket 标志）必须
// 触发更新收敛；PUT 谎报时核验失败不登记版本。
func TestTargetSecurityFieldDrift(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	t1wid := a.store.targetMappingForTest(t, "t1")
	drift := func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		tg := f.targets[t1wid]
		tg.Options.AllowInsecureAlgos = true
		tg.Options.Auth.KeyID = "rogue-key"
		tg.TicketRequestsDisabled = false
		tg.TicketRequireApproval = true
		tg.RequireApproval = true
		f.targets[t1wid] = tg
	}
	drift()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("重应用应收敛漂移: %+v", res)
	}
	f.mu.Lock()
	tg := f.targets[t1wid]
	f.mu.Unlock()
	if tg.Options.AllowInsecureAlgos || tg.Options.Auth.KeyID != "" {
		t.Fatalf("安全配置漂移应被更新收敛: %+v", tg.Options)
	}
	if !tg.TicketRequestsDisabled || tg.TicketRequireApproval || tg.RequireApproval {
		t.Fatalf("ticket/审批标志漂移应被更新收敛: %+v", tg)
	}
	// 漂移 + PUT 谎报 → 核验失败，版本保持。
	drift()
	f.mu.Lock()
	f.noopUpdate = true
	f.mu.Unlock()
	res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot()))
	if res.Error == "" || res.Verified {
		t.Fatalf("安全字段漂移且更新谎报应核验失败: %+v", res)
	}
	if res.AppliedVersion != 1 || res.LastValidVersion != 1 {
		t.Fatalf("核验失败版本应保持: %+v", res)
	}
}

// M9：应用流水保留策略——超期流水清理，近期与当前版本流水保留。
func TestJournalRetentionCleanup(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	now := time.Now()
	old := JournalEntry{Version: 99, Step: "001", ObjectKind: KindUser, PlatformID: "u-old", Action: "register", OK: true, At: now.Add(-31 * 24 * time.Hour)}
	recent := JournalEntry{Version: 98, Step: "001", ObjectKind: KindUser, PlatformID: "u-recent", Action: "register", OK: true, At: now.Add(-24 * time.Hour)}
	if err := a.store.Journal(old); err != nil {
		t.Fatalf("Journal old: %v", err)
	}
	if err := a.store.Journal(recent); err != nil {
		t.Fatalf("Journal recent: %v", err)
	}
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	entries, err := a.store.JournalEntries(99)
	if err != nil {
		t.Fatalf("JournalEntries 99: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("超期流水应已清理，仍余 %d 条", len(entries))
	}
	entries, err = a.store.JournalEntries(98)
	if err != nil || len(entries) != 1 {
		t.Fatalf("近期流水应保留: %d 条 %v", len(entries), err)
	}
	entries, err = a.store.JournalEntries(1)
	if err != nil || len(entries) == 0 {
		t.Fatalf("当前版本流水应保留: %d 条 %v", len(entries), err)
	}
}

// roleMappingForTest/userMappingForTest 读取对象映射（测试辅助）。
func (s *Store) roleMappingForTest(t *testing.T, pid string) string {
	t.Helper()
	m, err := s.Mappings(KindRole)
	if err != nil || m[pid] == "" {
		t.Fatalf("角色 %s 无映射: %v", pid, err)
	}
	return m[pid]
}

func (s *Store) userMappingForTest(t *testing.T, pid string) string {
	t.Helper()
	m, err := s.Mappings(KindUser)
	if err != nil || m[pid] == "" {
		t.Fatalf("用户 %s 无映射: %v", pid, err)
	}
	return m[pid]
}
