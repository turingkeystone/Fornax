package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

const testToken = "wg-admin-token-DO-NOT-LOG-9f3a"

func newTestAdapter(t *testing.T, f *fakeWarpgate, logger *slog.Logger) *Adapter {
	t.Helper()
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	a, err := New(Config{
		WarpgateAddr: f.addr(), WarpgateToken: f.token,
		StateDir: t.TempDir(), RequestTimeout: 5 * time.Second, Logger: logger,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func snapJSON(t *testing.T, s Snapshot) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	return b
}

func baseSnapshot() Snapshot {
	return Snapshot{
		Version: 1,
		Roles:   []Role{{ID: "r1", Name: "dev"}, {ID: "r2", Name: "ops"}},
		Users: []User{
			{ID: "u1", Username: "alice", PublicKeys: []PublicKey{{ID: "k1", Label: "laptop", OpenSSHPublicKey: "ssh-ed25519 AAAAalice"}}, Roles: []string{"r1"}},
			{ID: "u2", Username: "bob", PublicKeys: []PublicKey{{ID: "k2", Label: "desk", OpenSSHPublicKey: "ssh-ed25519 AAAAbob"}}, Roles: []string{"r2"}},
		},
		Targets: []Target{
			{ID: "t1", Name: "inst-1", Host: "10.0.0.2", Port: 22, Username: "alice",
				HostKey: HostKey{KeyType: "ssh-ed25519", KeyBase64: "BBBBhost1"}, Roles: []string{"r1"}},
		},
	}
}

// 三分支（新增/更新/撤销）+ 先撤后增顺序（应用流水语义断言）。
func TestApplyAddUpdateRevokeOrdering(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()

	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" || !res.Verified {
		t.Fatalf("v1 应用应成功: %+v", res)
	}

	// v2：撤销 r2/u2，新增 r3/u3/t2，更新 u1 公钥材料 + t1 地址。
	v2 := Snapshot{
		Version: 2,
		Roles:   []Role{{ID: "r1", Name: "dev"}, {ID: "r3", Name: "admin"}},
		Users: []User{
			{ID: "u1", Username: "alice", PublicKeys: []PublicKey{{ID: "k1", Label: "laptop", OpenSSHPublicKey: "ssh-ed25519 AAAAalice-NEW"}}, Roles: []string{"r1", "r3"}},
			{ID: "u3", Username: "carol", PublicKeys: []PublicKey{{ID: "k3", Label: "key", OpenSSHPublicKey: "ssh-ed25519 AAAAcarol"}}, Roles: []string{"r3"}},
		},
		Targets: []Target{
			{ID: "t1", Name: "inst-1", Host: "10.0.0.9", Port: 22, Username: "alice",
				HostKey: HostKey{KeyType: "ssh-ed25519", KeyBase64: "BBBBhost1"}, Roles: []string{"r1", "r3"}},
			{ID: "t2", Name: "inst-2", Host: "10.0.0.3", Port: 22, Username: "carol",
				HostKey: HostKey{KeyType: "ssh-ed25519", KeyBase64: "BBBBhost2"}, Roles: []string{"r3"}},
		},
	}
	res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
	if res.Error != "" || !res.Verified || res.AppliedVersion != 2 {
		t.Fatalf("v2 应用应成功并登记版本 2: %+v", res)
	}

	// 撤销分支：u2/r2 已删除。
	f.mu.Lock()
	for _, u := range f.users {
		if u.Username == "bob" {
			t.Fatal("u2(bob) 应已撤销")
		}
	}
	for _, r := range f.roles {
		if r.Name == "ops" {
			t.Fatal("r2(ops) 应已撤销")
		}
	}
	// 新增分支：u3/r3/t2 已创建。
	var hasCarol, hasAdmin, hasInst2 bool
	for _, u := range f.users {
		if u.Username == "carol" {
			hasCarol = true
		}
	}
	for _, r := range f.roles {
		if r.Name == "admin" {
			hasAdmin = true
		}
	}
	for _, tg := range f.targets {
		if tg.Name == "inst-2" {
			hasInst2 = true
		}
	}
	f.mu.Unlock()
	if !hasCarol || !hasAdmin || !hasInst2 {
		t.Fatalf("新增分支未生效: carol=%v admin=%v inst2=%v", hasCarol, hasAdmin, hasInst2)
	}

	// 更新分支：u1 公钥材料 + t1 地址已更新。
	f.mu.Lock()
	var uid string
	for id, u := range f.users {
		if u.Username == "alice" {
			uid = id
		}
	}
	keyUpdated := false
	for _, k := range f.keys[uid] {
		if k.OpenSSHPublicKey == "ssh-ed25519 AAAAalice-NEW" {
			keyUpdated = true
		}
	}
	hostUpdated := false
	for _, tg := range f.targets {
		if tg.Name == "inst-1" && tg.Options.Host == "10.0.0.9" {
			hostUpdated = true
		}
	}
	f.mu.Unlock()
	if !keyUpdated || !hostUpdated {
		t.Fatalf("更新分支未生效: key=%v host=%v", keyUpdated, hostUpdated)
	}

	// 先撤后增：应用流水中所有 revoke 步骤先于任何 add/update 步骤。
	entries, err := a.store.JournalEntries(2)
	if err != nil {
		t.Fatalf("读取流水: %v", err)
	}
	lastRevoke, firstMutate := -1, -1
	for i, e := range entries {
		switch e.Action {
		case "revoke":
			lastRevoke = i
		case "add", "update":
			if firstMutate == -1 {
				firstMutate = i
			}
		}
	}
	if lastRevoke == -1 || firstMutate == -1 {
		t.Fatalf("流水应含撤销与新增/更新: %+v", entries)
	}
	if lastRevoke > firstMutate {
		t.Fatalf("先撤后增顺序违反: lastRevoke=%d firstMutate=%d", lastRevoke, firstMutate)
	}
}

// 核验失败不登记版本（更新谎报：PUT 200 但不落状态）。
func TestVerifyFailureNoRegister(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	f.mu.Lock()
	f.noopUpdate = true
	f.mu.Unlock()

	v2 := baseSnapshot()
	v2.Version = 2
	v2.Targets[0].Host = "10.0.0.99" // 更新目标地址，但 PUT 谎报不落状态
	res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
	if res.Error == "" || res.Verified {
		t.Fatalf("核验应失败: %+v", res)
	}
	if res.AppliedVersion != 1 || res.LastValidVersion != 1 {
		t.Fatalf("核验失败版本不应推进: %+v", res)
	}
	st, _ := a.store.ApplyState()
	if st.AppliedVersion != 1 || st.LastValidVersion != 1 || st.LastError == "" {
		t.Fatalf("持久化版本应保持 1 且记录错误: %+v", st)
	}
}

// 中断后重应用幂等；已生效撤权保持不回滚。
func TestReapplyIdempotentAfterInterrupt(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	v2 := Snapshot{
		Version: 2,
		Roles:   []Role{{ID: "r1", Name: "dev"}},
		Users: []User{
			{ID: "u1", Username: "alice", PublicKeys: []PublicKey{{ID: "k1", Label: "laptop", OpenSSHPublicKey: "ssh-ed25519 AAAAalice"}}, Roles: []string{"r1"}},
			{ID: "u3", Username: "carol", PublicKeys: []PublicKey{{ID: "k3", Label: "key", OpenSSHPublicKey: "ssh-ed25519 AAAAcarol"}}, Roles: []string{"r1"}},
		},
		Targets: baseSnapshot().Targets,
	}
	// 注入：创建用户（POST /users）失败 → 撤销 u2 已生效后中断。
	f.mu.Lock()
	f.failFn = func(method, path string) int {
		if method == "POST" && path == "/users" {
			return 500
		}
		return 0
	}
	f.mu.Unlock()
	res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
	if res.Error == "" {
		t.Fatalf("中断应用应报错: %+v", res)
	}
	if res.AppliedVersion != 1 {
		t.Fatalf("中断不登记版本: %+v", res)
	}
	// 已生效撤权（u2 删除）保持。
	f.mu.Lock()
	for _, u := range f.users {
		if u.Username == "bob" {
			t.Fatal("已生效撤权 u2 不应回滚")
		}
	}
	f.failFn = nil
	f.mu.Unlock()

	// 重应用收敛（幂等）。
	if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" || res.AppliedVersion != 2 {
		t.Fatalf("重应用应收敛登记版本 2: %+v", res)
	}
	// 再次重应用：无重复对象，版本保持。
	if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" || res.AppliedVersion != 2 {
		t.Fatalf("重复应用应幂等: %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.users) != 2 {
		t.Fatalf("应恰有 2 用户（alice/carol），得 %d", len(f.users))
	}
	for _, u := range f.users {
		if u.Username == "bob" {
			t.Fatal("u2 不应被重建")
		}
	}
}

// 目标撤下：终止相关会话 + 移除 Host Key 信任 + 删除目标（会话终止调用断言）。
func TestTargetTeardown(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	tgID := a.store.targetMappingForTest(t, "t1")
	sessID := f.seedSession("alice", tgID)

	v2 := baseSnapshot()
	v2.Version = 2
	v2.Targets = nil // 撤下全部目标
	res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2))
	if res.Error != "" || !res.Verified {
		t.Fatalf("撤下应用应成功: %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.targets) != 0 {
		t.Fatalf("目标应已删除，得 %d", len(f.targets))
	}
	if len(f.knownHosts) != 0 {
		t.Fatalf("Host Key 信任应已移除，得 %d", len(f.knownHosts))
	}
	if len(f.closedSessions) != 1 || f.closedSessions[0] != sessID {
		t.Fatalf("应终止相关会话 %s，得 %v", sessID, f.closedSessions)
	}
	// 调用顺序：会话终止（POST /sessions/{id}/close）先于目标删除（DELETE /targets/{id}）。
	closeIdx, deleteIdx := -1, -1
	for i, c := range f.calls {
		if c.Method == "POST" && strings.HasSuffix(c.Path, "/close") {
			closeIdx = i
		}
		if c.Method == "DELETE" && strings.HasPrefix(c.Path, "/targets/") {
			deleteIdx = i
		}
	}
	if closeIdx == -1 || deleteIdx == -1 || closeIdx > deleteIdx {
		t.Fatalf("会话终止应先于目标删除: close=%d delete=%d", closeIdx, deleteIdx)
	}
}

// 版本单调：低于已应用版本拒绝回退。
func TestVersionMonotonic(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	v2 := baseSnapshot()
	v2.Version = 2
	if res := a.ApplySnapshot(ctx, 2, snapJSON(t, v2)); res.Error != "" {
		t.Fatalf("v2: %+v", res)
	}
	res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot()))
	if res.Error == "" || res.AppliedVersion != 2 {
		t.Fatalf("低版本应拒绝且保持已应用版本 2: %+v", res)
	}
}

// 对象映射持久化与重载：重开库映射仍在；新 Adapter 重应用幂等（不重复创建）。
func TestObjectMappingPersistence(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	dir := t.TempDir()
	a, err := New(Config{WarpgateAddr: f.addr(), WarpgateToken: f.token, StateDir: dir, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("v1: %+v", res)
	}
	uid := a.store.targetMappingForTest(t, "t1")
	_ = a.Close()

	// 重开库：映射仍在。
	st, err := openStore(dir + "/adapter.db")
	if err != nil {
		t.Fatalf("重开库: %v", err)
	}
	defer st.Close()
	tm, _ := st.Mappings(KindTarget)
	if tm["t1"] != uid {
		t.Fatalf("目标映射重载不符: %q != %q", tm["t1"], uid)
	}
	um, _ := st.Mappings(KindUser)
	if len(um) != 2 {
		t.Fatalf("用户映射应持久化 2 条，得 %d", len(um))
	}
	state, _ := st.ApplyState()
	if state.AppliedVersion != 1 || state.LastValidVersion != 1 {
		t.Fatalf("版本应持久化: %+v", state)
	}

	// 新 Adapter 重应用：经持久化映射收敛，不重复创建。
	a2, err := New(Config{WarpgateAddr: f.addr(), WarpgateToken: f.token, StateDir: dir, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New2: %v", err)
	}
	defer a2.Close()
	if res := a2.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot())); res.Error != "" {
		t.Fatalf("重载重应用: %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.users) != 2 || len(f.targets) != 1 || len(f.roles) != 2 {
		t.Fatalf("重应用不应重复创建: users=%d targets=%d roles=%d", len(f.users), len(f.targets), len(f.roles))
	}
}

// Token 不入日志（应用失败告警 + 客户端错误均不含 Token）。
func TestTokenNotLogged(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	a := newTestAdapter(t, f, logger)
	ctx := context.Background()
	f.mu.Lock()
	f.failFn = func(method, path string) int { return 500 }
	f.mu.Unlock()
	res := a.ApplySnapshot(ctx, 1, snapJSON(t, baseSnapshot()))
	if res.Error == "" {
		t.Fatal("应失败")
	}
	if strings.Contains(buf.String(), testToken) {
		t.Fatalf("日志含 Token: %s", buf.String())
	}
	if strings.Contains(res.Error, testToken) {
		t.Fatalf("应用错误含 Token: %s", res.Error)
	}
	// 客户端认证失败错误不含 Token。
	badClient, err := NewClient(f.addr(), "wrong-token", time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = badClient.ListUsers(ctx)
	if err == nil {
		t.Fatal("错误 Token 应 401")
	}
	if strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("客户端错误含 Token: %v", err)
	}
}

// targetMappingForTest 读取目标平台标识的 Warpgate ID（测试辅助）。
func (s *Store) targetMappingForTest(t *testing.T, pid string) string {
	t.Helper()
	m, err := s.Mappings(KindTarget)
	if err != nil {
		t.Fatalf("读取目标映射: %v", err)
	}
	if m[pid] == "" {
		t.Fatalf("目标 %s 无映射", pid)
	}
	return m[pid]
}
