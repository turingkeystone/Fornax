package sshgen

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 用户公钥管理：解析校验、登记/撤销即时触发快照更新、属主限定。

func TestParseUserKey(t *testing.T) {
	valid := testHostKeyLine(t)
	canonical, fp, err := parseUserKey(valid)
	if err != nil || canonical == "" || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("合法公钥应解析: %v", err)
	}
	// 带注释行 → 规整去注释。
	c2, fp2, err := parseUserKey(valid + " user@laptop")
	if err != nil || c2 != canonical || fp2 != fp {
		t.Fatalf("注释应剥离且指纹一致: %v", err)
	}
	for _, bad := range []string{
		"",
		"not-a-key",
		"ssh-ed25519",
		"ssh-ed25519 !!!",
		"ssh-dss AAAAB3NzaC1kc3MAAACBAM",
		"command=\"evil\" " + valid,
		valid + "\n" + valid,
		"ssh-ed25519 AAAA invalid-base64-%%%",
	} {
		if _, _, err := parseUserKey(bad); err == nil {
			t.Fatalf("非法公钥应拒绝: %q", bad)
		}
	}
}

func TestAddRevokeKeyRefreshesSnapshots(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	baseCalls := pusher.callCount()

	// 登记新公钥 → 即时刷新（快照含两枚公钥）。
	newLine := testHostKeyLine(t)
	key, err := svc.AddKey(ctx, f.owner, newLine, "phone")
	if err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if pusher.callCount() != baseCalls+1 {
		t.Fatal("登记公钥应即时触发快照下发")
	}
	_, raw, _ := f.st.SSHSnapshot(ctx, f.node)
	snap := mustParseSnapshot(t, raw)
	if len(snap.Users) != 1 || len(snap.Users[0].PublicKeys) != 2 {
		t.Fatalf("快照应含两枚公钥: %+v", snap.Users)
	}

	// 撤销 → 即时刷新（快照回到一枚公钥）。
	if err := svc.RevokeKey(ctx, f.owner, key.ID); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if pusher.callCount() != baseCalls+2 {
		t.Fatal("撤销公钥应即时触发快照下发")
	}
	_, raw, _ = f.st.SSHSnapshot(ctx, f.node)
	snap = mustParseSnapshot(t, raw)
	if len(snap.Users[0].PublicKeys) != 1 {
		t.Fatalf("撤销后快照应含一枚公钥: %+v", snap.Users)
	}
	// 撤销幂等性：再次撤销 → ErrNotFound。
	if err := svc.RevokeKey(ctx, f.owner, key.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("重复撤销应 ErrNotFound: %v", err)
	}
}

func TestKeyOwnerScope(t *testing.T) {
	f := newReadyFixture(t)
	svc := newService(t, f.st, nil)
	ctx := context.Background()
	keys, _ := f.st.ListUserSSHKeys(ctx, f.owner)
	bob := mustUser(t, f.st, "bob")
	// 他人密钥不可撤销。
	if err := svc.RevokeKey(ctx, bob, keys[0].ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("他人密钥撤销应 ErrNotFound: %v", err)
	}
	// 不存在密钥。
	if err := svc.RevokeKey(ctx, f.owner, uuid.New()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在密钥应 ErrNotFound: %v", err)
	}
}

func TestAddKeyDuplicateFingerprint(t *testing.T) {
	f := newReadyFixture(t)
	svc := newService(t, f.st, nil)
	ctx := context.Background()
	// 同材料再登记（即使带不同注释）→ 冲突。
	if _, err := svc.AddKey(ctx, f.owner, f.keyLine, "dup"); !errors.Is(err, store.ErrResourceConflict) {
		t.Fatalf("同指纹应冲突: %v", err)
	}
	// 他人登记同材料 → 同样冲突（指纹全局唯一）。
	bob := mustUser(t, f.st, "bob")
	if _, err := svc.AddKey(ctx, bob, f.keyLine, "dup"); !errors.Is(err, store.ErrResourceConflict) {
		t.Fatalf("跨用户同指纹应冲突: %v", err)
	}
}

func TestRefreshUserNodesScope(t *testing.T) {
	f := newReadyFixture(t)
	// 第二节点：bob 无授权 → 公钥变化只刷新 alice 授权所在节点。
	node2 := mustNode(t, f.st)
	owner2 := mustUser(t, f.st, "carol")
	proj2 := mustProject(t, f.st, node2, owner2)
	mustAccount(t, f.st, node2, owner2, "carol")
	inst2 := mustInstance(t, f.st, proj2, node2, "other", "running", "10.1.0.2")
	mustHostKeys(t, f.st, inst2, testHostKeyLine(t))
	mustGrant(t, f.st, owner2, store.ScopeInstance, &inst2, store.PermissionSSH)

	pusher := &fakePusher{st: f.st}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()
	if err := svc.RefreshUserNodes(ctx, f.owner); err != nil {
		t.Fatal(err)
	}
	pusher.mu.Lock()
	defer pusher.mu.Unlock()
	if len(pusher.calls) != 1 || pusher.calls[0] != f.node {
		t.Fatalf("应只刷新授权所在节点: %+v", pusher.calls)
	}
}
