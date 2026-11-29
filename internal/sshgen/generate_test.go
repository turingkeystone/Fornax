package sshgen

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/adapter"
	"github.com/turingkeystone/fornax/internal/store"
)

// 快照内容矩阵（授权 × 公钥 × 实例状态）、确定性、版本单调。

func newService(t *testing.T, st *store.Store, pusher ApplyPusher) *Service {
	t.Helper()
	svc, err := New(Config{Store: st, Pusher: pusher})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func TestSnapshotFullContent(t *testing.T) {
	f := newReadyFixture(t)
	svc := newService(t, f.st, &fakePusher{st: f.st})
	ctx := context.Background()

	snap, err := svc.build(ctx, f.node, uuid.Nil)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(snap.Targets) != 1 || len(snap.Users) != 1 || len(snap.Roles) != 1 {
		t.Fatalf("快照规模不符: users=%d roles=%d targets=%d", len(snap.Users), len(snap.Roles), len(snap.Targets))
	}
	tgt := snap.Targets[0]
	if tgt.ID != f.instance.String() || tgt.Host != "10.0.0.2" || tgt.Port != 22 || tgt.Username != "alice" {
		t.Fatalf("目标字段不符: %+v", tgt)
	}
	if tgt.HostKey.KeyType != "ssh-ed25519" || tgt.HostKey.KeyBase64 == "" {
		t.Fatalf("Host Key 不符: %+v", tgt.HostKey)
	}
	if len(tgt.Roles) != 1 || tgt.Roles[0] != targetRoleID(f.instance).String() {
		t.Fatalf("目标角色不符: %+v", tgt.Roles)
	}
	u := snap.Users[0]
	if u.ID != f.owner.String() || u.Username != "alice" {
		t.Fatalf("用户字段不符: %+v", u)
	}
	if len(u.PublicKeys) != 1 || u.PublicKeys[0].Label != "laptop" {
		t.Fatalf("用户公钥不符: %+v", u.PublicKeys)
	}
	if len(u.Roles) != 1 || u.Roles[0] != tgt.Roles[0] {
		t.Fatalf("用户角色授权不符: %+v", u.Roles)
	}
	// 角色 ID 确定性（同实例同 ID）。
	if snap.Roles[0].ID != targetRoleID(f.instance).String() {
		t.Fatalf("角色 ID 非确定性: %s", snap.Roles[0].ID)
	}
}

func TestSnapshotContentMatrix(t *testing.T) {
	ctx := context.Background()

	t.Run("无授权目标仍在快照但无用户角色", func(t *testing.T) {
		f := newReadyFixture(t)
		// 撤销 ssh 授权（直接删行）。
		if _, err := f.st.Pool().Exec(ctx,
			`DELETE FROM grants WHERE scope='instance' AND permission='ssh' AND target_id=$1`, f.instance); err != nil {
			t.Fatal(err)
		}
		svc := newService(t, f.st, nil)
		snap, err := svc.build(ctx, f.node, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Targets) != 1 || len(snap.Users) != 0 || len(snap.Roles) != 0 {
			t.Fatalf("无授权时 targets=%d users=%d roles=%d", len(snap.Targets), len(snap.Users), len(snap.Roles))
		}
		if len(snap.Targets[0].Roles) != 0 {
			t.Fatal("无授权目标不应有角色")
		}
	})

	t.Run("撤销公钥后用户无公钥", func(t *testing.T) {
		f := newReadyFixture(t)
		keys, _ := f.st.ListUserSSHKeys(ctx, f.owner)
		if err := f.st.RevokeUserSSHKey(ctx, keys[0].ID, f.owner); err != nil {
			t.Fatal(err)
		}
		svc := newService(t, f.st, nil)
		snap, err := svc.build(ctx, f.node, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Users) != 1 || len(snap.Users[0].PublicKeys) != 0 {
			t.Fatalf("撤销公钥后应保留用户但无公钥: %+v", snap.Users)
		}
	})

	t.Run("实例状态矩阵", func(t *testing.T) {
		for _, lc := range []string{"pending", "creating", "rebuilding", "deleting", "deleted", "failed"} {
			f := newReadyFixture(t)
			if _, err := f.st.Pool().Exec(ctx,
				`UPDATE instances SET lifecycle_state=$2 WHERE id=$1`, f.instance, lc); err != nil {
				t.Fatal(err)
			}
			svc := newService(t, f.st, nil)
			snap, err := svc.build(ctx, f.node, uuid.Nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(snap.Targets) != 0 {
				t.Fatalf("生命周期 %s 不应进快照", lc)
			}
		}
		// stopped 仍进快照（授权保持，运行状态另行展示）。
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx,
			`UPDATE instances SET lifecycle_state='stopped' WHERE id=$1`, f.instance); err != nil {
			t.Fatal(err)
		}
		svc := newService(t, f.st, nil)
		snap, err := svc.build(ctx, f.node, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Targets) != 1 {
			t.Fatal("stopped 实例应进快照")
		}
	})

	t.Run("缺HostKey或地址或账户不进快照", func(t *testing.T) {
		// 缺 Host Key。
		f := newReadyFixture(t)
		tx, _ := f.st.Pool().Begin(ctx)
		if err := store.RevokeInstanceHostKeysTx(ctx, tx, f.instance); err != nil {
			t.Fatal(err)
		}
		_ = tx.Commit(ctx)
		svc := newService(t, f.st, nil)
		snap, _ := svc.build(ctx, f.node, uuid.Nil)
		if len(snap.Targets) != 0 {
			t.Fatal("缺 Host Key 不应进快照")
		}
		// 缺地址。
		f2 := newReadyFixture(t)
		if _, err := f2.st.Pool().Exec(ctx, `UPDATE instances SET ssh_address=NULL WHERE id=$1`, f2.instance); err != nil {
			t.Fatal(err)
		}
		snap2, _ := newService(t, f2.st, nil).build(ctx, f2.node, uuid.Nil)
		if len(snap2.Targets) != 0 {
			t.Fatal("缺地址不应进快照")
		}
		// 缺账户映射。
		f3 := newReadyFixture(t)
		if _, err := f3.st.Pool().Exec(ctx, `DELETE FROM linux_accounts WHERE node_id=$1`, f3.node); err != nil {
			t.Fatal(err)
		}
		snap3, _ := newService(t, f3.st, nil).build(ctx, f3.node, uuid.Nil)
		if len(snap3.Targets) != 0 {
			t.Fatal("缺账户映射不应进快照")
		}
	})

	t.Run("多用户授权与跨实例角色", func(t *testing.T) {
		f := newReadyFixture(t)
		bob := mustUser(t, f.st, "bob")
		mustGrant(t, f.st, bob, store.ScopeInstance, &f.instance, store.PermissionSSH)
		mustUserKey(t, f.st, bob, testHostKeyLine(t), "desktop")
		inst2 := mustInstance(t, f.st, f.project, f.node, "inst-2", "running", "10.0.0.3")
		mustHostKeys(t, f.st, inst2, testHostKeyLine(t))
		mustGrant(t, f.st, bob, store.ScopeInstance, &inst2, store.PermissionSSH)

		snap, err := newService(t, f.st, nil).build(ctx, f.node, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Targets) != 2 || len(snap.Users) != 2 || len(snap.Roles) != 2 {
			t.Fatalf("多用户/多实例规模不符: %+v", snap)
		}
		var bobUser *adapter.User
		for i := range snap.Users {
			if snap.Users[i].ID == bob.String() {
				bobUser = &snap.Users[i]
			}
		}
		if bobUser == nil || len(bobUser.Roles) != 2 {
			t.Fatalf("bob 应持两个实例角色: %+v", bobUser)
		}
	})

	t.Run("排除目标撤下", func(t *testing.T) {
		f := newReadyFixture(t)
		snap, err := newService(t, f.st, nil).build(ctx, f.node, f.instance)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Targets) != 0 || len(snap.Users) != 0 || len(snap.Roles) != 0 {
			t.Fatalf("排除目标后快照应为空: %+v", snap)
		}
	})
}

func TestSnapshotDeterministic(t *testing.T) {
	f := newReadyFixture(t)
	// 追加多用户/多实例/多公钥，放大排序面。
	ctx := context.Background()
	bob := mustUser(t, f.st, "bob")
	mustGrant(t, f.st, bob, store.ScopeInstance, &f.instance, store.PermissionSSH)
	mustUserKey(t, f.st, bob, testHostKeyLine(t), "k1")
	mustUserKey(t, f.st, bob, testHostKeyLine(t), "k2")
	inst2 := mustInstance(t, f.st, f.project, f.node, "inst-2", "running", "10.0.0.3")
	mustHostKeys(t, f.st, inst2, testHostKeyLine(t))
	mustGrant(t, f.st, f.owner, store.ScopeInstance, &inst2, store.PermissionSSH)

	svc := newService(t, f.st, nil)
	first, err := svc.build(ctx, f.node, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	raw1, _ := marshalSnapshot(first)
	for i := 0; i < 3; i++ {
		again, err := svc.build(ctx, f.node, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		raw2, _ := marshalSnapshot(again)
		if string(raw1) != string(raw2) {
			t.Fatal("同输入应产生完全一致的快照 JSON")
		}
	}
}

func TestSnapshotVersionMonotonic(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()

	v1, err := svc.Regenerate(ctx, f.node)
	if err != nil || v1 != 1 {
		t.Fatalf("首次生成应版本 1: %d %v", v1, err)
	}
	// 内容不变 → 版本不变。
	vAgain, err := svc.Regenerate(ctx, f.node)
	if err != nil || vAgain != 1 {
		t.Fatalf("内容不变版本应保持 1: %d %v", vAgain, err)
	}
	// 撤销授权 → 内容变化 → 版本 2。
	if _, err := f.st.Pool().Exec(ctx,
		`DELETE FROM grants WHERE scope='instance' AND permission='ssh' AND target_id=$1`, f.instance); err != nil {
		t.Fatal(err)
	}
	v2, err := svc.Regenerate(ctx, f.node)
	if err != nil || v2 != 2 {
		t.Fatalf("撤权后应版本 2: %d %v", v2, err)
	}
	// 落库快照 JSON 内 version 与列一致。
	version, raw, err := f.st.SSHSnapshot(ctx, f.node)
	if err != nil || version != 2 {
		t.Fatalf("落库版本: %d %v", version, err)
	}
	var snap adapter.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != 2 {
		t.Fatalf("快照内 version 应为 2: %d", snap.Version)
	}
	if pusher.callCount() != 3 {
		t.Fatalf("每次 Regenerate 应尝试下发: %d", pusher.callCount())
	}
}

func TestSnapshotHostKeyPriority(t *testing.T) {
	f := newReadyFixture(t)
	ctx := context.Background()
	// 追加 rsa Host Key（ed25519 已存在），应仍选 ed25519。
	rsaLine := testRSAKeyLine(t)
	mustHostKeys(t, f.st, f.instance, testHostKeyLine(t), rsaLine)
	snap, err := newService(t, f.st, nil).build(ctx, f.node, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Targets[0].HostKey.KeyType != "ssh-ed25519" {
		t.Fatalf("应优先 ed25519: %s", snap.Targets[0].HostKey.KeyType)
	}
}

func TestSnapshotTargetNameCollision(t *testing.T) {
	f := newReadyFixture(t)
	ctx := context.Background()
	// 另一 Project 同名实例（节点内目标名冲突）。
	owner2 := mustUser(t, f.st, "carol")
	proj2 := mustProject(t, f.st, f.node, owner2)
	mustAccount(t, f.st, f.node, owner2, "carol")
	inst2 := mustInstance(t, f.st, proj2, f.node, "inst-1", "running", "10.0.0.9")
	mustHostKeys(t, f.st, inst2, testHostKeyLine(t))
	mustGrant(t, f.st, owner2, store.ScopeInstance, &inst2, store.PermissionSSH)

	snap, err := newService(t, f.st, nil).build(ctx, f.node, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Targets) != 2 {
		t.Fatalf("应两个目标: %d", len(snap.Targets))
	}
	if snap.Targets[0].Name == snap.Targets[1].Name {
		t.Fatal("目标名应唯一")
	}
	if err := snap.Validate(); err != nil {
		t.Fatalf("快照校验: %v", err)
	}
}

func TestRegenerateOfflineRecordsPending(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, offline: true}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()

	v, err := svc.Regenerate(ctx, f.node)
	if err != nil || v != 1 {
		t.Fatalf("离线生成应落库版本 1: %d %v", v, err)
	}
	st, err := f.st.SSHSnapshotStatus(ctx, f.node)
	if err != nil {
		t.Fatal(err)
	}
	if st.AppliedVersion != nil {
		t.Fatal("离线节点不应有已应用版本（待重连应用）")
	}
	// 重连后编排下发（fakePusher 转在线自动确认）→ 应用版本收敛。
	pusher.setOffline(false)
	pusher.mu.Lock()
	pusher.autoConfirm = true
	pusher.mu.Unlock()
	if err := pusher.SendSSHApply(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	st, _ = f.st.SSHSnapshotStatus(ctx, f.node)
	if st.AppliedVersion == nil || *st.AppliedVersion != 1 {
		t.Fatalf("重连应用后版本应 1: %+v", st)
	}
}
