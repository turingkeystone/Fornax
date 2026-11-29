package sshgen

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 就绪判定逐条 + 新节点首次有效授权门控。

func TestReadinessHappyPath(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()

	// 未生成快照 → 不就绪。
	info, err := svc.InstanceSSHStatus(ctx, f.instance)
	if err != nil {
		t.Fatal(err)
	}
	if info.Ready || !slices.Contains(info.Reasons, ReasonSnapshotNotGenerated) {
		t.Fatalf("未生成快照应不就绪: %+v", info)
	}
	// 生成并确认应用 → 就绪。
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	info, err = svc.InstanceSSHStatus(ctx, f.instance)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Ready || len(info.Reasons) != 0 {
		t.Fatalf("齐备应就绪: %+v", info)
	}
	if info.Connection == nil || info.Connection.Host != "node.example.test" ||
		info.Connection.Port != 2222 || info.Connection.Username != "alice" || info.Connection.TargetName != "inst-1" {
		t.Fatalf("连接信息不符: %+v", info.Connection)
	}
}

func TestReadinessReasons(t *testing.T) {
	ctx := context.Background()

	check := func(t *testing.T, f *readyFixture, wantReason string) {
		t.Helper()
		svc := newService(t, f.st, &fakePusher{st: f.st, autoConfirm: true})
		if _, err := svc.Regenerate(ctx, f.node); err != nil {
			t.Fatal(err)
		}
		info, err := svc.InstanceSSHStatus(ctx, f.instance)
		if err != nil {
			t.Fatal(err)
		}
		if info.Ready || !slices.Contains(info.Reasons, wantReason) {
			t.Fatalf("应含原因 %s: %+v", wantReason, info)
		}
	}

	t.Run("创建未完成", func(t *testing.T) {
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state='creating' WHERE id=$1`, f.instance); err != nil {
			t.Fatal(err)
		}
		check(t, f, ReasonInstanceNotCreated)
	})
	t.Run("已删除", func(t *testing.T) {
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state='deleted' WHERE id=$1`, f.instance); err != nil {
			t.Fatal(err)
		}
		check(t, f, ReasonInstanceDeleted)
	})
	t.Run("HostKey缺失", func(t *testing.T) {
		f := newReadyFixture(t)
		tx, _ := f.st.Pool().Begin(ctx)
		if err := store.RevokeInstanceHostKeysTx(ctx, tx, f.instance); err != nil {
			t.Fatal(err)
		}
		_ = tx.Commit(ctx)
		check(t, f, ReasonHostKeyMissing)
	})
	t.Run("地址缺失", func(t *testing.T) {
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx, `UPDATE instances SET ssh_address=NULL WHERE id=$1`, f.instance); err != nil {
			t.Fatal(err)
		}
		check(t, f, ReasonAddressMissing)
	})
	t.Run("账户缺失", func(t *testing.T) {
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx, `DELETE FROM linux_accounts WHERE node_id=$1`, f.node); err != nil {
			t.Fatal(err)
		}
		check(t, f, ReasonAccountMissing)
	})
	t.Run("节点入口缺失", func(t *testing.T) {
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx, `UPDATE nodes SET warpgate_host='', warpgate_port=NULL WHERE id=$1`, f.node); err != nil {
			t.Fatal(err)
		}
		check(t, f, ReasonNodeEndpointMissing)
	})
	t.Run("无ssh授权", func(t *testing.T) {
		f := newReadyFixture(t)
		if _, err := f.st.Pool().Exec(ctx,
			`DELETE FROM grants WHERE scope='instance' AND permission='ssh' AND target_id=$1`, f.instance); err != nil {
			t.Fatal(err)
		}
		check(t, f, ReasonNoSSHGrant)
	})
	t.Run("实例不存在", func(t *testing.T) {
		f := newReadyFixture(t)
		svc := newService(t, f.st, nil)
		if _, err := svc.InstanceSSHStatus(ctx, uuid.New()); err == nil {
			t.Fatal("不存在实例应报错")
		}
	})
}

func TestReadinessNewNodeNeverValid(t *testing.T) {
	f := newReadyFixture(t)
	// 只生成不下发确认（模拟新节点从未成功应用授权）。
	svc := newService(t, f.st, &fakePusher{st: f.st})
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	info, err := svc.InstanceSSHStatus(ctx, f.instance)
	if err != nil {
		t.Fatal(err)
	}
	if info.Ready || !slices.Contains(info.Reasons, ReasonSSHNeverValid) {
		t.Fatalf("新节点首次有效授权前应不就绪: %+v", info)
	}
	// 首次核验成功（applied=last_valid=期望版本）→ 就绪。
	if err := f.st.UpdateSSHApplyStatus(ctx, f.node, 1, 1); err != nil {
		t.Fatal(err)
	}
	info, _ = svc.InstanceSSHStatus(ctx, f.instance)
	if !info.Ready {
		t.Fatalf("首次有效授权后应就绪: %+v", info)
	}
}

func TestReadinessVersionMismatch(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	// 撤权 → 期望版本 2，但节点仍停在版本 1（离线撤权待重连）。
	pusher.setOffline(true)
	if _, err := f.st.Pool().Exec(ctx,
		`DELETE FROM grants WHERE scope='instance' AND permission='ssh' AND target_id=$1`, f.instance); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	info, err := svc.InstanceSSHStatus(ctx, f.instance)
	if err != nil {
		t.Fatal(err)
	}
	if info.Ready {
		t.Fatal("期望版本未确认应用应不就绪")
	}
	if !slices.Contains(info.Reasons, ReasonSnapshotNotApplied) && !slices.Contains(info.Reasons, ReasonNoSSHGrant) {
		t.Fatalf("应报版本未应用/无授权: %+v", info)
	}
	if info.DesiredVersion != 2 || info.AppliedVersion == nil || *info.AppliedVersion != 1 {
		t.Fatalf("版本状态不符: %+v", info)
	}
	// 重连同步（应用版本 2）→ 授权已撤，仍不就绪（no_ssh_grant）。
	if err := f.st.UpdateSSHApplyStatus(ctx, f.node, 2, 2); err != nil {
		t.Fatal(err)
	}
	info, _ = svc.InstanceSSHStatus(ctx, f.instance)
	if info.Ready || !slices.Contains(info.Reasons, ReasonNoSSHGrant) {
		t.Fatalf("撤权生效后应不就绪且无授权: %+v", info)
	}
}

func TestNodeSSHStatus(t *testing.T) {
	f := newReadyFixture(t)
	svc := newService(t, f.st, &fakePusher{st: f.st, autoConfirm: true})
	ctx := context.Background()

	st, err := svc.NodeSSHStatus(ctx, f.node)
	if err != nil || st.DesiredVersion != 0 || st.AppliedVersion != nil {
		t.Fatalf("无登记应按版本 0: %+v %v", st, err)
	}
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	st, _ = svc.NodeSSHStatus(ctx, f.node)
	if st.DesiredVersion != 1 || st.AppliedVersion == nil || *st.AppliedVersion != 1 ||
		st.LastValidVersion == nil || *st.LastValidVersion != 1 {
		t.Fatalf("应用后状态不符: %+v", st)
	}
	if _, err := svc.NodeSSHStatus(ctx, uuid.New()); err == nil {
		t.Fatal("不存在节点应报错")
	}
}
