package sshgen

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 破坏性前置撤权门控：撤下目标快照 → 应用确认 → 放行；未确认/超时/离线不放行。

func destructiveJob(nodeID, instanceID uuid.UUID, kind string) *store.Job {
	return &store.Job{ID: uuid.New(), Kind: kind, NodeID: &nodeID, TargetID: &instanceID}
}

func TestPrepareDestructiveConfirmed(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	svc := newService(t, f.st, pusher)
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}

	job := destructiveJob(f.node, f.instance, jobs.KindInstanceDelete)
	if err := svc.PrepareDestructive(ctx, job); err != nil {
		t.Fatalf("确认应用后应放行: %v", err)
	}
	// 撤权快照不含目标，且版本已被确认应用。
	st, err := f.st.SSHSnapshotStatus(ctx, f.node)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != 2 || st.AppliedVersion == nil || *st.AppliedVersion != 2 {
		t.Fatalf("撤权版本应 2 且已应用: %+v", st)
	}
	if snapshotHasTarget(st.Snapshot, f.instance) {
		t.Fatal("撤权快照不应含目标")
	}
}

func TestPrepareDestructiveUnconfirmedBlocks(t *testing.T) {
	f := newReadyFixture(t)
	// 在线但节点不确认应用（fakePusher 只记录下发）。
	svc, err := New(Config{Store: f.st, Pusher: &fakePusher{st: f.st},
		TeardownTimeout: 400 * time.Millisecond, TeardownPollInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = svc.PrepareDestructive(ctx, destructiveJob(f.node, f.instance, jobs.KindInstanceRebuild))
	if err == nil {
		t.Fatal("未确认应用不应放行")
	}
	if time.Since(start) < 300*time.Millisecond {
		t.Fatal("应等待至超时而非立即失败")
	}
}

func TestPrepareDestructiveOfflineBlocks(t *testing.T) {
	f := newReadyFixture(t)
	svc, err := New(Config{Store: f.st, Pusher: &fakePusher{st: f.st, offline: true},
		TeardownTimeout: 300 * time.Millisecond, TeardownPollInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	if err := svc.PrepareDestructive(ctx, destructiveJob(f.node, f.instance, jobs.KindInstanceDelete)); err == nil {
		t.Fatal("离线未确认不应放行")
	}
	// 撤权期望已落库（待重连应用，fail-closed）。
	st, _ := f.st.SSHSnapshotStatus(ctx, f.node)
	if st.Version != 2 || snapshotHasTarget(st.Snapshot, f.instance) {
		t.Fatalf("离线撤权期望应落库: %+v", st)
	}
}

func TestPrepareDestructiveLateConfirm(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st}
	svc, err := New(Config{Store: f.st, Pusher: pusher,
		TeardownTimeout: 3 * time.Second, TeardownPollInterval: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	// 延迟确认：门控等待期间节点才上报应用成功。
	go func() {
		time.Sleep(150 * time.Millisecond)
		version, _, _ := f.st.SSHSnapshot(context.Background(), f.node)
		_ = f.st.UpdateSSHApplyStatus(context.Background(), f.node, version, version)
	}()
	if err := svc.PrepareDestructive(ctx, destructiveJob(f.node, f.instance, jobs.KindInstanceDelete)); err != nil {
		t.Fatalf("延迟确认后应放行: %v", err)
	}
}

func TestPrepareDestructiveNonDestructivePassthrough(t *testing.T) {
	f := newReadyFixture(t)
	svc := newService(t, f.st, nil)
	ctx := context.Background()
	for _, kind := range []string{jobs.KindInstanceCreate, jobs.KindInstancePower, jobs.KindInstanceResize, jobs.KindVolumeDelete} {
		if err := svc.PrepareDestructive(ctx, destructiveJob(f.node, f.instance, kind)); err != nil {
			t.Fatalf("非破坏性种类应直接放行: %s %v", kind, err)
		}
	}
}

func TestPrepareDestructiveTargetAbsentNoOp(t *testing.T) {
	f := newReadyFixture(t)
	ctx := context.Background()
	// 目标本就不在快照（Host Key 已撤销）：版本不变，门控立即放行。
	tx, _ := f.st.Pool().Begin(ctx)
	if err := store.RevokeInstanceHostKeysTx(ctx, tx, f.instance); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	svc := newService(t, f.st, &fakePusher{st: f.st, autoConfirm: true})
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	if err := svc.PrepareDestructive(ctx, destructiveJob(f.node, f.instance, jobs.KindInstanceDelete)); err != nil {
		t.Fatalf("目标不在快照应立即放行: %v", err)
	}
	st, _ := f.st.SSHSnapshotStatus(ctx, f.node)
	if st.Version != 1 {
		t.Fatalf("内容不变版本应保持 1: %d", st.Version)
	}
}

func TestPrepareDestructiveConcurrentReinclude(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st}
	svc, err := New(Config{Store: f.st, Pusher: pusher,
		TeardownTimeout: 3 * time.Second, TeardownPollInterval: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}
	// 门控等待期间并发触发点重新纳入目标（恢复授权）：门控须再次排除，
	// 最终确认的版本不含目标。节点侧持续应用当前期望版本（模拟收敛）。
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = svc.Regenerate(context.Background(), f.node) // 重新纳入目标
		for i := 0; i < 60; i++ {
			time.Sleep(30 * time.Millisecond)
			version, _, err := f.st.SSHSnapshot(context.Background(), f.node)
			if err != nil {
				return
			}
			_ = f.st.UpdateSSHApplyStatus(context.Background(), f.node, version, version)
		}
	}()
	if err := svc.PrepareDestructive(ctx, destructiveJob(f.node, f.instance, jobs.KindInstanceDelete)); err != nil {
		t.Fatalf("并发重纳入后仍应收敛放行: %v", err)
	}
	st, _ := f.st.SSHSnapshotStatus(ctx, f.node)
	if snapshotHasTarget(st.Snapshot, f.instance) {
		t.Fatal("最终期望快照不应含目标")
	}
	if st.AppliedVersion == nil || *st.AppliedVersion != st.Version {
		t.Fatalf("最终版本应已确认应用: %+v", st)
	}
}
