package jobs

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// F13 Project 获准池清单受理校验（设计 §6.1，F05 解释项 J3）：配置获准行时
// 所选池须在清单内；未配置任何行默认允许本节点全部已登记池。

func TestAcceptVolumeCreatePoolGrants(t *testing.T) {
	svc, st := newTestService(t)
	ctx := context.Background()
	f := newCreateFixture(t, st)
	// 第二个非默认池。
	var pool2 uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO storage_pools (node_id, name, driver) VALUES ($1, $2, 'zfs') RETURNING id`,
		f.node, "pool-"+uuid.NewString()[:8]).Scan(&pool2); err != nil {
		t.Fatalf("创建第二池: %v", err)
	}

	accept := func(poolID uuid.UUID, name string) error {
		_, err := svc.AcceptVolumeCreate(ctx, f.user, VolumeCreateParams{
			ProjectID: f.project, Name: name, PoolID: poolID, SizeBytes: 1 << 30,
		}, "")
		return err
	}

	// 未配置获准清单：默认允许本节点全部已登记池（pool2 可选）。
	if err := accept(pool2, "vol-a"); err != nil {
		t.Fatalf("未配置获准清单应允许全部池: %v", err)
	}
	// 配置获准清单 {f.pool}：pool2 拒绝，f.pool 允许。
	if err := st.SetProjectPoolGrants(ctx, f.project, []uuid.UUID{f.pool}); err != nil {
		t.Fatalf("配置获准清单: %v", err)
	}
	err := accept(pool2, "vol-b")
	if Reason(err) != "pool_not_granted" {
		t.Fatalf("获准清单外池应拒绝 pool_not_granted: %v", err)
	}
	if err := accept(f.pool, "vol-c"); err != nil {
		t.Fatalf("获准清单内池应允许: %v", err)
	}
	// 清空获准清单：回到默认允许全部。
	if err := st.SetProjectPoolGrants(ctx, f.project, nil); err != nil {
		t.Fatalf("清空获准清单: %v", err)
	}
	if err := accept(pool2, "vol-d"); err != nil {
		t.Fatalf("清空后应允许全部池: %v", err)
	}
}

func TestAcceptVolumeCreatePoolGrantCrossNode(t *testing.T) {
	svc, st := newTestService(t)
	ctx := context.Background()
	f := newCreateFixture(t, st)
	// 跨节点池仍按 pool_node_mismatch 拒绝（先于获准校验）。
	otherNode := mustNode(t, st)
	foreignPool := mustPool(t, st, otherNode)
	_, err := svc.AcceptVolumeCreate(ctx, f.user, VolumeCreateParams{
		ProjectID: f.project, Name: "vol-x", PoolID: foreignPool, SizeBytes: 1 << 30,
	}, "")
	if Reason(err) != "pool_node_mismatch" {
		t.Fatalf("跨节点池应 pool_node_mismatch: %v", err)
	}
}
