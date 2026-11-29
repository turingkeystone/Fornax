package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// F05 复查应修项机制级验证：
//   - R1：受理/确认事务内的资源写入须有状态谓词守卫，已删除卷不得被
//     关联写入复活为 attaching，已删除实例不得被写入期望配置；
//   - R5：取消处置在行锁内按最新状态与回执存在性重新判定提交情况，
//     不信任调用方事务外快照（已提交任务不得按未提交取消）。

// TestSetVolumeAttachmentTxRejectsDeletedVolume R1：已删除卷的关联写入
// 必须被拒绝（否则删除确认与创建受理竞态窗口内已删除卷被复活为 attaching）。
func TestSetVolumeAttachmentTxRejectsDeletedVolume(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	pool := mustPool(t, s, node)
	var vol uuid.UUID
	if err := s.Pool().QueryRow(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, $4, 1073741824, 'available') RETURNING id`,
		proj, node, pool, "vol-"+uuid.NewString()[:8]).Scan(&vol); err != nil {
		t.Fatalf("登记卷: %v", err)
	}
	inst := mustInstance(t, s, proj, node)

	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := SetVolumeStateTx(ctx, tx, vol, "deleted"); err != nil {
		t.Fatalf("置 deleted: %v", err)
	}
	err = SetVolumeAttachmentTx(ctx, tx, vol, &inst, "attaching")
	if err == nil {
		t.Fatal("已删除卷不应被关联写入复活（R1 守卫缺失）")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("守卫拒绝应映射 ErrNotFound，得到 %v", err)
	}
}

// TestUpdateInstanceDesiredTxRejectsDeletedInstance R1：已删除实例的
// 期望配置写入必须被拒绝（陈旧快照合并写回不得污染已删除记录）。
func TestUpdateInstanceDesiredTxRejectsDeletedInstance(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	inst := mustInstance(t, s, proj, node)

	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := SetInstanceLifecycleTx(ctx, tx, inst, "deleted"); err != nil {
		t.Fatalf("置 deleted: %v", err)
	}
	err = UpdateInstanceDesiredTx(ctx, tx, inst, json.RawMessage(`{"cpu_limit":2}`))
	if err == nil {
		t.Fatal("已删除实例不应被写入期望配置（R1 守卫缺失）")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("守卫拒绝应映射 ErrNotFound，得到 %v", err)
	}
}

// TestCancelOrVerifyRejudgesSubmitted R5：行锁内最新状态为 dispatched/running
// 或已有回执时，即使调用方传入 submitted=false（事务外陈旧快照）也必须
// 转待核对保留锁，不得按未提交取消（fail-open 孤儿）。
func TestCancelOrVerifyRejudgesSubmitted(t *testing.T) {
	ctx := context.Background()

	t.Run("最新状态dispatched覆盖陈旧快照", func(t *testing.T) {
		s := newTestStore(t)
		node := mustNode(t, s)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", node, "instance:"+uuid.NewString()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "w1", 1, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
			t.Fatal(err)
		}
		// 调用方快照声称为未提交（如离线处置检查时无回执），行锁内已 dispatched。
		status, err := s.CancelOrVerifyJobWithApply(ctx, job.ID, false, "节点离线", nil)
		if err != nil {
			t.Fatal(err)
		}
		if status != JobPendingVerification {
			t.Fatalf("已分发任务应按已提交转待核对，得到 %s（R5 信任事务外快照）", status)
		}
		var n int
		if err := s.Pool().QueryRow(ctx,
			`SELECT count(*) FROM job_resource_locks WHERE job_id = $1 AND released_at IS NULL`, job.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("待核对应保留资源锁，得到 %d", n)
		}
	})

	t.Run("claimed有回执覆盖陈旧快照", func(t *testing.T) {
		s := newTestStore(t)
		node := mustNode(t, s)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_delete", node, "instance:"+uuid.NewString()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "w1", 1, time.Minute); err != nil {
			t.Fatal(err)
		}
		// 节点进度回执先于 dispatched 落库（RecordReceipt 无状态前置）。
		if _, err := s.RecordReceipt(ctx, ReceiptParams{
			JobID: job.ID, NodeID: node, ConnectionGeneration: 1,
			Payload: json.RawMessage(`{"phase":"running"}`), ReceivedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		status, err := s.CancelOrVerifyJobWithApply(ctx, job.ID, false, "节点离线", nil)
		if err != nil {
			t.Fatal(err)
		}
		if status != JobPendingVerification {
			t.Fatalf("有执行回执的任务应转待核对，得到 %s", status)
		}
	})

	t.Run("核实从未执行可取消已分发任务", func(t *testing.T) {
		s := newTestStore(t)
		node := mustNode(t, s)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", node, "instance:"+uuid.NewString()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "w1", 1, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := s.MarkJobDispatched(ctx, job.ID, "w1"); err != nil {
			t.Fatal(err)
		}
		// F09 对账核实证据（节点权威报告无记录且无回执）→ 核实取消入口。
		applied := false
		status, err := s.CancelVerifiedJobWithApply(ctx, job.ID, "对账核验从未执行", func(context.Context, pgx.Tx) error {
			applied = true
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if status != JobCancelled || !applied {
			t.Fatalf("核实取消应 cancelled 且执行资源撤销: %s applied=%v", status, applied)
		}
		var n int
		if err := s.Pool().QueryRow(ctx,
			`SELECT count(*) FROM job_resource_locks WHERE job_id = $1 AND released_at IS NULL`, job.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("核实取消应释放资源锁，得到 %d", n)
		}
	})

	t.Run("确定未提交仍取消", func(t *testing.T) {
		s := newTestStore(t)
		node := mustNode(t, s)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", node, "instance:"+uuid.NewString()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJobs(ctx, "w1", 1, time.Minute); err != nil {
			t.Fatal(err)
		}
		status, err := s.CancelOrVerifyJobWithApply(ctx, job.ID, false, "节点离线", nil)
		if err != nil {
			t.Fatal(err)
		}
		if status != JobCancelled {
			t.Fatalf("无回执未分发任务应取消，得到 %s", status)
		}
		var n int
		if err := s.Pool().QueryRow(ctx,
			`SELECT count(*) FROM job_resource_locks WHERE job_id = $1 AND released_at IS NULL`, job.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("取消应释放资源锁，得到 %d", n)
		}
	})
}
