package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 本文件为 F09 复查 M1 的验证测试：核对取消的「有回执保留」条件须在取消
// 事务内复核（核对读取与取消事务之间落库的回执推翻「从未执行」结论）。

// TestCancelVerifiedRechecksReceipts 核实取消入口（dispatched/running）：
// 取消事务内已存在回执 → 不得取消，转待核对保留锁（规格 §4.1 第 2 行）。
func TestCancelVerifiedRechecksReceipts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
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
	// 回执在取消事务取得行锁前已落库（M1 竞态窗口的终态等价）。
	if _, err := s.RecordReceipt(ctx, ReceiptParams{
		JobID: job.ID, NodeID: node, ConnectionGeneration: 1,
		Payload: json.RawMessage(`{"phase":"running"}`), ReceivedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	status, err := s.CancelVerifiedJobWithApply(ctx, job.ID, "对账核验从未执行", nil)
	if err != nil {
		t.Fatal(err)
	}
	if status != JobPendingVerification {
		t.Fatalf("M1: 有回执的核实取消应转待核对保留，得到 %s", status)
	}
	var n int
	if err := s.Pool().QueryRow(ctx,
		`SELECT count(*) FROM job_resource_locks WHERE job_id = $1 AND released_at IS NULL`, job.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("M1: 转待核对应保留资源锁")
	}
}

// TestResolveCancelledRechecksReceipts 待核对取消分支：事务内已存在回执 →
// 拒绝取消（保留待核对，回执路径处置），不得释放锁。
func TestResolveCancelledRechecksReceipts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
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
	if err := s.MarkJobPendingVerification(ctx, job.ID, "w1", "结果不明"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordReceipt(ctx, ReceiptParams{
		JobID: job.ID, NodeID: node, ConnectionGeneration: 1,
		Payload: json.RawMessage(`{"phase":"running"}`), ReceivedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	err = s.ResolvePendingVerification(ctx, job.ID, JobCancelled, nil, "核实从未执行")
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("M1: 有回执的核对取消应拒绝（保留待核对），得到 %v", err)
	}
	got, err := s.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != JobPendingVerification {
		t.Fatalf("M1: 任务应保留待核对，得到 %s", got.Status)
	}
	var n int
	if err := s.Pool().QueryRow(ctx,
		`SELECT count(*) FROM job_resource_locks WHERE job_id = $1 AND released_at IS NULL`, job.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("M1: 拒绝取消后资源锁应保留")
	}
}
