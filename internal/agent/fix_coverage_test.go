package agent

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// F10 复查修复补充覆盖（修复后新增路径）：M4 退出超时/落库错误日志、
// M5 启动再核验与参数持久化/旧库演进、M6 条件写与取消竞态、M11 保留期
// 清理与结果上限、B2 离线完成保留分发代次经 Hello 声明交付。

// --- M5 启动再核验（重启后非终态记录经 Execute 幂等重放核验）---

func TestM5StartupReverify(t *testing.T) {
	f := newAgentFixture(t, nil)
	jobID := uuid.NewString()
	params := []byte(`{"action":"start"}`)
	// 模拟重启残留：非终态记录（含原始参数）。
	rec := &jobRecord{
		JobID: jobID, Kind: "instance_power", ParamsFingerprint: paramsFingerprint(params),
		Params: params, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true,
		Generation: 1, StartedAt: time.Now(),
	}
	if err := f.ag.store.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.waitConnected(t)
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "启动再核验调用 Execute")
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "再核验终态回执")
	got, err := f.ag.store.jobRecord(jobID)
	if err != nil || got == nil || !got.terminal() {
		t.Fatalf("再核验后记录应终态: %+v %v", got, err)
	}
}

// --- M5 原始参数持久化与旧库演进 ---

func TestM5ParamsRoundtrip(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rec := &jobRecord{
		JobID: uuid.NewString(), Kind: "instance_create", ParamsFingerprint: "fp",
		Params: []byte(`{"name":"i1"}`), DesiredChanges: []byte(`{"cpu":2}`), ConfigVersion: 7,
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true, StartedAt: time.Now(),
	}
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	got, err := s.jobRecord(rec.JobID)
	if err != nil || got == nil {
		t.Fatalf("读取: %v", err)
	}
	if string(got.Params) != `{"name":"i1"}` || string(got.DesiredChanges) != `{"cpu":2}` || got.ConfigVersion != 7 {
		t.Fatalf("原始分发参数应持久化（再核验用）: %+v", got)
	}
}

func TestM5SchemaEvolution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	// 旧库（修复前表结构，无 params 列）：既有记录保留，开库自动追加新列。
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE job_records (
		job_id TEXT PRIMARY KEY, kind TEXT NOT NULL, params_fingerprint TEXT NOT NULL,
		status INTEGER NOT NULL, result BLOB, error TEXT NOT NULL DEFAULT '',
		submitted INTEGER NOT NULL DEFAULT 0, generation INTEGER NOT NULL DEFAULT 0,
		started_at INTEGER, finished_at INTEGER, updated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO job_records (job_id, kind, params_fingerprint, status, updated_at)
		VALUES ('legacy-job', 'instance_power', 'fp', 1, 0)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := openStore(path)
	if err != nil {
		t.Fatalf("旧库演进打开: %v", err)
	}
	defer s.Close()
	got, err := s.jobRecord("legacy-job")
	if err != nil || got == nil || got.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING {
		t.Fatalf("既有记录应保留: %+v %v", got, err)
	}
	got.Params = []byte(`{"action":"start"}`)
	if err := s.upsertJobRecord(got); err != nil {
		t.Fatalf("演进后写入新列: %v", err)
	}
	got2, _ := s.jobRecord("legacy-job")
	if string(got2.Params) != `{"action":"start"}` {
		t.Fatalf("演进后新列应可读写: %+v", got2)
	}
}

// --- M6 条件写：终态先到先得，双向不覆盖 ---

func TestM6FinishConditional(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 完成先落 → 取消不得覆盖。
	rec := &jobRecord{JobID: uuid.NewString(), Kind: "instance_power", ParamsFingerprint: "fp",
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true, StartedAt: time.Now()}
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED
	rec.FinishedAt = time.Now()
	if applied, err := s.finishJobRecord(rec); err != nil || !applied {
		t.Fatalf("非终态→完成应应用: %v %v", applied, err)
	}
	rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED
	if applied, err := s.finishJobRecord(rec); err != nil || applied {
		t.Fatalf("完成后取消不得覆盖: %v %v", applied, err)
	}
	got, _ := s.jobRecord(rec.JobID)
	if got.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
		t.Fatalf("终态应保持 SUCCEEDED: %v", got.Status)
	}
	// 取消先落 → 完成不得覆盖。
	rec2 := &jobRecord{JobID: uuid.NewString(), Kind: "instance_delete", ParamsFingerprint: "fp",
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true, StartedAt: time.Now()}
	if err := s.upsertJobRecord(rec2); err != nil {
		t.Fatal(err)
	}
	rec2.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED
	rec2.FinishedAt = time.Now()
	if applied, _ := s.finishJobRecord(rec2); !applied {
		t.Fatal("非终态→取消应应用")
	}
	rec2.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED
	if applied, _ := s.finishJobRecord(rec2); applied {
		t.Fatal("取消后完成不得覆盖")
	}
	got2, _ := s.jobRecord(rec2.JobID)
	if got2.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED {
		t.Fatalf("终态应保持 CANCELLED: %v", got2.Status)
	}
	// 非终态更新（RUNNING 进度/结果未明标注）允许。
	rec2.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING
	rec2.Error = "结果未明"
	rec2.FinishedAt = time.Time{}
	// rec2 已 CANCELLED（终态）→ 非终态写入亦不得覆盖。
	if applied, _ := s.finishJobRecord(rec2); applied {
		t.Fatal("终态记录不得被非终态写入覆盖")
	}
}

func TestM6CancelDuringExecutionNoOverwrite(t *testing.T) {
	f := newAgentFixture(t, nil)
	release := make(chan struct{})
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		<-release
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "执行开始")
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_TaskCancel{
		TaskCancel: &nodev1.TaskCancel{JobId: jobID, Reason: "用户取消"},
	}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED {
				return true
			}
		}
		return false
	}, "取消回执")
	close(release)
	time.Sleep(300 * time.Millisecond)
	rec, err := f.ag.store.jobRecord(jobID)
	if err != nil || rec == nil || rec.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED {
		t.Fatalf("取消先落终态，完成不得覆盖: %+v %v", rec, err)
	}
	for _, r := range f.fc.snapshotReceipts() {
		if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
			t.Fatal("取消后不得再发完成回执")
		}
	}
}

// --- M4 退出超时上限与落库错误日志 ---

func TestM4ShutdownTimeoutBound(t *testing.T) {
	f := newAgentFixture(t, func(cfg *Config) { cfg.ShutdownTimeout = 150 * time.Millisecond })
	release := make(chan struct{})
	defer close(release)
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		<-release // 不响应 ctx 的阻塞执行（模拟挂起路径）
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runDone := make(chan error, 1)
	go func() { runDone <- f.ag.Run(ctx) }()
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "执行开始")
	cancel()
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("退出等待应受 ShutdownTimeout 约束（挂起路径不得无限等待）")
	}
}

type syncLogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestM4PersistErrorLogged(t *testing.T) {
	buf := &syncLogBuffer{}
	f := newAgentFixture(t, func(cfg *Config) {
		cfg.Logger = slog.New(slog.NewTextHandler(buf, nil))
	})
	release := make(chan struct{})
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		<-release
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "执行开始")
	// 模拟运行期磁盘错误：本地库关闭后落库失败须 Error 级日志（不得静默）。
	if err := f.ag.store.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitFor(t, 5*time.Second, func() bool {
		s := buf.String()
		return strings.Contains(s, "ERROR") && strings.Contains(s, "保存任务记录失败")
	}, "落库失败 Error 级日志")
}

// --- M11 保留期清理与结果上限 ---

func TestM11CleanupRetention(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	mk := func(id string, status nodev1.ReceiptStatus, finished time.Time) *jobRecord {
		r := &jobRecord{JobID: id, Kind: "instance_power", ParamsFingerprint: "fp",
			Status: status, Submitted: true, StartedAt: now.Add(-40 * 24 * time.Hour)}
		if !finished.IsZero() {
			r.FinishedAt = finished
		}
		return r
	}
	oldTerminal := mk("old-terminal", nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, now.Add(-31*24*time.Hour))
	recentTerminal := mk("recent-terminal", nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED, now.Add(-24*time.Hour))
	oldRunning := mk("old-running", nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, time.Time{})
	for _, r := range []*jobRecord{oldTerminal, recentTerminal, oldRunning} {
		if err := s.upsertJobRecord(r); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.cleanupJobRecords(now)
	if err != nil || n != 1 {
		t.Fatalf("应仅清理超期终态记录 1 行: %d %v", n, err)
	}
	if r, _ := s.jobRecord("old-terminal"); r != nil {
		t.Fatal("超期终态记录应清理")
	}
	if r, _ := s.jobRecord("recent-terminal"); r == nil {
		t.Fatal("保留期内终态记录应保留（幂等辨别）")
	}
	if r, _ := s.jobRecord("old-running"); r == nil {
		t.Fatal("非终态记录不得清理（再核验依赖）")
	}
}

func TestM11ResultCap(t *testing.T) {
	f := newAgentFixture(t, nil)
	big := bytes.Repeat([]byte("x"), 2<<20)
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: big}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "完成回执")
	rec, err := f.ag.store.jobRecord(jobID)
	if err != nil || rec == nil {
		t.Fatal(err)
	}
	if len(rec.Result) > maxResultBytes {
		t.Fatalf("结果落库应受上限约束: %d", len(rec.Result))
	}
	if !strings.Contains(rec.Error, "超出本地上限") {
		t.Fatalf("超限结果应标注: %q", rec.Error)
	}
}

// --- B2 离线完成保留分发代次，经重连 Hello 声明交付 ---

func TestB2OfflineCompletionDeclaredResend(t *testing.T) {
	f := newAgentFixture(t, nil)
	release := make(chan struct{})
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		<-release
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "执行开始")
	f.fc.disconnect()
	waitFor(t, 5*time.Second, func() bool { return f.ag.conn.Generation() == 0 }, "断线")
	close(release) // 离线期间完成
	waitFor(t, 5*time.Second, func() bool {
		pending, _ := f.ag.store.Pending()
		for _, r := range pending {
			if r.GetJobId() == jobID && r.GetGeneration() == 1 {
				return true
			}
		}
		return false
	}, "离线完成应保留分发代次入库")
	waitFor(t, 8*time.Second, func() bool { return f.ag.conn.Generation() == 2 }, "重连")
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "Hello 声明后原代次重发交付")
	for _, ack := range f.fc.snapshotRejected() {
		if ack.GetJobId() == jobID {
			t.Fatalf("声明重发不得被拒绝: %v", ack)
		}
	}
}
