package agent

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// 回执持久化：进程重启（重开 SQLite）后未确认回执仍在；ReceiptAck（Remove）后清理。
func TestReceiptPersistenceAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	jobID := uuid.NewString()

	s1, err := openStore(path)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	r := &nodev1.TaskReceipt{
		JobId: jobID, Generation: 3, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result: []byte(`{"ok":true}`), Submitted: true,
	}
	if err := s1.Add(r); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 重开（模拟进程重启）：未确认回执仍在。
	s2, err := openStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	pending, err := s2.Pending()
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 1 || pending[0].GetJobId() != jobID || pending[0].GetGeneration() != 3 ||
		pending[0].GetStatus() != nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED || string(pending[0].GetResult()) != `{"ok":true}` {
		t.Fatalf("重启后未确认回执应保留且内容一致: %v", pending)
	}
	// ReceiptAck → Remove → 重开后清空。
	if err := s2.Remove(jobID, 3); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s3, err := openStore(path)
	if err != nil {
		t.Fatalf("reopen 2: %v", err)
	}
	defer s3.Close()
	pending, err = s3.Pending()
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("确认后回执应清理，得到 %d", len(pending))
	}
}

// 同一 job_id+代次保留最新一条（进度被后续状态覆盖）。
func TestReceiptLatestPerKey(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()
	jobID := uuid.NewString()
	if err := s.Add(&nodev1.TaskReceipt{JobId: jobID, Generation: 1, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING}); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(&nodev1.TaskReceipt{JobId: jobID, Generation: 1, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED}); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.Pending()
	if len(pending) != 1 || pending[0].GetStatus() != nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
		t.Fatalf("同键应保留最新一条: %v", pending)
	}
}

// 任务执行记录：upsert + 读取 + 未决任务列表。
func TestJobRecords(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()
	jobID := uuid.NewString()
	if rec, err := s.jobRecord(jobID); err != nil || rec != nil {
		t.Fatalf("无记录应返回 nil: %v %v", rec, err)
	}
	rec := &jobRecord{
		JobID: jobID, Kind: "instance_delete", ParamsFingerprint: "fp1",
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true, Generation: 2,
		StartedAt: time.Now(),
	}
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, err := s.jobRecord(jobID)
	if err != nil || got == nil {
		t.Fatalf("读取记录: %v %v", got, err)
	}
	if got.Kind != "instance_delete" || got.ParamsFingerprint != "fp1" || !got.Submitted || got.Generation != 2 {
		t.Fatalf("记录内容不符: %+v", got)
	}
	// 未决任务含该 job。
	pending, err := s.pendingJobIDs()
	if err != nil || len(pending) != 1 || pending[0] != jobID {
		t.Fatalf("未决任务应含 running job: %v %v", pending, err)
	}
	// 终态后不再未决。
	rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED
	rec.Result = []byte(`{}`)
	rec.FinishedAt = time.Now()
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.pendingJobIDs()
	if len(pending) != 0 {
		t.Fatalf("终态任务不应未决: %v", pending)
	}
	got, _ = s.jobRecord(jobID)
	if !got.terminal() || string(got.Result) != `{}` {
		t.Fatalf("终态记录不符: %+v", got)
	}
}

// 最后有效 SSH 配置与协调状态。
func TestSSHConfigAndState(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()
	st, err := s.sshConfig()
	if err != nil || st.LastValidVersion != 0 {
		t.Fatalf("初始 SSH 配置应为零值: %+v %v", st, err)
	}
	if err := s.saveSSHConfig(5, []byte(`{"users":[]}`)); err != nil {
		t.Fatalf("saveSSHConfig: %v", err)
	}
	st, _ = s.sshConfig()
	if st.LastValidVersion != 5 || st.AppliedVersion != 5 || string(st.LastValidSnapshot) != `{"users":[]}` {
		t.Fatalf("SSH 配置不符: %+v", st)
	}
	if err := s.setState("ssh_ever_valid", "1"); err != nil {
		t.Fatal(err)
	}
	v, err := s.state("ssh_ever_valid")
	if err != nil || v != "1" {
		t.Fatalf("协调状态不符: %q %v", v, err)
	}
	missing, err := s.state("absent")
	if err != nil || missing != "" {
		t.Fatalf("缺失键应返回空串: %q %v", missing, err)
	}
}
