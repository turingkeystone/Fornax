package executor

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/lxc/incus/v7/shared/api"
)

func TestExecutionRecordRoundtripAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor.db")
	s, err := openStore(path)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	rec := &ExecutionRecord{
		JobID: "job-1", Kind: "instance_create", ParamsFingerprint: "fp",
		Intent: []byte(`{"step":"create"}`), OperationID: "op-1",
		Status: StatusRunning, Submitted: true, ConfigVersion: 2,
		StartedAt: time.Now(),
	}
	if err := s.UpsertExecution(rec); err != nil {
		t.Fatalf("UpsertExecution: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 重启重开：记录仍在（先读持久化记录，设计 §4.3）。
	s2, err := openStore(path)
	if err != nil {
		t.Fatalf("重开: %v", err)
	}
	defer s2.Close()
	got, err := s2.Execution("job-1")
	if err != nil || got == nil {
		t.Fatalf("重启后读取: %v %v", got, err)
	}
	if got.OperationID != "op-1" || got.Status != StatusRunning || !got.Submitted || got.ConfigVersion != 2 {
		t.Fatalf("重启后记录不一致: %+v", got)
	}
	pending, err := s2.PendingExecutions()
	if err != nil || len(pending) != 1 {
		t.Fatalf("未决列表: %v %v", pending, err)
	}
	// 终态后不再未决。
	got.Status = StatusSucceeded
	if err := s2.UpsertExecution(got); err != nil {
		t.Fatalf("更新终态: %v", err)
	}
	pending, err = s2.PendingExecutions()
	if err != nil || len(pending) != 0 {
		t.Fatalf("终态应出未决列表: %v %v", pending, err)
	}
}

// TestRecoverExecutionsVerifiesOperations 重启恢复：经 Incus 操作查询
// 核验实际结果（成功/失败/取消/仍在执行/操作已清除）。
func TestRecoverExecutionsVerifiesOperations(t *testing.T) {
	f := newFakeIncus(t)
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	store, err := openStore(filepath.Join(t.TempDir(), "executor.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()
	e := &Executor{client: client, store: store}

	f.mu.Lock()
	f.operations["op-success"] = &api.Operation{ID: "op-success", StatusCode: api.Success, Metadata: map[string]any{"ok": true}}
	f.operations["op-failure"] = &api.Operation{ID: "op-failure", StatusCode: api.Failure, Err: "boom"}
	f.operations["op-cancelled"] = &api.Operation{ID: "op-cancelled", StatusCode: api.Cancelled}
	f.operations["op-running"] = &api.Operation{ID: "op-running", StatusCode: api.Running}
	f.mu.Unlock()

	cases := []struct {
		jobID, opID string
		wantStatus  int
	}{
		{"job-success", "op-success", StatusSucceeded},
		{"job-failure", "op-failure", StatusFailed},
		{"job-cancelled", "op-cancelled", StatusCancelled},
		{"job-running", "op-running", StatusRunning},
		{"job-gone", "op-missing", StatusUnknown},
		{"job-unsubmitted", "", StatusRunning},
	}
	// 删除种类（单操作成功语义：实例已不存在 → 整体成功）；多步创建
	// 种类的恢复核验见 f12fix_recovery_test.go（复查 M4）。
	intent, _ := json.Marshal(map[string]string{"project": "default", "name": "recover-inst"})
	for _, c := range cases {
		if err := store.UpsertExecution(&ExecutionRecord{
			JobID: c.jobID, Kind: "instance_delete", OperationID: c.opID,
			Status: StatusRunning, Submitted: c.opID != "", Intent: intent,
		}); err != nil {
			t.Fatalf("落库 %s: %v", c.jobID, err)
		}
	}

	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	for _, c := range cases {
		got, err := store.Execution(c.jobID)
		if err != nil || got == nil {
			t.Fatalf("读取 %s: %v", c.jobID, err)
		}
		if got.Status != c.wantStatus {
			t.Fatalf("%s status = %d，期望 %d", c.jobID, got.Status, c.wantStatus)
		}
	}
	// 成功记录携带操作结果；失败记录携带错误。
	succ, _ := store.Execution("job-success")
	if string(succ.Result) != `{"ok":true}` {
		t.Fatalf("成功结果: %s", succ.Result)
	}
	fail, _ := store.Execution("job-failure")
	if fail.Error != "boom" {
		t.Fatalf("失败错误: %s", fail.Error)
	}
}

func TestTakeoverPersistenceAndManagedPreserved(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "executor.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()

	rec := &TakeoverRecord{
		Project: "fornax-u-x", Name: "old-inst",
		DevicesJSON: []byte(`{"root":{"type":"disk"}}`), NetworksJSON: []byte(`{}`),
		RootDiskJSON: []byte(`{"pool":"p"}`), HomeLocation: "pool:p/volume:h",
		RecordedAt: time.Now(),
	}
	if err := s.SaveTakeover(rec); err != nil {
		t.Fatalf("SaveTakeover: %v", err)
	}
	// 未托管时 SetManaged 拒绝不存在记录。
	if err := s.SetManaged("fornax-u-x", "absent", "iid", time.Now()); err == nil {
		t.Fatal("不存在记录应拒绝托管")
	}
	if err := s.SetManaged("fornax-u-x", "old-inst", "iid-1", time.Now()); err != nil {
		t.Fatalf("SetManaged: %v", err)
	}
	got, err := s.Takeover("fornax-u-x", "old-inst")
	if err != nil || got == nil || !got.Managed || got.InstanceID != "iid-1" {
		t.Fatalf("托管记录: %+v %v", got, err)
	}

	// 重复记录覆盖更新但保留托管标记。
	rec2 := &TakeoverRecord{Project: "fornax-u-x", Name: "old-inst", DevicesJSON: []byte(`{}`), RecordedAt: time.Now()}
	if err := s.SaveTakeover(rec2); err != nil {
		t.Fatalf("重复 SaveTakeover: %v", err)
	}
	got, _ = s.Takeover("fornax-u-x", "old-inst")
	if !got.Managed || got.InstanceID != "iid-1" || string(got.DevicesJSON) != `{}` {
		t.Fatalf("重复记录应保留托管并更新内容: %+v", got)
	}
}

func TestExpectedConfigs(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "executor.db"))
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer s.Close()
	exp := ExpectedConfig{Kind: KindInstance, Project: "p", Name: "i", Snapshot: []byte(`{"config":{}}`), ConfigVersion: 1}
	if err := s.SaveExpected(exp); err != nil {
		t.Fatalf("SaveExpected: %v", err)
	}
	exp.Snapshot = []byte(`{"config":{"a":"b"}}`)
	exp.ConfigVersion = 2
	if err := s.SaveExpected(exp); err != nil {
		t.Fatalf("SaveExpected 覆盖: %v", err)
	}
	all, err := s.AllExpected()
	if err != nil || len(all) != 1 {
		t.Fatalf("AllExpected: %v %v", all, err)
	}
	if all[0].ConfigVersion != 2 || string(all[0].Snapshot) != `{"config":{"a":"b"}}` {
		t.Fatalf("期望快照应覆盖更新: %+v", all[0])
	}
}
