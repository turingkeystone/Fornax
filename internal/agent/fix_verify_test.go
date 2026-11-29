package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// F10 复查修复验证测试（验证先行）：B1/B2、M1–M10。
// 每条先以本文件用例证明问题存在（修复前运行失败），修复后重跑通过。

// --- B1 部分凭据丢失须走恢复（不得绕过批准与撤销门控）---

func TestB1PartialCredentialLossRecover(t *testing.T) {
	for _, tc := range []struct {
		name     string
		keepCert bool
	}{
		{name: "仅证书缺失私钥", keepCert: true},
		{name: "仅私钥缺失证书", keepCert: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t)
			nodeID := uuid.New()
			dir := t.TempDir()
			certPEM, keyPEM, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
			if tc.keepCert {
				if err := os.WriteFile(filepath.Join(dir, "client.crt"), certPEM, 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(filepath.Join(dir, "client.key"), keyPEM, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			creds := newFileCredentialStore(dir)
			if _, err := creds.Load(); err == nil {
				t.Fatal("部分凭据缺失 Load 应返回错误（驱动恢复），不得视为无凭据")
			}
			enroll := newFakeEnroll(t, ca, nodeID)
			if _, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir), creds, enroll, ca.pool); err != nil {
				t.Fatalf("bootstrap: %v", err)
			}
			if calls := enroll.snapshotCalls(); len(calls) != 1 || calls[0] != "recover" {
				t.Fatalf("部分凭据丢失应走恢复（批准+撤销门控），得到 %v", calls)
			}
		})
	}
}

// --- B2 重连后完成的任务回执不得携带过期代次被拒绝丢弃 ---

func TestB2CompletionAfterReconnectAccepted(t *testing.T) {
	f := newAgentFixture(t, nil)
	release := make(chan struct{})
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		<-release // 执行跨越断线重连（长操作）
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "任务派发执行")
	// 断线 → 重连至新代次（Hello 仅声明当时未确认回执，本任务尚无回执）。
	f.fc.disconnect()
	waitFor(t, 8*time.Second, func() bool { return f.ag.conn.Generation() == 2 }, "重连代次递增")
	// 重连之后执行完成。
	close(release)
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "完成回执应被接受（不得按过期代次拒绝丢弃）")
	for _, ack := range f.fc.snapshotRejected() {
		if ack.GetJobId() == jobID {
			t.Fatalf("完成回执被拒绝（结果丢失）: %v", ack)
		}
	}
}

// --- M1 运行期证书过期应经 JWT 恢复自愈（续期死锁）---

func TestM1ExpiredCertRuntimeRecover(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	nodeID := uuid.New()
	fileCreds := newFileCredentialStore(dir)
	validPEM, validKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := fileCreds.Swap(validPEM, validKey); err != nil {
		t.Fatal(err)
	}
	enroll := newFakeEnroll(t, ca, nodeID)
	enroll.rejectRenew = true // 模拟 F07 管理入口对过期证书的续期拒绝
	fc := newFakeController(t)
	cfg := Config{
		NodeID: nodeID, ControllerAddr: "passthrough:///bufconn", CACertPEM: ca.certPEM,
		JWTKey: randomKey(t), StateDir: dir, ServerName: "bufconn",
		Enroll: enroll, Credentials: fileCreds, DialOptions: fc.dialOptions(),
		HeartbeatInterval: time.Hour, MetricsInterval: time.Hour, RenewalCheckInterval: time.Hour,
		Logger: testLogger(),
	}
	ag, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = ag.Close() })
	// 运行期证书跨过 NotAfter（内存态过期；续期门控必然拒绝）。
	_, _, expiredCert := ca.issueClientCert(t, nodeID, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	ag.cert.Store(expiredCert)
	ag.renewIfDue(context.Background())
	if ag.cert.Load().Leaf.SerialNumber.Cmp(expiredCert.Leaf.SerialNumber) == 0 {
		t.Fatal("运行期过期证书应经 JWT 恢复自愈，不得滞留过期证书（续期死锁）")
	}
	calls := enroll.snapshotCalls()
	if len(calls) == 0 || calls[len(calls)-1] != "recover" {
		t.Fatalf("过期证书应走恢复端点，得到 %v", calls)
	}
}

// --- M2 证书未生效判定须留时钟偏移容差 ---

func TestM2ClockSkewTolerance(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	// Agent 时钟落后：签发侧 NotBefore=Controller now，落在 Agent now 之后少量。
	enroll := newFakeEnroll(t, ca, nodeID)
	enroll.notBefore = time.Now().Add(2 * time.Minute)
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	if _, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir), creds, enroll, ca.pool); err != nil {
		t.Fatalf("NotBefore 少量在未来（时钟偏移容差内）应接受: %v", err)
	}
	// 超出容差：拒绝并提示检查时钟同步。
	enroll2 := newFakeEnroll(t, ca, nodeID)
	enroll2.notBefore = time.Now().Add(10 * time.Minute)
	dir2 := t.TempDir()
	creds2 := newFileCredentialStore(dir2)
	_, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir2), creds2, enroll2, ca.pool)
	if err == nil {
		t.Fatal("NotBefore 超出容差应拒绝")
	}
	if !strings.Contains(err.Error(), "时钟") {
		t.Fatalf("错误应提示检查时钟同步: %v", err)
	}
}

// --- M3 Swap 回滚失败须记入返回错误；单文件缺失回滚不得改写状态 ---

// certWriteFailer 注入证书写入失败：failRollback 时回滚恢复证书亦失败。
func certWriteFailer(certPath string, failRollback bool) func(string, []byte, os.FileMode) error {
	var certWrites int
	return func(path string, data []byte, perm os.FileMode) error {
		if path == certPath {
			certWrites++
			if certWrites == 1 || failRollback {
				return errors.New("模拟证书写入失败")
			}
		}
		return writeFileAtomic(path, data, perm)
	}
}

func TestM3RollbackFailureSurfaced(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	oldPEM, oldKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(oldPEM, oldKey); err != nil {
		t.Fatal(err)
	}
	// 新证书写入失败，回滚恢复证书亦失败。
	creds.writeAtomic = certWriteFailer(creds.certPath(), true)
	newPEM, newKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	err := creds.Swap(newPEM, newKey)
	if err == nil {
		t.Fatal("证书写入失败 Swap 应报错")
	}
	if !strings.Contains(err.Error(), "回滚") {
		t.Fatalf("回滚失败应记入返回错误（不得静默）: %v", err)
	}
	// 私钥应已回滚为旧私钥。
	got, rerr := os.ReadFile(filepath.Join(dir, "client.key"))
	if rerr != nil || string(got) != string(oldKey) {
		t.Fatalf("私钥应回滚为旧私钥: %v", rerr)
	}
}

func TestM3RollbackSuccessRestoresOld(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	oldPEM, oldKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(oldPEM, oldKey); err != nil {
		t.Fatal(err)
	}
	// 仅新证书写入失败，回滚成功。
	creds.writeAtomic = certWriteFailer(creds.certPath(), false)
	newPEM, newKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(newPEM, newKey); err == nil {
		t.Fatal("证书写入失败 Swap 应报错")
	}
	gotCert, err := os.ReadFile(filepath.Join(dir, "client.crt"))
	if err != nil || string(gotCert) != string(oldPEM) {
		t.Fatalf("回滚应恢复旧证书: %v", err)
	}
	gotKey, err := os.ReadFile(filepath.Join(dir, "client.key"))
	if err != nil || string(gotKey) != string(oldKey) {
		t.Fatalf("回滚应恢复旧私钥: %v", err)
	}
}

func TestM3RollbackKeyOnlyNoEmptyCert(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	// 旧凭据仅存私钥（证书缺失）：回滚不得把「缺失」改写成空证书文件。
	_, oldKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "client.key"), oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	creds := newFileCredentialStore(dir)
	creds.writeAtomic = certWriteFailer(creds.certPath(), false)
	newPEM, newKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(newPEM, newKey); err == nil {
		t.Fatal("证书写入失败 Swap 应报错")
	}
	if _, err := os.Stat(filepath.Join(dir, "client.crt")); !os.IsNotExist(err) {
		t.Fatalf("证书原缺失，回滚不得写出空证书文件: %v", err)
	}
	gotKey, err := os.ReadFile(filepath.Join(dir, "client.key"))
	if err != nil || string(gotKey) != string(oldKey) {
		t.Fatalf("回滚应恢复旧私钥: %v", err)
	}
}

// --- M4 优雅退出须等待在途执行协程落库 ---

func TestM4RunWaitsInFlight(t *testing.T) {
	f := newAgentFixture(t, nil)
	release := make(chan struct{})
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		<-release
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runDone := make(chan error, 1)
	go func() { runDone <- f.ag.Run(ctx) }()
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "任务派发执行")
	cancel()
	select {
	case <-runDone:
		t.Fatal("Run 未等待在途执行协程即返回（在途结果落库不保证，重启后永留 RUNNING）")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("在途执行完成后 Run 应返回")
	}
	rec, err := f.ag.store.jobRecord(jobID)
	if err != nil || rec == nil || rec.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
		t.Fatalf("在途结果应在退出前落库: %+v %v", rec, err)
	}
}

// --- M5 非终态记录（无在途执行）重复分发应再次幂等核验 ---

func TestM5DuplicateDispatchReverifies(t *testing.T) {
	f := newAgentFixture(t, nil)
	var calls int32
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			// 结果未明：Executor 返回 RUNNING（操作等待超时），执行协程退出。
			return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true, Error: "操作等待超时未达终态"}, nil
		}
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING {
				return true
			}
		}
		return false
	}, "结果未明 RUNNING 回执")
	// 执行协程已退出（取消注册移除）：记录非终态且无在途执行。
	waitFor(t, 5*time.Second, func() bool {
		f.ag.mu.Lock()
		defer f.ag.mu.Unlock()
		_, ok := f.ag.cancels[jobID]
		return !ok
	}, "执行协程退出")
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 2 }, "重复分发应再次调用 Execute 幂等核验")
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "核验终态回执")
}

// --- M6 route 前须复核记录（已取消不得再执行）---

func TestM6RouteRechecksCancelled(t *testing.T) {
	f := newAgentFixture(t, nil)
	jobID := uuid.NewString()
	rec := &jobRecord{
		JobID: jobID, Kind: "instance_power", ParamsFingerprint: "fp",
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED, Submitted: true,
		StartedAt: time.Now(), FinishedAt: time.Now(),
	}
	if err := f.ag.store.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	d := &nodev1.TaskDispatch{JobId: jobID, Kind: "instance_power", Params: []byte(`{}`)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.ag.executeTask(ctx, d, rec, 1, cancel)
	if f.exec.CallCount() != 0 {
		t.Fatal("已取消记录不应再路由执行（route 前须复核）")
	}
}

// TestM6UpsertPrimitiveOverwritesTerminal 机制证据：无条件 upsert 可覆盖终态
// （完成/取消两条独立 SQL 竞态的根源）。完成与取消路径必须改用条件写。
func TestM6UpsertPrimitiveOverwritesTerminal(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rec := &jobRecord{JobID: uuid.NewString(), Kind: "instance_power", ParamsFingerprint: "fp",
		Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true, StartedAt: time.Now()}
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED
	rec.FinishedAt = time.Now()
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	rec.Status = nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED
	if err := s.upsertJobRecord(rec); err != nil {
		t.Fatal(err)
	}
	got, _ := s.jobRecord(rec.JobID)
	if got.Status != nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED {
		t.Fatalf("机制证据失效：无条件 upsert 应可覆盖终态，得到 %v", got.Status)
	}
}

// --- M7 本地库读失败对账不得发 SYNCED ---

func TestM7LocalReadErrorFailed(t *testing.T) {
	f := newAgentFixture(t, nil)
	f.run(t)
	f.waitConnected(t)
	if err := f.ag.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReconcileRequest{
		ReconcileRequest: &nodev1.ReconcileRequest{Reason: "periodic"},
	}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotReports()) >= 1 }, "对账报告")
	rp := f.fc.snapshotReports()[0]
	if rp.GetSyncStatus() != nodev1.SyncStatus_SYNC_STATUS_FAILED {
		t.Fatalf("本地读失败应降级 FAILED（不得发 SYNCED 致误判从未执行）: %v", rp.GetSyncStatus())
	}
}

// --- M8 旧代次触发的对账不得经新代次会话权威化 ---

func TestM8StaleReconcileDiscarded(t *testing.T) {
	f := newAgentFixture(t, nil)
	invStarted := make(chan struct{}, 1)
	release := make(chan struct{})
	f.exec.InventoryFn = func(context.Context) ([]byte, error) {
		select {
		case invStarted <- struct{}{}:
		default:
		}
		<-release // Inventory 耗时跨越重连
		return []byte(`{}`), nil
	}
	f.run(t)
	f.waitConnected(t)
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReconcileRequest{
		ReconcileRequest: &nodev1.ReconcileRequest{Reason: "periodic"},
	}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-invStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("对账未开始")
	}
	f.fc.disconnect()
	waitFor(t, 8*time.Second, func() bool { return f.ag.conn.Generation() == 2 }, "重连代次递增")
	close(release)
	time.Sleep(300 * time.Millisecond)
	for _, gr := range f.fc.snapshotGenReports() {
		if gr.gen == 2 {
			t.Fatal("旧代次触发的对账报告不得经新代次会话发出（新代次核验未完成即权威化）")
		}
	}
	// 新代次请求触发新对账。
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReconcileRequest{
		ReconcileRequest: &nodev1.ReconcileRequest{Reason: "reconnect"},
	}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, gr := range f.fc.snapshotGenReports() {
			if gr.gen == 2 {
				return true
			}
		}
		return false
	}, "新代次对账报告")
}

func TestM8NoLateSyncingReset(t *testing.T) {
	f := newAgentFixture(t, func(cfg *Config) { cfg.HeartbeatInterval = 30 * time.Millisecond })
	f.run(t)
	f.waitConnected(t)
	sendReconcile := func() {
		if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReconcileRequest{
			ReconcileRequest: &nodev1.ReconcileRequest{Reason: "periodic"},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	sendReconcile()
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotGenReports()) >= 1 }, "首次对账")
	f.fc.disconnect()
	waitFor(t, 8*time.Second, func() bool { return f.ag.conn.Generation() == 2 }, "重连")
	sendReconcile()
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotGenReports()) >= 2 }, "重连对账")
	// 超过旧 200ms 轮询窗口：SYNCED 不得被滞后的代次监测重置为 SYNCING。
	time.Sleep(400 * time.Millisecond)
	hbs := f.fc.snapshotHeartbeats()
	if len(hbs) < 5 {
		t.Fatalf("心跳样本不足: %d", len(hbs))
	}
	for _, hb := range hbs[len(hbs)-5:] {
		if hb.GetSyncStatus() != nodev1.SyncStatus_SYNC_STATUS_SYNCED {
			t.Fatalf("对账完成后同步状态被滞后重置: %v", hb.GetSyncStatus())
		}
	}
}

// --- M9 SSH 应用须串行且本地版本单调 ---

func TestM9SSHApplySerialized(t *testing.T) {
	f := newAgentFixture(t, nil)
	v7Started := make(chan struct{})
	release := make(chan struct{})
	f.adapter.ApplyFn = func(_ context.Context, version int64, _ []byte) (*SSHApplyResult, error) {
		if version == 7 {
			close(v7Started)
			<-release
		}
		return &SSHApplyResult{AppliedVersion: version, LastValidVersion: version}, nil
	}
	f.run(t)
	f.waitConnected(t)
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_SshApply{
		SshApply: &nodev1.SSHApply{Version: 7, Snapshot: []byte(`{"v":7}`)},
	}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-v7Started:
	case <-time.After(3 * time.Second):
		t.Fatal("v7 应用未开始")
	}
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_SshApply{
		SshApply: &nodev1.SSHApply{Version: 8, Snapshot: []byte(`{"v":8}`)},
	}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if f.adapter.ApplyCount() != 1 {
		t.Fatalf("SSH 应用应串行：v7 在途时 v8 不得并发应用（调用 %d 次）", f.adapter.ApplyCount())
	}
	close(release)
	waitFor(t, 5*time.Second, func() bool { return f.adapter.ApplyCount() == 2 }, "v8 应用")
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotSSHStatuses()) >= 2 }, "两条应用状态")
	ssh, err := f.ag.store.sshConfig()
	if err != nil || ssh.LastValidVersion != 8 {
		t.Fatalf("本地最后有效版本不得回退: %+v %v", ssh, err)
	}
}

func TestM9SaveSSHMonotonic(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.saveSSHConfig(8, []byte(`{"v":8}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.saveSSHConfig(7, []byte(`{"v":7}`)); err != nil {
		t.Fatal(err)
	}
	st, err := s.sshConfig()
	if err != nil || st.LastValidVersion != 8 || string(st.LastValidSnapshot) != `{"v":8}` {
		t.Fatalf("saveSSHConfig 应单调拒绝版本回退: %+v %v", st, err)
	}
}

// --- M10 传输错误不得断言未提交失败（幂等重放核验）---

func TestM10TransportErrorReplay(t *testing.T) {
	f := newAgentFixture(t, nil)
	var calls int32
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return nil, errors.New("connection reset（传输错误，提交情况不明）")
		}
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true, Result: []byte(`{}`)}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "传输错误后幂等重放核验终态")
	for _, r := range f.fc.snapshotReceipts() {
		if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED {
			t.Fatal("传输错误不得断言 FAILED/Submitted=false")
		}
	}
}

func TestM10UncertainKeptNonTerminal(t *testing.T) {
	f := newAgentFixture(t, nil)
	f.exec.ExecuteFn = func(context.Context, *Task) (*TaskResult, error) {
		return nil, errors.New("executor 不可达（核验不可达）")
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_delete", `{}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING {
				return true
			}
		}
		return false
	}, "核验不可达应保留非终态（RUNNING 待再核验）")
	rec, err := f.ag.store.jobRecord(jobID)
	if err != nil || rec == nil || rec.terminal() {
		t.Fatalf("核验不可达记录应保持非终态: %+v %v", rec, err)
	}
	for _, r := range f.fc.snapshotReceipts() {
		if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED {
			t.Fatal("核验不可达不得断言 FAILED/Submitted=false")
		}
	}
}
