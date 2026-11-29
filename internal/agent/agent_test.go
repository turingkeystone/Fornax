package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/nodeconn"
)

type agentFixture struct {
	ag      *Agent
	fc      *fakeController
	exec    *FakeExecutor
	adapter *FakeAdapter
	enroll  *fakeEnroll
	ca      *testCA
	nodeID  uuid.UUID
	dir     string
}

func newAgentFixture(t *testing.T, tune func(*Config)) *agentFixture {
	t.Helper()
	dir := t.TempDir()
	ca := newTestCA(t)
	nodeID := uuid.New()
	fc := newFakeController(t)
	exec := &FakeExecutor{}
	adapter := &FakeAdapter{}
	enroll := newFakeEnroll(t, ca, nodeID)
	cfg := Config{
		NodeID:               nodeID,
		ControllerAddr:       "passthrough:///bufconn",
		EnrollmentAddr:       "enroll.test",
		CACertPEM:            ca.certPEM,
		JWTKey:               randomKey(t),
		StateDir:             dir,
		ServerName:           "bufconn",
		Executor:             exec,
		Adapter:              adapter,
		WarpgateHealth:       func(context.Context) ComponentHealth { return ComponentHealth{Healthy: true} },
		Enroll:               enroll,
		DialOptions:          fc.dialOptions(),
		HeartbeatInterval:    time.Hour,
		MetricsInterval:      time.Hour,
		RenewalCheckInterval: time.Hour,
		BackoffRand:          rand.New(rand.NewSource(1)),
		Logger:               testLogger(),
	}
	if tune != nil {
		tune(&cfg)
	}
	ag, err := New(cfg)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	t.Cleanup(func() { _ = ag.Close() })
	return &agentFixture{ag: ag, fc: fc, exec: exec, adapter: adapter, enroll: enroll, ca: ca, nodeID: nodeID, dir: dir}
}

func (f *agentFixture) run(t *testing.T) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = f.ag.Run(ctx) }()
	t.Cleanup(cancel)
	return cancel
}

func (f *agentFixture) waitConnected(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, func() bool { return f.ag.conn.Generation() == 1 }, "连接建立")
}

func dispatchMsg(jobID, kind, params string) *nodev1.ControllerMessage {
	return &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_TaskDispatch{
		TaskDispatch: &nodev1.TaskDispatch{JobId: jobID, Kind: kind, Params: []byte(params)},
	}}
}

// 任务幂等：同 job 重复分发不重复执行（终态记录重发结果）。
func TestTaskIdempotentRepeat(t *testing.T) {
	f := newAgentFixture(t, nil)
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "首次执行")
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "首次成功回执")

	// 重复分发同 job：不重复执行，重发既有结果。
	if err := f.fc.send(dispatchMsg(jobID, "instance_power", `{"action":"start"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotReceipts()) >= 2 }, "重复分发重发回执")
	if f.exec.CallCount() != 1 {
		t.Fatalf("重复分发不应重复执行，Execute 调用 %d 次", f.exec.CallCount())
	}
}

// 结果未明时不重新提交删除/重建/重启类（执行中记录辨别）。
func TestTaskDestructiveUnknownNoResubmit(t *testing.T) {
	f := newAgentFixture(t, nil)
	release := make(chan struct{})
	f.exec.ExecuteFn = func(_ context.Context, _ *Task) (*TaskResult, error) {
		<-release // 阻塞模拟执行中（结果未明）
		return &TaskResult{Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, Submitted: true}, nil
	}
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	if err := f.fc.send(dispatchMsg(jobID, "instance_delete", `{}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "首次提交执行")

	// 执行中重复分发删除类：不重新提交。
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
	}, "执行中重复分发回 RUNNING")
	if f.exec.CallCount() != 1 {
		t.Fatalf("结果未明不应重新提交删除类，Execute 调用 %d 次", f.exec.CallCount())
	}
	close(release)
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "执行完成回执")
}

// 重连对账顺序：回执恢复 → 核验（ReconcileReport）→ 授权（SSHApplyStatus）。
func TestReconnectReconcileOrder(t *testing.T) {
	f := newAgentFixture(t, nil)
	// 预置离线期间未确认回执（原代次 99）。
	if err := f.ag.store.Add(&nodev1.TaskReceipt{
		JobId: "offline-job", Generation: 99, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []string
	f.fc.onStream = func(stream nodev1.NodeManagement_StreamServer, hello *nodev1.Hello, _ int64) error {
		// Hello 应声明未确认回执（原代次）。
		if len(hello.GetPendingReceipts()) != 1 || hello.GetPendingReceipts()[0].GetGeneration() != 99 {
			t.Errorf("重连 Hello 应声明未确认回执（代次 99）: %v", hello.GetPendingReceipts())
		}
		for {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			f.fc.record(msg)
			mu.Lock()
			switch {
			case msg.GetReceipt() != nil:
				order = append(order, "receipt")
				r := msg.GetReceipt()
				_ = stream.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
					ReceiptAck: &nodev1.ReceiptAck{JobId: r.GetJobId(), Generation: r.GetGeneration()},
				}})
				_ = stream.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReconcileRequest{
					ReconcileRequest: &nodev1.ReconcileRequest{Reason: "reconnect"},
				}})
			case msg.GetReconcileReport() != nil:
				order = append(order, "report")
				_ = stream.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_SshApply{
					SshApply: &nodev1.SSHApply{Version: 1, Snapshot: []byte(`{}`)},
				}})
			case msg.GetSshStatus() != nil:
				order = append(order, "ssh_status")
			}
			mu.Unlock()
		}
	}
	f.run(t)
	waitFor(t, 8*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(order) >= 3
	}, "对账序列完成")
	mu.Lock()
	defer mu.Unlock()
	if order[0] != "receipt" || order[1] != "report" || order[2] != "ssh_status" {
		t.Fatalf("重连对账顺序应为 回执→核验→授权，得到 %v", order)
	}
	// 对账报告携带同步完成与 SSH 版本。
	reports := f.fc.snapshotReports()
	if len(reports) == 0 || reports[0].GetSyncStatus() != nodev1.SyncStatus_SYNC_STATUS_SYNCED {
		t.Fatalf("对账报告应 SYNCED: %v", reports)
	}
}

// 重连退避范围 [1s, 60s]（Agent 经 nodeconn.Backoff）。
func TestBackoffRange(t *testing.T) {
	b := nodeconn.NewBackoff(rand.New(rand.NewSource(42)))
	for i := 0; i < 200; i++ {
		d := b.Next()
		if d < nodeconn.BackoffMin || d > nodeconn.BackoffMax {
			t.Fatalf("退避 %v 超出 [%v, %v]", d, nodeconn.BackoffMin, nodeconn.BackoffMax)
		}
	}
}

// 未确认回执重连重发（原代次）+ 确认后清理。
func TestReceiptResendOnReconnect(t *testing.T) {
	f := newAgentFixture(t, nil)
	if err := f.ag.store.Add(&nodev1.TaskReceipt{
		JobId: "j-offline", Generation: 5, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.waitConnected(t)
	hellos := f.fc.snapshotHellos()
	if len(hellos) == 0 || len(hellos[0].GetPendingReceipts()) != 1 || hellos[0].GetPendingReceipts()[0].GetGeneration() != 5 {
		t.Fatalf("Hello 应声明未确认回执（代次 5）: %v", hellos)
	}
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotReceipts()) >= 1 }, "重发回执")
	r := f.fc.snapshotReceipts()[0]
	if r.GetJobId() != "j-offline" || r.GetGeneration() != 5 {
		t.Fatalf("重发应保留原代次: %v", r)
	}
	// 确认 → 清理。
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
		ReceiptAck: &nodev1.ReceiptAck{JobId: "j-offline", Generation: 5},
	}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		pending, _ := f.ag.store.Pending()
		return len(pending) == 0
	}, "确认后清理")
}

// SSH 快照应用 → SSHApplyStatus + 最后有效配置持久化。
func TestSSHApplyPersistsLastValid(t *testing.T) {
	f := newAgentFixture(t, nil)
	f.run(t)
	f.waitConnected(t)
	if err := f.fc.send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_SshApply{
		SshApply: &nodev1.SSHApply{Version: 7, Snapshot: []byte(`{"users":["a"]}`)},
	}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotSSHStatuses()) >= 1 }, "SSH 应用状态")
	st := f.fc.snapshotSSHStatuses()[0]
	if st.GetAppliedVersion() != 7 || st.GetLastValidVersion() != 7 || st.GetError() != "" {
		t.Fatalf("SSH 应用状态不符: %v", st)
	}
	ssh, _ := f.ag.store.sshConfig()
	if ssh.LastValidVersion != 7 || string(ssh.LastValidSnapshot) != `{"users":["a"]}` {
		t.Fatalf("最后有效 SSH 配置应持久化: %+v", ssh)
	}
	if v, _ := f.ag.store.state("ssh_ever_valid"); v != "1" {
		t.Fatal("应跟踪首次有效授权生效")
	}
	if f.adapter.ApplyCount() != 1 {
		t.Fatalf("Adapter 应调用一次，得到 %d", f.adapter.ApplyCount())
	}
}

// 心跳组件健康按 F09 约定名称上报（executor/ssh-adapter/warpgate）。
func TestHealthComponentNames(t *testing.T) {
	f := newAgentFixture(t, func(cfg *Config) { cfg.HeartbeatInterval = 30 * time.Millisecond })
	f.run(t)
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotHeartbeats()) >= 1 }, "心跳")
	hb := f.fc.snapshotHeartbeats()[0]
	names := make(map[string]bool)
	for _, c := range hb.GetComponents() {
		names[c.GetName()] = true
		if !c.GetHealthy() {
			t.Fatalf("fake 组件应健康: %v", c)
		}
	}
	for _, want := range []string{ComponentExecutor, ComponentSSHAdapter, ComponentWarpgate} {
		if !names[want] {
			t.Fatalf("心跳应上报组件 %q，得到 %v", want, names)
		}
	}
	if !hb.GetAppHealthy() {
		t.Fatal("应用应健康")
	}
}

// 组件不健康时心跳如实上报（fail-closed 依据）。
func TestHealthUnhealthyComponent(t *testing.T) {
	f := newAgentFixture(t, func(cfg *Config) { cfg.HeartbeatInterval = 30 * time.Millisecond })
	f.exec.HealthFn = func(context.Context) ComponentHealth {
		return ComponentHealth{Healthy: false, Detail: "incus 不可达"}
	}
	f.run(t)
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotHeartbeats()) >= 1 }, "心跳")
	hb := f.fc.snapshotHeartbeats()[0]
	for _, c := range hb.GetComponents() {
		if c.GetName() == ComponentExecutor && c.GetHealthy() {
			t.Fatal("executor 不健康应如实上报")
		}
	}
}

// 占位/未配置组件 fail-closed 上报不健康（Executor socket 未配置 →
// pendingExecutor；Adapter/Warpgate F14 未接入）。
func TestPendingComponentsFailClosed(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t)
	nodeID := uuid.New()
	fc := newFakeController(t)
	cfg := Config{
		NodeID: nodeID, ControllerAddr: "passthrough:///bufconn", CACertPEM: ca.certPEM,
		JWTKey: randomKey(t), StateDir: dir, ServerName: "bufconn",
		Enroll: newFakeEnroll(t, ca, nodeID), DialOptions: fc.dialOptions(),
		HeartbeatInterval: 30 * time.Millisecond, MetricsInterval: time.Hour, RenewalCheckInterval: time.Hour,
		Logger: testLogger(),
	}
	ag, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ag.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ag.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool { return len(fc.snapshotHeartbeats()) >= 1 }, "心跳")
	hb := fc.snapshotHeartbeats()[0]
	for _, c := range hb.GetComponents() {
		if c.GetHealthy() {
			t.Fatalf("占位组件应 fail-closed 不健康: %v", c)
		}
	}
}

// 监控上报（独立 unary，10s 周期，节点标识 + 采样时刻 + 采样内容透传）。
func TestMetricsReporting(t *testing.T) {
	f := newAgentFixture(t, func(cfg *Config) { cfg.MetricsInterval = 30 * time.Millisecond })
	sampledAt := timestamppb.Now()
	instID := uuid.NewString()
	f.exec.MetricsFn = func(context.Context) (*nodev1.MetricsReport, error) {
		return &nodev1.MetricsReport{
			SampledAt:   sampledAt,
			CpuPressure: &nodev1.Pressure{Some: &nodev1.PressureStall{Avg10: 1.5, TotalUs: 100}},
			Memory:      &nodev1.MemoryUsage{TotalBytes: 16 << 30, UsedBytes: 8 << 30, AvailableBytes: 8 << 30},
			Oom:         &nodev1.OOMStats{KillCount: 2},
			InstanceObservations: []*nodev1.InstanceObservation{{
				InstanceId: instID, Project: "fornax-u-a", Name: "inst-1", Status: "Running", StatusCode: 103,
				Usage: &nodev1.InstanceUsage{CpuUsageNs: 5000, MemoryUsageBytes: 1024},
			}},
			DegradedSources: []string{"gpu: nvidia-smi 不可用"},
		}, nil
	}
	f.run(t)
	// 周期上报：至少两次采样（10s 缺省周期，测试缩短为 30ms）。
	waitFor(t, 5*time.Second, func() bool { return len(f.fc.snapshotMetrics()) >= 2 }, "监控周期上报")
	m := f.fc.snapshotMetrics()[0]
	if m.GetNodeId() != f.nodeID.String() {
		t.Fatalf("监控节点标识不符: %q", m.GetNodeId())
	}
	if m.GetSampledAt().AsTime() != sampledAt.AsTime() {
		t.Fatalf("采样时刻应取 Executor 采集时刻: %+v", m.SampledAt)
	}
	if m.GetCpuPressure().GetSome().GetAvg10() != 1.5 || m.GetMemory().GetUsedBytes() != 8<<30 || m.GetOom().GetKillCount() != 2 {
		t.Fatalf("节点级采样内容不符: %+v", m)
	}
	if len(m.GetInstanceObservations()) != 1 || m.GetInstanceObservations()[0].GetInstanceId() != instID {
		t.Fatalf("实例观测应随指标上报: %+v", m.InstanceObservations)
	}
	if len(m.GetDegradedSources()) != 1 {
		t.Fatalf("降级标注应透传: %+v", m.DegradedSources)
	}
}

// 监控采样失败：不阻断周期（下一周期重试），不上报空采样。
func TestMetricsSamplingFailureSkipsReport(t *testing.T) {
	f := newAgentFixture(t, func(cfg *Config) { cfg.MetricsInterval = 30 * time.Millisecond })
	var calls int32
	f.exec.MetricsFn = func(context.Context) (*nodev1.MetricsReport, error) {
		atomic.AddInt32(&calls, 1)
		return nil, errors.New("incus 不可达")
	}
	f.run(t)
	waitFor(t, 5*time.Second, func() bool { return atomic.LoadInt32(&calls) >= 2 }, "采样失败后周期重试")
	if len(f.fc.snapshotMetrics()) != 0 {
		t.Fatalf("采样失败不应上报: %+v", f.fc.snapshotMetrics())
	}
}

// --- 续期原子切换 ---

type failingSwapStore struct {
	inner CredentialStore
	fail  bool
}

func (f *failingSwapStore) Load() (*tls.Certificate, error) { return f.inner.Load() }
func (f *failingSwapStore) Swap(certPEM, keyPEM []byte) error {
	if f.fail {
		return errors.New("模拟切换失败")
	}
	return f.inner.Swap(certPEM, keyPEM)
}

// renewalFixture 预置过半证书（直连引导），返回 agent、enroll、旧证书与文件凭据库。
// failSwap=true 时以失败 Swap 包装凭据库（模拟切换失败）。
func renewalFixture(t *testing.T, failSwap bool) (*Agent, *fakeEnroll, *tls.Certificate, CredentialStore) {
	t.Helper()
	dir := t.TempDir()
	ca := newTestCA(t)
	nodeID := uuid.New()
	fileCreds := newFileCredentialStore(dir)
	// 过半证书：notBefore now-4d，notAfter now+3d（7 天有效期，过半时刻 now-0.5d）。
	certPEM, keyPEM, oldCert := ca.issueClientCert(t, nodeID, time.Now().Add(-4*24*time.Hour), time.Now().Add(3*24*time.Hour))
	if err := fileCreds.Swap(certPEM, keyPEM); err != nil {
		t.Fatalf("预置过半凭据: %v", err)
	}
	var creds CredentialStore = fileCreds
	if failSwap {
		creds = &failingSwapStore{inner: fileCreds, fail: true}
	}
	enroll := newFakeEnroll(t, ca, nodeID)
	fc := newFakeController(t)
	cfg := Config{
		NodeID: nodeID, ControllerAddr: "passthrough:///bufconn", CACertPEM: ca.certPEM,
		JWTKey: randomKey(t), StateDir: dir, ServerName: "bufconn",
		Enroll: enroll, Credentials: creds, DialOptions: fc.dialOptions(),
		HeartbeatInterval: time.Hour, MetricsInterval: time.Hour, RenewalCheckInterval: time.Hour,
		Logger: testLogger(),
	}
	ag, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = ag.Close() })
	return ag, enroll, oldCert, fileCreds
}

// 续期原子切换：过半 → 新私钥 + CSR → 核验并切换凭据（持久化 + 连接热替换）。
func TestRenewalAtomicSwap(t *testing.T) {
	ag, enroll, oldCert, fileCreds := renewalFixture(t, false)
	ag.renewIfDue(context.Background())
	newCert := ag.cert.Load()
	if newCert.Leaf.SerialNumber.Cmp(oldCert.Leaf.SerialNumber) == 0 {
		t.Fatal("过半证书应续期切换")
	}
	if ag.conn.ClientCertificate().Leaf.SerialNumber.Cmp(newCert.Leaf.SerialNumber) != 0 {
		t.Fatal("连接证书应热替换为新证书")
	}
	reloaded, err := fileCreds.Load()
	if err != nil || reloaded.Leaf.SerialNumber.Cmp(newCert.Leaf.SerialNumber) != 0 {
		t.Fatalf("新凭据应持久化: %v", err)
	}
	if calls := enroll.snapshotCalls(); len(calls) != 1 || calls[0] != "renew" {
		t.Fatalf("应走续期端点，得到 %v", calls)
	}
}

// 续期切换失败回滚旧凭据（内存态与连接证书不变）。
func TestRenewalSwapFailureRollback(t *testing.T) {
	ag, _, oldCert, _ := renewalFixture(t, true)
	ag.renewIfDue(context.Background())
	if ag.cert.Load().Leaf.SerialNumber.Cmp(oldCert.Leaf.SerialNumber) != 0 {
		t.Fatal("切换失败应保留旧凭据（内存态）")
	}
	if ag.conn.ClientCertificate().Leaf.SerialNumber.Cmp(oldCert.Leaf.SerialNumber) != 0 {
		t.Fatal("切换失败连接证书应保持旧证书")
	}
}
