package nodemgr

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

func testManagerConfig() ManagerConfig {
	return ManagerConfig{
		ReconcileInterval:      time.Hour, // 默认关闭周期对账，按需测试开启
		ReceiptRecoveryTimeout: 3 * time.Second,
		ReconcileTimeout:       3 * time.Second,
		SweepInterval:          time.Hour,
		HeartbeatTimeout:       45 * time.Second,
	}
}

func sendHeartbeat(t *testing.T, stream nodev1.NodeManagement_StreamClient, sync nodev1.SyncStatus, executorHealthy bool) {
	t.Helper()
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{
		SentAt:     timestamppb.Now(),
		AppHealthy: true,
		Components: []*nodev1.ComponentHealth{{Name: ComponentExecutor, Healthy: executorHealthy}},
		SyncStatus: sync,
	}}})
	if err != nil {
		t.Fatalf("发送心跳: %v", err)
	}
}

func sendReport(t *testing.T, stream nodev1.NodeManagement_StreamClient, sentAt time.Time, pending []string) {
	t.Helper()
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{
		SentAt:        timestamppb.New(sentAt),
		SyncStatus:    nodev1.SyncStatus_SYNC_STATUS_SYNCED,
		PendingJobIds: pending,
	}}})
	if err != nil {
		t.Fatalf("发送对账报告: %v", err)
	}
}

func (f *fixture) registerSnapshot(t *testing.T, nodeID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	if err := f.st.UpdateSSHApplyStatus(ctx, nodeID, 0, 0); err != nil {
		t.Fatalf("建立快照行: %v", err)
	}
	if _, err := f.st.Pool().Exec(ctx, `UPDATE ssh_snapshots SET version=4, snapshot='{"users":["u1"]}' WHERE node_id=$1`, nodeID); err != nil {
		t.Fatalf("写入期望快照: %v", err)
	}
}

func (f *fixture) reconcileStatus(t *testing.T, nodeID uuid.UUID) string {
	t.Helper()
	n, err := f.st.NodeDetailByID(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("读取节点: %v", err)
	}
	return n.ReconcileStatus
}

// 对账顺序：回执恢复（无声明跳过）→核验（ReconcileRequest）→授权应用（SSHApply）→恢复写入。
func TestOrchestrationOrderAndWriteOpen(t *testing.T) {
	f := newFixture(t)
	f.runManager(t, testManagerConfig())
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	f.registerSnapshot(t, nodeID)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	// 先发送心跳（避免与代理协程并发 SendMsg），再启动自动应答协程。
	sendHeartbeat(t, stream, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)

	var mu sync.Mutex
	var order []string
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			mu.Lock()
			switch {
			case msg.GetReconcileRequest() != nil:
				order = append(order, "reconcile")
			case msg.GetSshApply() != nil:
				order = append(order, "ssh_apply")
			}
			mu.Unlock()
			if rr := msg.GetReconcileRequest(); rr != nil {
				sendReport(t, stream, time.Now(), nil)
			}
		}
	}()

	waitFor(t, 5*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "对账完成 ready")
	waitFor(t, 3*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(order) >= 2 && order[0] == "reconcile" && order[1] == "ssh_apply"
	}, "核验先于授权应用")

	n, err := f.st.NodeByID(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := CanAcceptWrite(n, jobs.KindInstancePower, time.Now()); err != nil {
		t.Fatalf("对账完成且同步后应开放写入: %v", err)
	}
	if MgmtState(n) != MgmtReady {
		t.Fatalf("管理状态应为 ready，得到 %s", MgmtState(n))
	}
}

// 重连恢复：原代次回执确认 → 核验 → 授权 → 写入开放（设计 §3.4）。
func TestReconnectReceiptRecoveryThenReady(t *testing.T) {
	f := newFixture(t)
	f.runManager(t, testManagerConfig())
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	f.registerSnapshot(t, nodeID)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	// 第一代：分发任务（dispatched，无最终回执）。
	stream1, gen1 := openStream(t, client, nodeID, nil)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	claimed, err := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v", err)
	}
	if _, err := f.hub.Send(context.Background(), claimed[0]); err != nil {
		t.Fatalf("hub.Send: %v", err)
	}
	if err := f.st.MarkJobDispatched(context.Background(), job.ID, "w"); err != nil {
		t.Fatal(err)
	}
	// 编排可能已先下发 ReconcileRequest/SSHApply，跳过直至 TaskDispatch。
	for {
		msg := recvMessage(t, stream1, 3*time.Second)
		if msg.GetTaskDispatch() != nil {
			break
		}
	}
	// 断连：已提交任务转待核对。
	_ = stream1.CloseSend()
	waitFor(t, 3*time.Second, func() bool {
		j, _ := f.st.GetJob(context.Background(), job.ID)
		return j.Status == store.JobPendingVerification
	}, "断连后已提交任务转待核对")

	// 第二代：Hello 声明未确认回执（原代次 gen1）。
	stream2, gen2 := openStream(t, client, nodeID, []*nodev1.PendingReceipt{{JobId: job.ID.String(), Generation: gen1}})
	if gen2 <= gen1 {
		t.Fatalf("重连代次应递增: gen1=%d gen2=%d", gen1, gen2)
	}
	// 重发最终回执（原代次）→ 落库确认 → ReceiptAck。
	if err := stream2.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: gen1, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result: json.RawMessage(`{"ok":true}`),
	}}}); err != nil {
		t.Fatal(err)
	}
	ack := recvMessage(t, stream2, 3*time.Second).GetReceiptAck()
	if ack == nil || ack.GetJobId() != job.ID.String() || ack.GetGeneration() != gen1 || ack.GetRejected() {
		t.Fatalf("应持久化确认原代次回执，得到 %v", ack)
	}
	waitFor(t, 3*time.Second, func() bool {
		j, _ := f.st.GetJob(context.Background(), job.ID)
		return j.Status == store.JobSucceeded
	}, "回执确认后任务成功")

	// 回执恢复后核验：ReconcileRequest 先于 SSHApply。
	if msg := recvMessage(t, stream2, 3*time.Second); msg.GetReconcileRequest() == nil {
		t.Fatalf("回执恢复后应请求对账，得到 %v", msg)
	}
	sendReport(t, stream2, time.Now(), nil)
	if msg := recvMessage(t, stream2, 3*time.Second); msg.GetSshApply() == nil {
		t.Fatalf("核验后应下发 SSH 快照，得到 %v", msg)
	}
	sendHeartbeat(t, stream2, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)
	waitFor(t, 5*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "重连对账完成")
}

// 离线处置：未提交取消、已提交转核对、回执证据保留（设计 §3.4）。
func TestOfflineDisposition(t *testing.T) {
	f := newFixture(t)
	f.runManager(t, testManagerConfig())
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	// 已提交任务（dispatched + 接收回执）。
	jobDispatched := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	f.claimAndDispatch(t, jobDispatched)
	// 未提交任务（queued，无回执）。
	jobQueued := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})

	_ = stream.CloseSend()
	waitFor(t, 3*time.Second, func() bool {
		jq, _ := f.st.GetJob(context.Background(), jobQueued.ID)
		jd, _ := f.st.GetJob(context.Background(), jobDispatched.ID)
		return jq.Status == store.JobCancelled && jd.Status == store.JobPendingVerification
	}, "未提交取消、已提交转核对")

	if n := countTable(t, f.st, "job_receipts", "job_id=$1", jobDispatched.ID); n == 0 {
		t.Fatal("已提交任务的回执证据应保留")
	}
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.ConnectionStatus == "offline" && n.ReconcileStatus == "idle"
	}, "离线后连接状态与对账阶段复位")
}

// 兜底巡检：库内残留 online + 观测过期 + 无存活连接 → 离线并处置。
func TestSweepStaleOnline(t *testing.T) {
	f := newFixture(t)
	cfg := testManagerConfig()
	cfg.SweepInterval = 50 * time.Millisecond
	cfg.HeartbeatTimeout = 100 * time.Millisecond
	f.runManager(t, cfg)
	nodeID := f.mustNode(t)
	// 先入队任务，再把节点置为残留在线+观测过期，确保巡检命中节点时任务已存在。
	// 若先置在线后入队，50ms 巡检可能落在两步之间：先把节点置离线（此刻无任务可
	// 取消），随后入队的任务落在已离线节点上不再被巡检命中（巡检只扫非 offline），
	// 永久滞留 queued。先入队消除该竞态窗口；等待时限放宽以容忍并发负载。
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	if _, err := f.st.Pool().Exec(context.Background(), `
		UPDATE nodes SET connection_status='online', sync_status='synced', reconcile_status='ready',
			connection_generation=5, last_seen_at=now() - interval '10 seconds' WHERE id=$1`, nodeID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		j, _ := f.st.GetJob(context.Background(), job.ID)
		return n.ConnectionStatus == "offline" && j.Status == store.JobCancelled
	}, "巡检置离线并取消未提交任务")
}

// 未决任务核对：节点无记录 + 无回执 + synced → 核实从未执行，取消。
func TestVerifyCancelsNeverExecuted(t *testing.T) {
	f := newFixture(t)
	f.runManager(t, testManagerConfig())
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	claimed, err := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v", err)
	}
	if _, err := f.hub.Send(context.Background(), claimed[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.st.MarkJobDispatched(context.Background(), job.ID, "w"); err != nil {
		t.Fatal(err)
	}
	// 报告快照晚于任务分发，节点无此任务记录且无回执 → 取消。
	sendReport(t, stream, time.Now().Add(time.Second), nil)
	waitFor(t, 3*time.Second, func() bool {
		j, _ := f.st.GetJob(context.Background(), job.ID)
		return j.Status == store.JobCancelled
	}, "核对取消从未执行任务")
}

// 未决任务核对：报告含任务 / 有回执 → 保留（快照后新分发保留见
// TestVerifyKeepsJobDispatchedAfterSnapshot，F09-fix M6 补齐）。
func TestVerifyKeepsJobs(t *testing.T) {
	f := newFixture(t)
	f.runManager(t, testManagerConfig())
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	// 报告含任务 → 保留 dispatched。
	jobPending := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	claimed, _ := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute)
	_, _ = f.hub.Send(context.Background(), claimed[0])
	_ = f.st.MarkJobDispatched(context.Background(), jobPending.ID, "w")
	sendReport(t, stream, time.Now().Add(time.Second), []string{jobPending.ID.String()})
	time.Sleep(300 * time.Millisecond)
	if j, _ := f.st.GetJob(context.Background(), jobPending.ID); j.Status != store.JobDispatched {
		t.Fatalf("报告含任务应保留 dispatched，得到 %s", j.Status)
	}

	// 有回执 → 保留（回执路径处置）。
	jobReceipted := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	f.claimAndDispatch(t, jobReceipted)
	sendReport(t, stream, time.Now().Add(time.Second), nil)
	time.Sleep(300 * time.Millisecond)
	if j, _ := f.st.GetJob(context.Background(), jobReceipted.ID); j.Status == store.JobCancelled {
		t.Fatal("有回执任务不应被核对取消")
	}
}

// 周期对账：在线就绪节点每周期 RequestReconcile(reason=periodic)。
func TestPeriodicReconcile(t *testing.T) {
	f := newFixture(t)
	cfg := testManagerConfig()
	cfg.ReconcileInterval = 100 * time.Millisecond
	f.runManager(t, cfg)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	sendHeartbeat(t, stream, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)

	var mu sync.Mutex
	sawPeriodic := false
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if rr := msg.GetReconcileRequest(); rr != nil {
				if rr.GetReason() == "periodic" {
					mu.Lock()
					sawPeriodic = true
					mu.Unlock()
				}
				sendReport(t, stream, time.Now(), nil)
			}
		}
	}()
	waitFor(t, 5*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "对账完成")
	waitFor(t, 3*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return sawPeriodic
	}, "周期对账 reason=periodic")
}
