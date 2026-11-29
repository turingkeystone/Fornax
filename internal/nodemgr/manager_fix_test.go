package nodemgr

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/store"
)

// 本文件为 F09 复查 M3/M4/M5/M6 的验证测试：时钟源钳制、编排落库瞬时错误
// 自愈、重连陈旧健康摘要 fail-closed，以及规格 §9 声称而缺失的覆盖。

// fixManager 构建不运行 Run 的 Manager（直接调用 verifyReport 等内部入口）。
func (f *fixture) fixManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(ManagerConfig{Store: f.st, Hub: f.hub, Jobs: f.jobsSvc})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

// dispatchJobSQL 把任务置 dispatched（无回执），updated_at 取库内时钟。
func dispatchJobSQL(t *testing.T, f *fixture, job *store.Job) {
	t.Helper()
	if _, err := f.st.Pool().Exec(context.Background(),
		`UPDATE jobs SET status='dispatched', claimed_by='w-fix', updated_at=now() WHERE id=$1`, job.ID); err != nil {
		t.Fatalf("置 dispatched: %v", err)
	}
}

func verifyEvent(nodeID uuid.UUID, gen int64, sentAt, receivedAt time.Time, sync nodev1.SyncStatus, pending []string) nodehub.StateEvent {
	return nodehub.StateEvent{
		Kind: nodehub.StateReconcileReport, NodeID: nodeID, Generation: gen, At: receivedAt,
		Report: &nodev1.ReconcileReport{
			SentAt: timestamppb.New(sentAt), SyncStatus: sync, PendingJobIds: pending,
		},
	}
}

// TestVerifyClampsNodeClockSkew M3：节点时钟偏快（sent_at 远超控制面接收
// 时刻）时，保护窗不得收缩——接收时刻之后更新的任务须保留。
func TestVerifyClampsNodeClockSkew(t *testing.T) {
	f := newFixture(t)
	m := f.fixManager(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID) // gen 1 online
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	dispatchJobSQL(t, f, job) // updated_at ≈ now（无回执）

	now := time.Now()
	// 报告接收于 2s 前（控制面时钟），节点时钟偏快 1h：sent_at = now+1h。
	// 任务在接收之后分发（updated_at=now > 接收时刻），属快照后新分发，须保留。
	ev := verifyEvent(nodeID, 1, now.Add(time.Hour), now.Add(-2*time.Second), nodev1.SyncStatus_SYNC_STATUS_SYNCED, nil)
	m.verifyReport(ctx, ev)

	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobDispatched {
		t.Fatalf("M3: 节点时钟偏快不得收缩保护窗，任务应保留 dispatched，得到 %s", j.Status)
	}
}

// TestVerifyKeepsJobDispatchedAfterSnapshot 规格 §4.1 第 3 行：任务
// updated_at 晚于报告快照时点 → 快照后新分发，保留（TestVerifyKeepsJobs 缺情形）。
func TestVerifyKeepsJobDispatchedAfterSnapshot(t *testing.T) {
	f := newFixture(t)
	m := f.fixManager(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	dispatchJobSQL(t, f, job)

	now := time.Now()
	ev := verifyEvent(nodeID, 1, now.Add(-2*time.Second), now.Add(-time.Second), nodev1.SyncStatus_SYNC_STATUS_SYNCED, nil)
	m.verifyReport(ctx, ev)

	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobDispatched {
		t.Fatalf("快照后新分发应保留 dispatched，得到 %s", j.Status)
	}
}

// TestVerifySentAtEqualityCancels 边界：updated_at 恰等于快照时点（非「晚于」）
// → 进入取消分支（规格 §4.1 严格晚于语义）。
func TestVerifySentAtEqualityCancels(t *testing.T) {
	f := newFixture(t)
	m := f.fixManager(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	dispatchJobSQL(t, f, job)
	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	at := j.UpdatedAt // 库内时钟精确值
	ev := verifyEvent(nodeID, 1, at, at, nodev1.SyncStatus_SYNC_STATUS_SYNCED, nil)
	m.verifyReport(ctx, ev)

	got, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.JobCancelled {
		t.Fatalf("updated_at 等于快照时点应取消（非晚于），得到 %s", got.Status)
	}
}

// TestVerifyNotSyncedKeepsJobs 规格 §4.1 末行：报告未 synced 不具权威，
// 即使无记录无回执也保留（fail-closed）。
func TestVerifyNotSyncedKeepsJobs(t *testing.T) {
	f := newFixture(t)
	m := f.fixManager(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	dispatchJobSQL(t, f, job)

	ev := verifyEvent(nodeID, 1, time.Now().Add(time.Hour), time.Now(), nodev1.SyncStatus_SYNC_STATUS_SYNCING, nil)
	m.verifyReport(ctx, ev)

	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobDispatched {
		t.Fatalf("未 synced 报告不处置，应保留 dispatched，得到 %s", j.Status)
	}
}

// TestVerifyStaleGenerationReportSkipped 代次守卫：过期代次报告不处置。
func TestVerifyStaleGenerationReportSkipped(t *testing.T) {
	f := newFixture(t)
	m := f.fixManager(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID) // gen 1
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	dispatchJobSQL(t, f, job)

	ev := verifyEvent(nodeID, 99, time.Now().Add(time.Hour), time.Now(), nodev1.SyncStatus_SYNC_STATUS_SYNCED, nil)
	m.verifyReport(ctx, ev)

	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobDispatched {
		t.Fatalf("过期代次报告不处置，应保留 dispatched，得到 %s", j.Status)
	}
}

// TestOrchestrationPhaseWriteErrorSelfHeals M4：编排阶段落库瞬时 DB 错误
// 不得令会话永久卡死——死会话移除后心跳补建接管，最终恢复 ready。
// 以一次性触发器注入 verify 阶段首次落库失败（真实 DB 错误路径）。
func TestOrchestrationPhaseWriteErrorSelfHeals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// 序列计数非事务性（回滚不恢复），保证仅首次 verify 落库失败。
	if _, err := f.st.Pool().Exec(ctx, `
		CREATE SEQUENCE phase_fail_seq;
		CREATE FUNCTION phase_fail_fn() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF nextval('phase_fail_seq') = 1 THEN
				RAISE EXCEPTION '注入瞬时落库错误';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER phase_fail_trg BEFORE UPDATE OF reconcile_status ON nodes
			FOR EACH ROW WHEN (NEW.reconcile_status = 'verify') EXECUTE FUNCTION phase_fail_fn();
	`); err != nil {
		t.Fatalf("注入触发器: %v", err)
	}
	f.runManager(t, testManagerConfig())
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	recvCh := make(chan *nodev1.ControllerMessage, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				close(recvCh)
				return
			}
			select {
			case recvCh <- msg:
			case <-stop:
				return
			}
		}
	}()
	// 单发送者协程：周期心跳（驱动补建）+ 对账应答（避免并发 SendMsg）。
	go func() {
		tk := time.NewTicker(150 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case msg, ok := <-recvCh:
				if !ok {
					return
				}
				if msg.GetReconcileRequest() != nil {
					_ = stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{
						SentAt: timestamppb.Now(), SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
					}}})
				}
			case <-tk.C:
				_ = stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{
					SentAt: timestamppb.Now(), AppHealthy: true,
					Components: []*nodev1.ComponentHealth{{Name: ComponentExecutor, Healthy: true}},
					SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
				}}})
			}
		}
	}()
	waitFor(t, 8*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" },
		"M4: 瞬时落库错误后死会话不得阻塞补建，应经心跳自愈至 ready")
}

// TestReconnectClearsStaleHealth M5：重连后本连接首个心跳未达时，不得依据
// 上一代次陈旧健康摘要接受写入（fail-closed，规格 §3）。
func TestReconnectClearsStaleHealth(t *testing.T) {
	f := newFixture(t)
	f.runManager(t, testManagerConfig())
	ctx := context.Background()
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	// 第一代：健康心跳落库。
	stream1, _ := openStream(t, client, nodeID, nil)
	sendHeartbeat(t, stream1, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeByID(ctx, nodeID)
		return len(n.HealthSummary) > 2
	}, "第一代健康摘要落库")
	_ = stream1.CloseSend()
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeByID(ctx, nodeID)
		return n.ConnectionStatus == "offline"
	}, "第一代断连")

	// 第二代：对账完成 ready，但本连接首个心跳尚未到达。
	stream2, _ := openStream(t, client, nodeID, nil)
	go func() {
		for {
			msg, err := stream2.Recv()
			if err != nil {
				return
			}
			if msg.GetReconcileRequest() != nil {
				_ = stream2.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{
					SentAt: timestamppb.Now(), SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
				}}})
			}
		}
	}()
	waitFor(t, 5*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "第二代对账完成")

	n, err := f.st.NodeByID(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	werr := CanAcceptWrite(n, jobs.KindInstancePower, time.Now())
	if werr == nil {
		t.Fatal("M5: 重连后首个心跳前不得依据陈旧健康摘要接受写入")
	}
	if r, ok := werr.(*Rejection); !ok || r.Reason != "app_unhealthy" {
		t.Fatalf("M5: 健康摘要缺失应 app_unhealthy 拒绝，得到 %v", werr)
	}
	// 本连接心跳到达后恢复接受。
	sendHeartbeat(t, stream2, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeByID(ctx, nodeID)
		return CanAcceptWrite(n, jobs.KindInstancePower, time.Now()) == nil
	}, "本连接心跳后恢复写入")
}

// TestOrchestrationRetryAfterFailure 规格 §4：编排失败（报告等待超时）置
// failed 后，心跳事件触发重试并最终恢复 ready。
func TestOrchestrationRetryAfterFailure(t *testing.T) {
	f := newFixture(t)
	cfg := testManagerConfig()
	cfg.ReconcileTimeout = 300 * time.Millisecond
	f.runManager(t, cfg)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	sendHeartbeat(t, stream, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)

	var mu sync.Mutex
	replyEnabled := false
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if msg.GetReconcileRequest() != nil {
				mu.Lock()
				en := replyEnabled
				mu.Unlock()
				if en {
					sendReport(t, stream, time.Now(), nil)
				}
			}
		}
	}()
	// 首轮不回复 → 报告等待超时 → failed（fail-closed）。
	waitFor(t, 3*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "failed" }, "编排失败置 failed")
	// 心跳触发重试（早于 5s 兜底），本轮回复 → ready。
	mu.Lock()
	replyEnabled = true
	mu.Unlock()
	sendHeartbeat(t, stream, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)
	waitFor(t, 3*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "心跳触发重试后恢复 ready")
}

// TestSessionBootstrapOnHeartbeat 规格 §4：Manager 启动晚于连接建立（错过
// connected 事件）时，心跳按库内中间阶段补建会话并完成编排。
func TestSessionBootstrapOnHeartbeat(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	// 先建立连接（connected 事件无订阅者，丢失），再启动 Manager。
	stream, _ := openStream(t, client, nodeID, nil)
	f.runManager(t, testManagerConfig())
	sendHeartbeat(t, stream, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if msg.GetReconcileRequest() != nil {
				sendReport(t, stream, time.Now(), nil)
			}
		}
	}()
	waitFor(t, 5*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "心跳补建会话后对账完成")
}

// TestOfflineStaleGenerationEventSkipped 规格 §5：旧代次断连事件跳过，
// 不处置当前代次任务、不覆盖节点状态。
func TestOfflineStaleGenerationEventSkipped(t *testing.T) {
	f := newFixture(t)
	mgr := f.runManager(t, testManagerConfig())
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID) // gen 1 online
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})

	// 旧代次（0）断连事件。
	mgr.handleEvent(ctx, nodehub.StateEvent{Kind: nodehub.StateDisconnected, NodeID: nodeID, Generation: 0})
	time.Sleep(300 * time.Millisecond) // 等待异步离线处置协程

	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobQueued {
		t.Fatalf("旧代次事件不应处置当前代次任务，得到 %s", j.Status)
	}
	n, err := f.st.NodeByID(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if n.ConnectionStatus != "online" || n.ConnectionGeneration != 1 {
		t.Fatalf("旧代次事件不应覆盖节点状态，得到 %s/%d", n.ConnectionStatus, n.ConnectionGeneration)
	}
}
