package nodehub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/turingkeystone/fornax/internal/enroll"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// --- 代次分配与重连 ---

func TestHelloAssignsGeneration(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	stream, gen := openStream(t, client, nodeID, nil)
	if gen != 1 {
		t.Fatalf("首次连接代次应为 1，得到 %d", gen)
	}
	n, err := f.st.NodeDetailByID(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("NodeDetailByID: %v", err)
	}
	if n.ConnectionGeneration != 1 || n.ConnectionStatus != "online" || n.SyncStatus != "syncing" {
		t.Fatalf("节点连接状态不符: %+v", n)
	}
	if !json.Valid(n.Capabilities) || string(n.Capabilities) == "{}" {
		t.Fatalf("能力应落库: %s", n.Capabilities)
	}
	_ = stream
}

func TestReconnectIncrementsGenerationAndReplacesStream(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	stream1, gen1 := openStream(t, client, nodeID, nil)
	stream2, gen2 := openStream(t, client, nodeID, nil)
	if gen2 != gen1+1 {
		t.Fatalf("重连代次应递增: %d → %d", gen1, gen2)
	}
	// 旧流被替换关断。
	if _, err := stream1.Recv(); err == nil {
		t.Fatal("旧管理流应被关断")
	}
	// 新流可用：心跳被接受。
	if err := stream2.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{
		AppHealthy: true, SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
	}}}); err != nil {
		t.Fatalf("新流发送心跳: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.SyncStatus == "synced" && n.ConnectionGeneration == gen2
	}, "新流心跳落库")
}

func TestHelloNodeMismatchRejected(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeA := f.mustNode(t)
	nodeB := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeA)
	client := f.dial(t, srv, cert)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Stream(ctx)
	if err != nil {
		t.Fatalf("打开管理流: %v", err)
	}
	// 证书为节点 A，Hello 声称节点 B。
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Hello{Hello: &nodev1.Hello{
		NodeId: nodeB.String(),
	}}}); err != nil {
		t.Fatalf("发送 Hello: %v", err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("身份不符应 PermissionDenied，得到 %v", err)
	}
}

func TestFirstMessageMustBeHello(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Stream(ctx)
	if err != nil {
		t.Fatalf("打开管理流: %v", err)
	}
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{}}}); err != nil {
		t.Fatalf("发送心跳: %v", err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("首消息非 Hello 应 InvalidArgument，得到 %v", err)
	}
}

// --- 心跳 ---

func TestHeartbeatExpiredFunction(t *testing.T) {
	now := time.Now()
	cases := []struct {
		last time.Time
		want bool
	}{
		{now.Add(-15 * time.Second), false},
		{now.Add(-44 * time.Second), false},
		{now.Add(-45 * time.Second), false}, // 恰 45s 不超时（> 阈值）
		{now.Add(-46 * time.Second), true},
		{now.Add(-time.Minute), true},
	}
	for _, c := range cases {
		if got := HeartbeatExpired(c.last, now); got != c.want {
			t.Fatalf("HeartbeatExpired(last=%v) = %v，期望 %v", c.last, got, c.want)
		}
	}
}

func TestHeartbeatUpdatesHealthAndSync(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{
		SentAt:     timestamppb.Now(),
		AppHealthy: true,
		Components: []*nodev1.ComponentHealth{
			{Name: "executor", Healthy: true},
			{Name: "warpgate", Healthy: false, Detail: "重启中"},
		},
		SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
	}}})
	if err != nil {
		t.Fatalf("发送心跳: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.SyncStatus == "synced" && n.LastSeenAt != nil
	}, "心跳落库")
	var summary json.RawMessage
	if err := f.st.Pool().QueryRow(context.Background(),
		`SELECT health_summary FROM nodes WHERE id=$1`, nodeID).Scan(&summary); err != nil {
		t.Fatalf("读取健康摘要: %v", err)
	}
	var parsed struct {
		AppHealthy bool `json:"appHealthy"`
		Components []struct {
			Name    string `json:"name"`
			Healthy bool   `json:"healthy"`
		} `json:"components"`
	}
	if err := json.Unmarshal(summary, &parsed); err != nil {
		t.Fatalf("解析健康摘要: %v（%s）", err, summary)
	}
	if !parsed.AppHealthy || len(parsed.Components) != 2 || parsed.Components[1].Healthy {
		t.Fatalf("健康摘要内容不符: %s", summary)
	}
}

func TestHeartbeatTimeoutClosesStreamAndEmitsEvent(t *testing.T) {
	f := newFixtureConfig(t, Config{
		HeartbeatTimeout:       150 * time.Millisecond,
		HeartbeatCheckInterval: 20 * time.Millisecond,
	})
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	events := make(chan StateEvent, 8)
	f.hub.Subscribe(func(ev StateEvent) { events <- ev })

	stream, gen := openStream(t, client, nodeID, nil)
	// 不发送心跳 → 超时判定关断。
	if _, err := stream.Recv(); err == nil {
		t.Fatal("心跳超时后管理流应关断")
	}
	// 跳过 connected 等事件，定位心跳超时事件（F09 扩展了事件种类）。
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Kind != StateHeartbeatTimeout {
				continue
			}
			if ev.NodeID != nodeID || ev.Generation != gen {
				t.Fatalf("超时事件不符: %+v", ev)
			}
		case <-deadline:
			t.Fatal("未收到心跳超时事件")
		}
		break
	}
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.ConnectionStatus == "offline"
	}, "超时后节点离线")
}

// --- 回执代次与确认 ---

func TestStaleGenerationReceiptRejected(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)
	job := f.enqueueJob(t, nodeID, nil)

	for _, badGen := range []int64{gen + 1, gen - 1, 0} {
		err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
			JobId: job.ID.String(), Generation: badGen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING,
		}}})
		if err != nil {
			t.Fatalf("发送回执: %v", err)
		}
		msg := recvMessage(t, stream, 3*time.Second)
		ack := msg.GetReceiptAck()
		if ack == nil || !ack.GetRejected() || ack.GetRejectReason() != "stale_generation" {
			t.Fatalf("代次 %d 应拒绝 stale_generation，得到 %v", badGen, msg)
		}
	}
	if n := countTable(t, f.st, "job_receipts", "job_id=$1", job.ID); n != 0 {
		t.Fatalf("过期代次回执不应落库，得到 %d 行", n)
	}
}

func TestDeclaredResendAcceptedOnce(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	job := f.enqueueJob(t, nodeID, nil)

	// Hello 声明未确认回执（原执行代次 9）；本连接代次为 1。
	stream, gen := openStream(t, client, nodeID, []*nodev1.PendingReceipt{
		{JobId: job.ID.String(), Generation: 9},
	})
	if gen != 1 {
		t.Fatalf("代次应为 1，得到 %d", gen)
	}
	receipt := &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: 9, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING,
	}
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: receipt}}); err != nil {
		t.Fatalf("重发回执: %v", err)
	}
	msg := recvMessage(t, stream, 3*time.Second)
	ack := msg.GetReceiptAck()
	if ack == nil || ack.GetRejected() || ack.GetReceiptId() == "" || ack.GetGeneration() != 9 {
		t.Fatalf("声明重发应接受并确认（保留原代次），得到 %v", msg)
	}
	if n := countTable(t, f.st, "job_receipts", "job_id=$1 AND connection_generation=9", job.ID); n != 1 {
		t.Fatalf("重发回执应按原代次落库，得到 %d 行", n)
	}
	// 同一声明只接受一次。
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: receipt}}); err != nil {
		t.Fatalf("再次重发: %v", err)
	}
	msg = recvMessage(t, stream, 3*time.Second)
	if ack := msg.GetReceiptAck(); ack == nil || !ack.GetRejected() {
		t.Fatalf("重复重发应拒绝，得到 %v", msg)
	}
}

func TestReceiptNodeMismatchAndUnknownJob(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeA := f.mustNode(t)
	nodeB := f.mustNode(t)
	certA, _ := f.nodeCert(t, nodeA)
	client := f.dial(t, srv, certA)
	stream, gen := openStream(t, client, nodeA, nil)

	jobB := f.enqueueJob(t, nodeB, nil)
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: jobB.ID.String(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING,
	}}}); err != nil {
		t.Fatalf("发送回执: %v", err)
	}
	msg := recvMessage(t, stream, 3*time.Second)
	if ack := msg.GetReceiptAck(); ack == nil || !ack.GetRejected() || ack.GetRejectReason() != "node_mismatch" {
		t.Fatalf("跨节点回执应拒绝 node_mismatch，得到 %v", msg)
	}

	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: uuid.NewString(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING,
	}}}); err != nil {
		t.Fatalf("发送回执: %v", err)
	}
	msg = recvMessage(t, stream, 3*time.Second)
	if ack := msg.GetReceiptAck(); ack == nil || !ack.GetRejected() || ack.GetRejectReason() != "job_not_found" {
		t.Fatalf("未知任务应拒绝 job_not_found，得到 %v", msg)
	}
}

// --- 资源事件 / SSH 状态 / 对账报告 ---

func TestResourceEventPersistsDrift(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)

	resourceID := uuid.New()
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_ResourceEvent{ResourceEvent: &nodev1.ResourceEvent{
		SentAt: timestamppb.Now(),
		Changes: []*nodev1.InventoryChange{{
			ResourceKind: "instance", ResourceId: "c1", ChangeKind: "created",
			Summary: json.RawMessage(`{"name":"c1"}`),
		}},
		Drifts: []*nodev1.DriftItem{{
			ResourceKind:    "instance",
			ResourceId:      resourceID.String(),
			DesiredSnapshot: json.RawMessage(`{"limits":{"cpu":2}}`),
			ActualSnapshot:  json.RawMessage(`{"limits":{"cpu":4}}`),
		}},
	}}})
	if err != nil {
		t.Fatalf("发送资源事件: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		return countTable(t, f.st, "node_resource_events", "node_id=$1 AND event_kind='resource' AND connection_generation=$2", nodeID, gen) == 1
	}, "资源事件流水落库")
	if n := countTable(t, f.st, "drift_records", "node_id=$1 AND resource_id=$2 AND status='open'", nodeID, resourceID); n != 1 {
		t.Fatalf("漂移应登记 open，得到 %d 行", n)
	}
}

// SSH 期望快照下发由 F09 对账编排按序执行（internal/nodemgr 测试覆盖）；
// 本测试验证节点回报应用状态的落库（F08 职责不变）。
func TestSSHApplyStatusPersisted(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	// 期望快照登记（F14 生成；测试以 SQL 夹具）。
	if err := f.st.UpdateSSHApplyStatus(context.Background(), nodeID, 0, 0); err != nil {
		t.Fatalf("建立快照行: %v", err)
	}
	if _, err := f.st.Pool().Exec(context.Background(),
		`UPDATE ssh_snapshots SET version=4, snapshot='{"users":["u1"]}' WHERE node_id=$1`, nodeID); err != nil {
		t.Fatalf("写入期望快照: %v", err)
	}

	stream, gen := openStream(t, client, nodeID, nil)

	// 节点回报应用状态。
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_SshStatus{SshStatus: &nodev1.SSHApplyStatus{
		AppliedVersion: 4, LastValidVersion: 4, AppliedAt: timestamppb.Now(),
	}}})
	if err != nil {
		t.Fatalf("发送 SSH 状态: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		var applied, lastValid int64
		if err := f.st.Pool().QueryRow(context.Background(),
			`SELECT applied_version, last_valid_version FROM ssh_snapshots WHERE node_id=$1`, nodeID).
			Scan(&applied, &lastValid); err != nil {
			return false
		}
		return applied == 4 && lastValid == 4
	}, "SSH 应用状态落库")
	waitFor(t, 3*time.Second, func() bool {
		return countTable(t, f.st, "node_resource_events", "node_id=$1 AND event_kind='ssh_status' AND connection_generation=$2", nodeID, gen) == 1
	}, "SSH 状态报告流水落库")
}

func TestReconcileReportPersisted(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)

	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{
		SentAt:           timestamppb.Now(),
		InventorySummary: json.RawMessage(`{"instances":3}`),
		PendingJobIds:    []string{uuid.NewString()},
		SyncStatus:       nodev1.SyncStatus_SYNC_STATUS_SYNCED,
	}}})
	if err != nil {
		t.Fatalf("发送对账报告: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.SyncStatus == "synced" && n.LastObservedAt != nil
	}, "对账状态落库")
	if n := countTable(t, f.st, "node_resource_events", "node_id=$1 AND event_kind='reconcile' AND connection_generation=$2", nodeID, gen); n != 1 {
		t.Fatalf("对账报告流水应落库，得到 %d 行", n)
	}
}

// --- 禁用 / 撤销 / 过期关断（F07 事件钩子） ---

func TestStateEventsCloseStreams(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, leaf := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	cases := []struct {
		name   string
		event  enroll.Event
		closed bool
	}{
		{
			name:   "他证书撤销不关断",
			event:  enroll.Event{Kind: enroll.EventCertRevoked, NodeID: nodeID, SerialNumber: "999999"},
			closed: false,
		},
		{
			name:   "本证书撤销关断",
			event:  enroll.Event{Kind: enroll.EventCertRevoked, NodeID: nodeID, SerialNumber: leaf.SerialNumber.String()},
			closed: true,
		},
	}
	for _, c := range cases {
		stream, _ := openStream(t, client, nodeID, nil)
		f.events.Notify(c.event)
		if c.closed {
			if _, err := stream.Recv(); err == nil {
				t.Fatalf("%s: 流应关断", c.name)
			}
		} else {
			// 流仍可用：心跳发送成功且落库。
			if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{
				AppHealthy: true, SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
			}}}); err != nil {
				t.Fatalf("%s: 流应仍可用: %v", c.name, err)
			}
			waitFor(t, 3*time.Second, func() bool {
				n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
				return n.SyncStatus == "synced"
			}, c.name+": 心跳落库")
		}
	}

	// 节点禁用关断。
	stream, _ := openStream(t, client, nodeID, nil)
	f.events.Notify(enroll.Event{Kind: enroll.EventNodeDisabled, NodeID: nodeID})
	if _, err := stream.Recv(); err == nil {
		t.Fatal("节点禁用后流应关断")
	}
	// 证书过期关断。
	stream, _ = openStream(t, client, nodeID, nil)
	f.events.Notify(enroll.Event{Kind: enroll.EventCertExpired, NodeID: nodeID})
	if _, err := stream.Recv(); err == nil {
		t.Fatal("证书过期后流应关断")
	}
}

func TestDisconnectMarksOffline(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.Stream(ctx)
	if err != nil {
		t.Fatalf("打开管理流: %v", err)
	}
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Hello{Hello: &nodev1.Hello{
		NodeId: nodeID.String(),
	}}}); err != nil {
		t.Fatalf("发送 Hello: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("接收 HelloAck: %v", err)
	}
	cancel()
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.ConnectionStatus == "offline"
	}, "断连后节点离线")
}
