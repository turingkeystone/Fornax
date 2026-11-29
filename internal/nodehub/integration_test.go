package nodehub

import (
	"context"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/enroll"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/nodeconn"
	"github.com/turingkeystone/fornax/internal/store"
)

// nodeconn 连接库经真实 localhost TLS（测试 CA）与 nodehub 联调：
// Hello/HelloAck 代次、心跳、分发→回执→确认→ReceiptAck、回执保留、
// 断线重连代次递增与未确认回执重发、客户端证书热切换。
// 真实 Agent 应用逻辑（Executor/Adapter 调用）联调待 F10。

func TestNodeconnFullChainOverTLS(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)

	dispatches := make(chan *nodev1.TaskDispatch, 4)
	receipts := nodeconn.NewMemoryReceiptStore()
	conn, err := nodeconn.New(nodeconn.Config{
		Addr:              strings.TrimPrefix(srv.URL, "https://"),
		NodeID:            nodeID,
		AgentVersion:      "test-agent",
		Capabilities:      json.RawMessage(`{"executor":true}`),
		RootCAs:           f.ca.CertPool(),
		ServerName:        "localhost",
		ClientCert:        cert,
		HeartbeatInterval: 50 * time.Millisecond,
		Receipts:          receipts,
		BackoffRand:       rand.New(rand.NewSource(1)),
		Handlers: nodeconn.Handlers{
			OnTaskDispatch: func(_ context.Context, d *nodev1.TaskDispatch) { dispatches <- d },
		},
	})
	if err != nil {
		t.Fatalf("nodeconn.New: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = conn.Run(ctx) }()

	waitFor(t, 5*time.Second, func() bool { return conn.Generation() == 1 }, "连接代次分配")

	// 心跳落库（50ms 周期）。
	waitFor(t, 5*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.LastSeenAt != nil && n.ConnectionStatus == "online"
	}, "心跳落库")

	// 分发 → 回执 → 确认 → ReceiptAck → 回执库清空。
	job := f.enqueueJob(t, nodeID, nil)
	f.claimAndDispatch(t, job)
	select {
	case d := <-dispatches:
		if d.GetJobId() != job.ID.String() {
			t.Fatalf("分发任务不符: %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("未收到任务分发")
	}
	err = conn.SendReceipt(ctx, &nodev1.TaskReceipt{
		JobId:     job.ID.String(),
		Status:    nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result:    json.RawMessage(`{"ok":true}`),
		Submitted: true,
	})
	if err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		got, _ := f.st.GetJob(context.Background(), job.ID)
		return got.Status == store.JobSucceeded
	}, "任务最终态")
	waitFor(t, 5*time.Second, func() bool {
		pending, _ := receipts.Pending()
		return len(pending) == 0
	}, "ReceiptAck 后回执库清空")
}

func TestNodeconnReconnectResendsUnackedReceipt(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, leaf := f.nodeCert(t, nodeID)

	receipts := nodeconn.NewMemoryReceiptStore()
	conn, err := nodeconn.New(nodeconn.Config{
		Addr:              strings.TrimPrefix(srv.URL, "https://"),
		NodeID:            nodeID,
		RootCAs:           f.ca.CertPool(),
		ServerName:        "localhost",
		ClientCert:        cert,
		HeartbeatInterval: 50 * time.Millisecond,
		Receipts:          receipts,
		BackoffRand:       rand.New(rand.NewSource(2)),
	})
	if err != nil {
		t.Fatalf("nodeconn.New: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = conn.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool { return conn.Generation() == 1 }, "首次连接")

	// 进度回执落库但任务不终结；随后模拟连接关断（不发送确认前关断）。
	job := f.enqueueJob(t, nodeID, nil)
	f.claimAndDispatch(t, job)
	err = conn.SendReceipt(ctx, &nodev1.TaskReceipt{
		JobId: job.ID.String(), Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true,
	})
	if err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return countTable(t, f.st, "job_receipts", "job_id=$1", job.ID) >= 1
	}, "进度回执落库")
	// 等待进度回执的确认处理完毕（避免其 Remove 覆盖随后注入的回执）。
	waitFor(t, 5*time.Second, func() bool {
		pending, _ := receipts.Pending()
		return len(pending) == 0
	}, "进度回执确认清空")

	// 未确认回执保留：注入一条未确认最终回执（直接入库模拟离线期间执行完成），
	// 关断流触发重连，重连后按 Hello 声明重发并获确认。
	offlineReceipt := &nodev1.TaskReceipt{
		JobId:      job.ID.String(),
		Generation: conn.Generation(),
		Status:     nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result:     json.RawMessage(`{"ok":true}`),
		Submitted:  true,
	}
	if err := receipts.Add(offlineReceipt); err != nil {
		t.Fatalf("保留回执: %v", err)
	}
	f.events.Notify(enroll.Event{Kind: enroll.EventCertRevoked, NodeID: nodeID, SerialNumber: leaf.SerialNumber.String()})

	waitFor(t, 10*time.Second, func() bool { return conn.Generation() == 2 }, "重连代次递增")
	waitFor(t, 10*time.Second, func() bool {
		got, _ := f.st.GetJob(context.Background(), job.ID)
		return got.Status == store.JobSucceeded
	}, "重发回执确认终结任务")
	waitFor(t, 5*time.Second, func() bool {
		pending, _ := receipts.Pending()
		return len(pending) == 0
	}, "确认后回执库清空")
	// 重发保留原执行代次。
	if n := countTable(t, f.st, "job_receipts", "job_id=$1 AND connection_generation=1", job.ID); n < 2 {
		t.Fatalf("重发回执应按原代次 1 落库，得到 %d 行", n)
	}
}

func TestNodeconnCertificateHotSwap(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	oldCert, oldLeaf := f.nodeCert(t, nodeID)
	newCert, _ := f.nodeCert(t, nodeID)

	conn, err := nodeconn.New(nodeconn.Config{
		Addr:              strings.TrimPrefix(srv.URL, "https://"),
		NodeID:            nodeID,
		RootCAs:           f.ca.CertPool(),
		ServerName:        "localhost",
		ClientCert:        oldCert,
		HeartbeatInterval: 50 * time.Millisecond,
		BackoffRand:       rand.New(rand.NewSource(3)),
	})
	if err != nil {
		t.Fatalf("nodeconn.New: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = conn.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool { return conn.Generation() == 1 }, "首次连接")

	// 续期切换：登记新证书 → 热切换 → 撤销旧证书并关断旧流。
	// 重连必须使用新证书（旧证书已撤销，门控拒绝），代次递增。
	conn.SetClientCertificate(newCert)
	if conn.ClientCertificate() != newCert {
		t.Fatal("热切换未生效")
	}
	if err := f.st.RevokeCertificate(context.Background(), oldLeaf.SerialNumber.String(), "续期切换"); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	f.events.Notify(enroll.Event{Kind: enroll.EventCertRevoked, NodeID: nodeID, SerialNumber: oldLeaf.SerialNumber.String()})

	waitFor(t, 10*time.Second, func() bool { return conn.Generation() == 2 }, "新证书重连代次递增")
	waitFor(t, 5*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
		return n.ConnectionStatus == "online" && n.ConnectionGeneration == 2
	}, "新证书连接在线")
}
