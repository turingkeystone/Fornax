package nodeconn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// F10 复查 B2 联动验证：新产生回执（非重发）经 SendReceipt 入库/发送时须以
// 当前会话代次 stamp——携带过期代次且未经 Hello 声明的新回执会被对端按
// stale_generation 拒绝丢弃（F08 §5 规则 3），执行结果永久丢失。
// 重发路径（runOnce 经 sendTo）保留原代次不变（Hello 声明一次性接受）。

func TestB2SendReceiptRestampsCurrentGeneration(t *testing.T) {
	received := make(chan *nodev1.TaskReceipt, 4)
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		for {
			msg, err := s.Recv()
			if err != nil {
				return err
			}
			if r := msg.GetReceipt(); r != nil {
				received <- r
			}
		}
	}}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "连接建立")

	// 分发代次 99 已过期（当前会话代次 1）：重连后完成的新回执。
	jobID := uuid.NewString()
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: jobID, Generation: 99, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	select {
	case r := <-received:
		if r.GetGeneration() != 1 {
			t.Fatalf("B2: 新回执应以当前会话代次发送（过期代次未声明会被拒绝丢弃），得到 %d", r.GetGeneration())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("服务端未收到回执")
	}
	// 入库代次与发送一致（确认按 job_id+代次粒度）。
	pending, _ := conn.cfg.Receipts.Pending()
	if len(pending) != 1 || pending[0].GetGeneration() != 1 {
		t.Fatalf("入库回执代次应为当前代次: %v", pending)
	}
}

// --- M8 代次事件通知与代次绑定发送 ---

func TestM8OnGenerationCallback(t *testing.T) {
	gens := make(chan int64, 4)
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, gen int64) error {
		if gen == 1 {
			return errors.New("模拟断线")
		}
		<-s.Context().Done()
		return s.Context().Err()
	}}
	conn := newBufconnConn(t, srv, Config{
		NodeID: uuid.New(), HeartbeatInterval: time.Hour,
		OnGeneration: func(g int64) { gens <- g },
	})
	runConn(t, conn)
	// 代次生效即通知（先于重发/接收循环），重连再次通知。
	for _, want := range []int64{1, 2} {
		select {
		case g := <-gens:
			if g != want {
				t.Fatalf("代次事件顺序不符: 期望 %d 得到 %d", want, g)
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("未收到代次 %d 事件", want)
		}
	}
}

func TestM8SendAtGeneration(t *testing.T) {
	srv := &fakeServer{}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "连接建立")
	msg := &nodev1.AgentMessage{Body: &nodev1.AgentMessage_ReconcileReport{
		ReconcileReport: &nodev1.ReconcileReport{SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED},
	}}
	if err := conn.SendAtGeneration(context.Background(), 1, msg); err != nil {
		t.Fatalf("绑定当前代次发送应成功: %v", err)
	}
	if err := conn.SendAtGeneration(context.Background(), 99, msg); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("代次不符应 errStaleGeneration（丢弃过期工作）: %v", err)
	}
	// 无会话：亦不得发出。
	conn2 := newBufconnConn(t, &fakeServer{}, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	if err := conn2.SendAtGeneration(context.Background(), 1, msg); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("无会话应 errStaleGeneration: %v", err)
	}
}
