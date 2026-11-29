package nodeconn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// Send 无管理流时返回 errNoStream（F10 对账/SSH 状态发送前置）。
func TestSendWithoutStream(t *testing.T) {
	srv := &fakeServer{}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	err := conn.Send(context.Background(), &nodev1.AgentMessage{
		Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{}},
	})
	if !errors.Is(err, errNoStream) {
		t.Fatalf("无管理流 Send 应 errNoStream，得到 %v", err)
	}
}

// Send 经当前管理流交付任意 AgentMessage（ReconcileReport）。
func TestSendDeliversReconcileReport(t *testing.T) {
	reports := make(chan *nodev1.ReconcileReport, 1)
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		for {
			msg, err := s.Recv()
			if err != nil {
				return err
			}
			if r := msg.GetReconcileReport(); r != nil {
				reports <- r
			}
		}
	}}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "连接建立")
	if err := conn.Send(context.Background(), &nodev1.AgentMessage{
		Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{
			SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
		}},
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case r := <-reports:
		if r.GetSyncStatus() != nodev1.SyncStatus_SYNC_STATUS_SYNCED {
			t.Fatalf("报告内容不符: %v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("服务端未收到 Send 交付的报告")
	}
}
