package nodehub

import (
	"context"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/enroll"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// TestServerCloseDeliversPromptStatus 回归验证：服务端关断管理流时，
// gRPC 状态须及时交付客户端（ServeHTTP 传输经中止回调结束请求体读取），
// 客户端不得阻塞至自身截止；关断后重建立即分配新代次。
func TestServerCloseDeliversPromptStatus(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, leaf := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	stream, _ := openStream(t, client, nodeID, nil)
	start := time.Now()
	f.events.Notify(enroll.Event{Kind: enroll.EventCertRevoked, NodeID: nodeID, SerialNumber: leaf.SerialNumber.String()})
	if _, err := stream.Recv(); err == nil {
		t.Fatal("关断后应收到错误")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("关断状态交付耗时 %v，应及时（<3s）", elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream2, err := client.Stream(ctx)
	if err != nil {
		t.Fatalf("重开管理流: %v", err)
	}
	if err := stream2.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Hello{Hello: &nodev1.Hello{
		NodeId: nodeID.String(),
	}}}); err != nil {
		t.Fatalf("发送 Hello: %v", err)
	}
	msg, err := stream2.Recv()
	if err != nil {
		t.Fatalf("接收 HelloAck: %v", err)
	}
	if ack := msg.GetHelloAck(); ack == nil || ack.GetGeneration() != 2 {
		t.Fatalf("重连代次应为 2，得到 %v", msg)
	}
}
