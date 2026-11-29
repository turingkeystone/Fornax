package nodeconn

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// 本文件为 F08 复查 B1/R1/R2 的机制级验证测试（bufconn 内存传输，不依赖实机）。

// overlapCodec 以慢序列化放大 SendMsg 窗口，并记录同一时刻并发 Marshal 峰值：
// gRPC 单发送者契约（grpc stream.go：不得在不同 goroutine 对同一流并发 SendMsg）
// 被违反时，两次 SendMsg 的序列化阶段必然重叠（峰值 ≥2）。
type overlapCodec struct {
	delay     time.Duration
	active    atomic.Int32
	maxActive atomic.Int32
}

func (c *overlapCodec) Marshal(v any) ([]byte, error) {
	n := c.active.Add(1)
	for {
		m := c.maxActive.Load()
		if n <= m || c.maxActive.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(c.delay)
	b, err := proto.Marshal(v.(proto.Message))
	c.active.Add(-1)
	return b, err
}

func (c *overlapCodec) Unmarshal(data []byte, v any) error {
	return proto.Unmarshal(data, v.(proto.Message))
}

func (c *overlapCodec) Name() string { return "proto" }

// TestResendLoopSerializesWithSend 验证 B1：重连重发循环与 Send/SendReceipt
// 不得对同一流并发 SendMsg。重发循环进行中持续并发 Send，序列化峰值须恒为 1。
func TestResendLoopSerializesWithSend(t *testing.T) {
	codec := &overlapCodec{delay: 15 * time.Millisecond}
	receipts := make(chan *nodev1.TaskReceipt, 256)
	reports := make(chan *nodev1.ReconcileReport, 256)
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		for {
			msg, err := s.Recv()
			if err != nil {
				return err
			}
			if r := msg.GetReceipt(); r != nil {
				receipts <- r
				_ = s.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
					ReceiptAck: &nodev1.ReceiptAck{JobId: r.GetJobId(), Generation: r.GetGeneration(), ReceiptId: uuid.NewString()},
				}})
			}
			if rr := msg.GetReconcileReport(); rr != nil {
				reports <- rr
			}
		}
	}}
	store := NewMemoryReceiptStore()
	// 预置离线积压回执（重发循环足够长，放大并发窗口）。
	for i := 0; i < 40; i++ {
		if err := store.Add(&nodev1.TaskReceipt{
			JobId: uuid.NewString(), Generation: 7, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		}); err != nil {
			t.Fatal(err)
		}
	}
	conn := newBufconnConn(t, srv, Config{
		NodeID: uuid.New(), HeartbeatInterval: time.Hour, Receipts: store,
		DialOptions: []grpc.DialOption{grpc.WithDefaultCallOptions(grpc.ForceCodec(codec))},
	})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "连接建立")

	// 重发循环进行中并发 Send（F10 对账报告路径）。
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = conn.Send(context.Background(), &nodev1.AgentMessage{
				Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{}},
			})
			time.Sleep(2 * time.Millisecond)
		}
	}()
	// 等待重发与并发 Send 充分交错。
	waitForConn(t, 5*time.Second, func() bool {
		return len(receipts) >= 10 && len(reports) >= 5
	}, "重发与并发 Send 交错")
	close(stop)
	wg.Wait()
	if n := codec.maxActive.Load(); n >= 2 {
		t.Fatalf("B1: 同一管理流出现并发 SendMsg（序列化峰值 %d），违反 gRPC 单发送者契约", n)
	}
}

// TestCongestedSendKeepsConnResponsive 验证 R1：拥塞流（对端不读、流控耗尽）
// 不得拖死代次查询/关闭路径，Send 的 ctx 须能中断等待。
func TestCongestedSendKeepsConnResponsive(t *testing.T) {
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		// HelloAck 后不读取任何消息：流控窗口耗尽后客户端 Send 阻塞。
		<-s.Context().Done()
		return s.Context().Err()
	}}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "连接建立")

	big := make([]byte, 512<<10)
	go func() {
		for i := 0; i < 256; i++ {
			_ = conn.Send(context.Background(), &nodev1.AgentMessage{
				Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{InventorySummary: big}},
			})
		}
	}()

	// 拥塞期间 Generation() 必须保持响应（不得被发送路径持锁阻塞）。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		done := make(chan struct{})
		go func() { conn.Generation(); close(done) }()
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("R1: 拥塞发送持全局锁，Generation() 被阻塞")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 拥塞下带截止的 Send 须按 ctx 及时返回（ctx 参与等待）。
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer probeCancel()
	probeDone := make(chan error, 1)
	go func() {
		probeDone <- conn.Send(probeCtx, &nodev1.AgentMessage{
			Body: &nodev1.AgentMessage_ReconcileReport{ReconcileReport: &nodev1.ReconcileReport{InventorySummary: big}},
		})
	}()
	select {
	case err := <-probeDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("拥塞下带截止 Send 应返回 DeadlineExceeded，得到 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R1: Send 的 ctx 未参与等待，拥塞下无法按截止脱身")
	}
}

// TestHandshakeWindowReceiptDelivered 验证 R2：Hello 快照之后、代次生效之前
// 入库的回执不得长期滞留——当前代次回执补发，原代次回执经重连声明交付。
func TestHandshakeWindowReceiptDelivered(t *testing.T) {
	helloSeen := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	type got struct {
		jobID string
		gen   int64
	}
	received := make(chan got, 16)
	srv := &fakeServer{
		beforeAck: func(gen int64) {
			if gen == 1 {
				once.Do(func() { close(helloSeen) })
				<-release // 扣住 HelloAck，制造握手窗口
			}
		},
		onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
			for {
				msg, err := s.Recv()
				if err != nil {
					return err
				}
				if r := msg.GetReceipt(); r != nil {
					received <- got{jobID: r.GetJobId(), gen: r.GetGeneration()}
					_ = s.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
						ReceiptAck: &nodev1.ReceiptAck{JobId: r.GetJobId(), Generation: r.GetGeneration(), ReceiptId: uuid.NewString()},
					}})
				}
			}
		},
	}
	store := NewMemoryReceiptStore()
	jobA, jobB, jobC := uuid.NewString(), uuid.NewString(), uuid.NewString()
	// A：Hello 快照前入库（正常声明重发路径）。
	if err := store.Add(&nodev1.TaskReceipt{JobId: jobA, Generation: 5, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED}); err != nil {
		t.Fatal(err)
	}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour, Receipts: store})
	runConn(t, conn)
	select {
	case <-helloSeen:
	case <-time.After(3 * time.Second):
		t.Fatal("服务端未收到 Hello")
	}
	// 握手窗口内入库：B 携带原代次 5，C 携带即将生效的代次 1。
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: jobB, Generation: 5, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatalf("窗口内保留回执 B: %v", err)
	}
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: jobC, Generation: 1, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatalf("窗口内保留回执 C: %v", err)
	}
	close(release) // HelloAck 放行 → 代次生效 → 重发。

	seen := map[string]int64{}
	deadline := time.After(10 * time.Second)
	for len(seen) < 3 {
		select {
		case g := <-received:
			seen[g.jobID] = g.gen
		case <-deadline:
			t.Fatalf("R2: 握手窗口内入库回执未交付（已收到 %v，缺 B/C）", seen)
		}
	}
	if seen[jobB] != 5 {
		t.Fatalf("窗口回执 B 应保留原代次 5 交付，得到 %d", seen[jobB])
	}
	// B 经重连 Hello 声明（原代次重发须已声明）。
	hellos := srv.snapshotHellos()
	if len(hellos) < 2 {
		t.Fatalf("应发生重连以声明窗口回执，Hello 数 %d", len(hellos))
	}
	var declared bool
	for _, pr := range hellos[len(hellos)-1].GetPendingReceipts() {
		if pr.GetJobId() == jobB && pr.GetGeneration() == 5 {
			declared = true
		}
	}
	if !declared {
		t.Fatalf("重连 Hello 应声明窗口回执 B（代次 5）: %v", hellos[len(hellos)-1].GetPendingReceipts())
	}
}
