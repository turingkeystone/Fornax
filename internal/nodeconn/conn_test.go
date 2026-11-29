package nodeconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// bufconn 内存传输单元测试（不依赖真实节点/TLS；真实 localhost TLS 联调
// 在 internal/nodehub 集成测试，F10 补真实 Agent 应用逻辑联调）。

// fakeServer 为可控的 Controller 侧假服务。
type fakeServer struct {
	nodev1.UnimplementedNodeManagementServer
	mu       sync.Mutex
	gen      int64
	hellos   []*nodev1.Hello
	onStream func(stream nodev1.NodeManagement_StreamServer, hello *nodev1.Hello, gen int64) error
	onMetric func(*nodev1.MetricsReport) (*nodev1.MetricsAck, error)
	// beforeAck 在发送 HelloAck 前调用（测试注入手握窗口时序）。
	beforeAck func(gen int64)
}

func (f *fakeServer) Stream(stream nodev1.NodeManagement_StreamServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := msg.GetHello()
	if hello == nil {
		return errors.New("首消息须为 Hello")
	}
	f.mu.Lock()
	f.gen++
	gen := f.gen
	f.hellos = append(f.hellos, hello)
	f.mu.Unlock()
	if f.beforeAck != nil {
		f.beforeAck(gen)
	}
	if err := stream.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_HelloAck{
		HelloAck: &nodev1.HelloAck{Generation: gen, NeedReconcile: true},
	}}); err != nil {
		return err
	}
	if f.onStream != nil {
		return f.onStream(stream, hello, gen)
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

func (f *fakeServer) ReportMetrics(_ context.Context, report *nodev1.MetricsReport) (*nodev1.MetricsAck, error) {
	if f.onMetric != nil {
		return f.onMetric(report)
	}
	return &nodev1.MetricsAck{SamplesRecorded: 1}, nil
}

func (f *fakeServer) snapshotHellos() []*nodev1.Hello {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.Hello(nil), f.hellos...)
}

// newBufconnConn 建立 bufconn 假服务与连接库（insecure 覆盖 TLS 拨号选项）。
func newBufconnConn(t *testing.T, srv *fakeServer, cfg Config) *Conn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	nodev1.RegisterNodeManagementServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})
	cfg.Addr = "passthrough:///bufconn"
	cfg.ServerName = "bufconn"
	cfg.RootCAs = x509.NewCertPool()
	cfg.ClientCert = &tls.Certificate{}
	cfg.DialOptions = append(cfg.DialOptions,
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	conn, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func runConn(t *testing.T, conn *Conn) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = conn.Run(ctx) }()
	t.Cleanup(cancel)
	return cancel
}

func waitForConn(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", msg)
}

func TestRunHelloGenerationAndHeartbeat(t *testing.T) {
	heartbeats := make(chan *nodev1.Heartbeat, 16)
	srv := &fakeServer{onStream: func(stream nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			if hb := msg.GetHeartbeat(); hb != nil {
				heartbeats <- hb
			}
		}
	}}
	nodeID := uuid.New()
	conn := newBufconnConn(t, srv, Config{
		NodeID:            nodeID,
		AgentVersion:      "test-agent",
		Capabilities:      json.RawMessage(`{"executor":true}`),
		HeartbeatInterval: 30 * time.Millisecond,
		Health: func() HealthState {
			return HealthState{
				AppHealthy: true,
				Components: []*nodev1.ComponentHealth{{Name: "executor", Healthy: true}},
				SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
			}
		},
	})
	runConn(t, conn)

	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "代次分配")
	hellos := srv.snapshotHellos()
	if len(hellos) != 1 || hellos[0].GetNodeId() != nodeID.String() || hellos[0].GetAgentVersion() != "test-agent" {
		t.Fatalf("Hello 内容不符: %v", hellos)
	}
	select {
	case hb := <-heartbeats:
		if !hb.GetAppHealthy() || hb.GetSyncStatus() != nodev1.SyncStatus_SYNC_STATUS_SYNCED || len(hb.GetComponents()) != 1 {
			t.Fatalf("心跳内容不符: %v", hb)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到心跳")
	}
}

func TestSendReceiptRetainedUntilAck(t *testing.T) {
	received := make(chan *nodev1.TaskReceipt, 4)
	var mu sync.Mutex
	var serverStream nodev1.NodeManagement_StreamServer
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		mu.Lock()
		serverStream = s
		mu.Unlock()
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

	jobID := uuid.NewString()
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: jobID, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	select {
	case r := <-received:
		if r.GetGeneration() != 1 {
			t.Fatalf("新回执应以当前代次发送，得到 %d", r.GetGeneration())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("服务端未收到回执")
	}
	// 未确认前保留。
	pending, _ := conn.cfg.Receipts.Pending()
	if len(pending) != 1 {
		t.Fatalf("未确认回执应保留，得到 %d", len(pending))
	}
	// 服务端持久化确认 → 移除。
	mu.Lock()
	s := serverStream
	mu.Unlock()
	if err := s.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
		ReceiptAck: &nodev1.ReceiptAck{JobId: jobID, Generation: 1, ReceiptId: uuid.NewString()},
	}}); err != nil {
		t.Fatalf("发送确认: %v", err)
	}
	waitForConn(t, 3*time.Second, func() bool {
		pending, _ := conn.cfg.Receipts.Pending()
		return len(pending) == 0
	}, "确认后回执移除")
}

func TestRejectedReceiptDiscarded(t *testing.T) {
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		for {
			msg, err := s.Recv()
			if err != nil {
				return err
			}
			if r := msg.GetReceipt(); r != nil {
				if err := s.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
					ReceiptAck: &nodev1.ReceiptAck{
						JobId: r.GetJobId(), Generation: r.GetGeneration(),
						Rejected: true, RejectReason: "stale_generation",
					},
				}}); err != nil {
					return err
				}
			}
		}
	}}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "连接建立")

	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: uuid.NewString(), Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING,
	}); err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	waitForConn(t, 3*time.Second, func() bool {
		pending, _ := conn.cfg.Receipts.Pending()
		return len(pending) == 0
	}, "拒绝后回执丢弃")
}

func TestReconnectResendsUnackedReceipt(t *testing.T) {
	secondHello := make(chan *nodev1.Hello, 1)
	resent := make(chan *nodev1.TaskReceipt, 1)
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, hello *nodev1.Hello, gen int64) error {
		if gen == 1 {
			// 首连接：收到回执但不确认，随后关断（模拟断线）。
			for {
				msg, err := s.Recv()
				if err != nil {
					return err
				}
				if msg.GetReceipt() != nil {
					return errors.New("模拟断线")
				}
			}
		}
		secondHello <- hello
		for {
			msg, err := s.Recv()
			if err != nil {
				return err
			}
			if r := msg.GetReceipt(); r != nil {
				resent <- r
				if err := s.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
					ReceiptAck: &nodev1.ReceiptAck{JobId: r.GetJobId(), Generation: r.GetGeneration(), ReceiptId: uuid.NewString()},
				}}); err != nil {
					return err
				}
			}
		}
	}}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	runConn(t, conn)
	waitForConn(t, 3*time.Second, func() bool { return conn.Generation() == 1 }, "首次连接")

	jobID := uuid.NewString()
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: jobID, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatalf("SendReceipt: %v", err)
	}
	// 退避重连（首次 1s）→ Hello 声明未确认回执 → 重发保留原代次 → 确认清空。
	waitForConn(t, 8*time.Second, func() bool { return conn.Generation() == 2 }, "重连代次递增")
	select {
	case hello := <-secondHello:
		if len(hello.GetPendingReceipts()) != 1 || hello.GetPendingReceipts()[0].GetJobId() != jobID ||
			hello.GetPendingReceipts()[0].GetGeneration() != 1 {
			t.Fatalf("重连 Hello 应声明未确认回执（原代次 1）: %v", hello)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到重连 Hello")
	}
	select {
	case r := <-resent:
		if r.GetGeneration() != 1 || r.GetJobId() != jobID {
			t.Fatalf("重发应保留原代次: %v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到重发回执")
	}
	waitForConn(t, 3*time.Second, func() bool {
		pending, _ := conn.cfg.Receipts.Pending()
		return len(pending) == 0
	}, "确认后清空")
}

func TestControllerMessageHandlers(t *testing.T) {
	dispatches := make(chan *nodev1.TaskDispatch, 1)
	applies := make(chan *nodev1.SSHApply, 1)
	reconciles := make(chan *nodev1.ReconcileRequest, 1)
	cancels := make(chan *nodev1.TaskCancel, 1)
	srv := &fakeServer{onStream: func(s nodev1.NodeManagement_StreamServer, _ *nodev1.Hello, _ int64) error {
		for _, msg := range []*nodev1.ControllerMessage{
			{Body: &nodev1.ControllerMessage_TaskDispatch{TaskDispatch: &nodev1.TaskDispatch{JobId: "j1", Kind: "instance_power"}}},
			{Body: &nodev1.ControllerMessage_SshApply{SshApply: &nodev1.SSHApply{Version: 3}}},
			{Body: &nodev1.ControllerMessage_ReconcileRequest{ReconcileRequest: &nodev1.ReconcileRequest{Reason: "周期"}}},
			{Body: &nodev1.ControllerMessage_TaskCancel{TaskCancel: &nodev1.TaskCancel{JobId: "j1"}}},
		} {
			if err := s.Send(msg); err != nil {
				return err
			}
		}
		<-s.Context().Done()
		return s.Context().Err()
	}}
	conn := newBufconnConn(t, srv, Config{
		NodeID:            uuid.New(),
		HeartbeatInterval: time.Hour,
		Handlers: Handlers{
			OnTaskDispatch:     func(_ context.Context, d *nodev1.TaskDispatch) { dispatches <- d },
			OnSSHApply:         func(_ context.Context, a *nodev1.SSHApply) { applies <- a },
			OnReconcileRequest: func(_ context.Context, r *nodev1.ReconcileRequest) { reconciles <- r },
			OnTaskCancel:       func(_ context.Context, c *nodev1.TaskCancel) { cancels <- c },
		},
	})
	runConn(t, conn)
	select {
	case d := <-dispatches:
		if d.GetJobId() != "j1" || d.GetKind() != "instance_power" {
			t.Fatalf("分发不符: %v", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到分发")
	}
	select {
	case a := <-applies:
		if a.GetVersion() != 3 {
			t.Fatalf("SSH 快照不符: %v", a)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到 SSH 快照")
	}
	select {
	case r := <-reconciles:
		if r.GetReason() != "周期" {
			t.Fatalf("对账请求不符: %v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到对账请求")
	}
	select {
	case c := <-cancels:
		if c.GetJobId() != "j1" {
			t.Fatalf("取消不符: %v", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到取消")
	}
}

func TestReportMetricsUnary(t *testing.T) {
	srv := &fakeServer{onMetric: func(report *nodev1.MetricsReport) (*nodev1.MetricsAck, error) {
		if report.GetNodeId() == "" {
			return nil, errors.New("缺少节点标识")
		}
		return &nodev1.MetricsAck{SamplesRecorded: 3}, nil
	}}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	// 指标 unary 独立于管理流：不运行 Run 也可上报。
	ack, err := conn.ReportMetrics(context.Background(), &nodev1.MetricsReport{NodeId: uuid.NewString()})
	if err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	if ack.GetSamplesRecorded() != 3 {
		t.Fatalf("采样数不符: %v", ack)
	}
}

func TestSendReceiptWithoutStream(t *testing.T) {
	srv := &fakeServer{}
	conn := newBufconnConn(t, srv, Config{NodeID: uuid.New(), HeartbeatInterval: time.Hour})
	// 未连接且代次为 0：无法填充代次，返回错误。
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: uuid.NewString(), Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING,
	}); !errors.Is(err, errNoStream) {
		t.Fatalf("无连接且无代次应 errNoStream，得到 %v", err)
	}
	// 显式代次（离线期间执行完成）：仅保留，等待重连重发。
	if err := conn.SendReceipt(context.Background(), &nodev1.TaskReceipt{
		JobId: uuid.NewString(), Generation: 5, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}); err != nil {
		t.Fatalf("离线保留回执: %v", err)
	}
	pending, _ := conn.cfg.Receipts.Pending()
	if len(pending) != 1 {
		t.Fatalf("离线回执应保留，得到 %d", len(pending))
	}
}
