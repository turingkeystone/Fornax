package nodehub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/store"
)

// 本文件为 F08 复查 R3/R4/R5 的验证测试（embedded-postgres 真实进程 +
// localhost TLS；R5 拥塞机制以阻塞流假件与内置 HTTP/2 写截止机制测试覆盖，
// 真实网络拥塞复现待目标环境）。

// TestInvalidPendingReceiptsNoOnlineResidue 验证 R3：Hello 声明非法时不得
// 残留 online/空耗代次（校验须先于代次分配，失败经 connecting 回退 offline）。
func TestInvalidPendingReceiptsNoOnlineResidue(t *testing.T) {
	for _, tc := range []struct {
		name string
		pr   *nodev1.PendingReceipt
	}{
		{"job_id 非法", &nodev1.PendingReceipt{JobId: "not-a-uuid", Generation: 1}},
		{"代次非法", &nodev1.PendingReceipt{JobId: uuid.NewString(), Generation: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Hello{Hello: &nodev1.Hello{
				NodeId:          nodeID.String(),
				PendingReceipts: []*nodev1.PendingReceipt{tc.pr},
			}}}); err != nil {
				t.Fatalf("发送 Hello: %v", err)
			}
			if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("声明非法应 InvalidArgument，得到 %v", err)
			}
			var connStatus string
			var gen int64
			if err := f.st.Pool().QueryRow(ctx,
				`SELECT connection_status, connection_generation FROM nodes WHERE id = $1`, nodeID).Scan(&connStatus, &gen); err != nil {
				t.Fatalf("查询节点状态: %v", err)
			}
			if connStatus != "offline" || gen != 0 {
				t.Fatalf("R3: 声明校验失败残留 %s/代次 %d（应 offline/0，无断连落库）", connStatus, gen)
			}
		})
	}
}

// TestFinalReceiptClaimedRetriedUntilDispatched 验证 R4：claimed 态（分发写入
// 成功、Worker 尚未置 dispatched）到达的最终回执须短暂重试确认，不得无持久化
// 重确认导致结果丢失。
func TestFinalReceiptClaimedRetriedUntilDispatched(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)
	job := f.enqueueJob(t, nodeID, nil)
	ctx := context.Background()
	claimed, err := f.st.ClaimJobs(ctx, "w-r4", 1, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].ID != job.ID {
		t.Fatalf("领取任务: %v (n=%d)", err, len(claimed))
	}
	// 任务仍 claimed：节点快速执行完成并发回最终回执。
	result := json.RawMessage(`{"ok":true}`)
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result: result, Submitted: true,
	}}}); err != nil {
		t.Fatalf("发送最终回执: %v", err)
	}
	// 模拟 F05 Worker：Send 返回后才置 dispatched（跨进程分发窗口）。
	markDone := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		markDone <- f.st.MarkJobDispatched(ctx, job.ID, "w-r4")
	}()
	msg := recvMessage(t, stream, 5*time.Second)
	ack := msg.GetReceiptAck()
	if ack == nil || ack.GetRejected() || ack.GetReceiptId() == "" {
		t.Fatalf("R4: claimed 态最终回执应重试确认并携带 receipt_id，得到 %v", msg)
	}
	if err := <-markDone; err != nil {
		t.Fatalf("置 dispatched: %v", err)
	}
	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("查询任务: %v", err)
	}
	var resultMap map[string]any
	if j.Status != store.JobSucceeded || json.Unmarshal(j.Result, &resultMap) != nil || resultMap["ok"] != true {
		t.Fatalf("任务应 succeeded 且结果落库，得到 %s/%s", j.Status, j.Result)
	}
}

// TestFinalReceiptClaimedExhaustionKeepsEvidence 验证 R4 兜底：重试窗口耗尽
// （任务仍处分发前瞬态）不得发无回执行的持久化确认；留证并关断流，节点保留
// 回执重连重发。
func TestFinalReceiptClaimedExhaustionKeepsEvidence(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)
	job := f.enqueueJob(t, nodeID, nil)
	ctx := context.Background()
	if _, err := f.st.ClaimJobs(ctx, "w-r4x", 1, time.Minute); err != nil {
		t.Fatalf("领取任务: %v", err)
	}
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result: json.RawMessage(`{"ok":true}`), Submitted: true,
	}}}); err != nil {
		t.Fatalf("发送最终回执: %v", err)
	}
	// 任务保持 claimed：不得收到确认；流应关断（Internal），证据留库。
	done := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				done <- err
				return
			}
			if ack := msg.GetReceiptAck(); ack != nil {
				done <- errors.New("收到持久化确认: " + ack.String())
				return
			}
		}
	}()
	select {
	case err := <-done:
		if status.Code(err) != codes.Internal {
			t.Fatalf("R4: 重试耗尽应关断流（Internal）而非确认，得到 %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("R4: 重试耗尽后流未关断")
	}
	receipts, err := f.st.ListJobReceipts(ctx, job.ID)
	if err != nil || len(receipts) == 0 {
		t.Fatalf("R4: 重试耗尽应留回执证据: %v (n=%d)", err, len(receipts))
	}
}

// stallStream 为 Send 永久阻塞的假管理流（模拟慢读对端流控钉住写）。
type stallStream struct {
	nodev1.NodeManagement_StreamServer
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *stallStream) Send(*nodev1.ControllerMessage) error {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return errors.New("写已释放")
}

func (s *stallStream) Context() context.Context { return context.Background() }

// TestSendCtxTimeoutTearsDownConnection 验证 R5：sendCtx 超时不得把写协程
// 钉在拥塞流上——须关断连接（取消连接上下文并触发写截止重置）。
func TestSendCtxTimeoutTearsDownConnection(t *testing.T) {
	ss := &stallStream{started: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &nodeConn{stream: ss, ctx: ctx, cancel: cancel}
	tctx, tcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer tcancel()
	if err := c.sendCtx(tctx, &nodev1.ControllerMessage{}); err == nil {
		t.Fatal("阻塞写应超时返回错误")
	}
	<-ss.started
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if ctx.Err() == nil {
		t.Fatal("R5: sendCtx 超时未关断连接，写协程被慢读对端钉住")
	}
	close(ss.release)
}

// TestSendCtxTimeoutInvokesWriteKill 验证 R5：sendCtx 超时触发写截止重置
// 回调，且释放阻塞后在途写协程退出（计数归零，无协程/缓冲累积）。
func TestSendCtxTimeoutInvokesWriteKill(t *testing.T) {
	ss := &stallStream{started: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &nodeConn{stream: ss, ctx: ctx, cancel: cancel}
	var killed atomic.Int32
	c.killWrite = func() { killed.Add(1) }
	tctx, tcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer tcancel()
	if err := c.sendCtx(tctx, &nodev1.ControllerMessage{}); err == nil {
		t.Fatal("阻塞写应超时返回错误")
	}
	<-ss.started
	if killed.Load() == 0 {
		t.Fatal("R5: sendCtx 超时未触发写截止重置（钉住的写无法解除）")
	}
	close(ss.release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.pendingWrites.Load() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if n := c.pendingWrites.Load(); n != 0 {
		t.Fatalf("R5: 释放阻塞后在途写协程未退出（计数 %d）", n)
	}
}

// TestWriteDeadlineResetUnblocksStuckWrite 验证 R5 修复机制（GOROOT 内置
// HTTP/2 官方行为）：对端不读响应体（流控耗尽）钉住处理器写时，
// SetWriteDeadline(过去时刻) 立即重置流（RST_STREAM），解除写阻塞。
func TestWriteDeadlineResetUnblocksStuckWrite(t *testing.T) {
	var mu sync.Mutex
	var rc *http.ResponseController
	writeErr := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ctrl := http.NewResponseController(w)
		mu.Lock()
		rc = ctrl
		mu.Unlock()
		_ = ctrl.SetWriteDeadline(time.Time{})
		buf := make([]byte, 64<<10)
		for i := 0; i < 256; i++ { // 16MiB，远超客户端缺省流窗口（4MiB）
			if _, err := w.Write(buf); err != nil {
				writeErr <- err
				return
			}
			_ = ctrl.Flush()
		}
		writeErr <- nil
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	client := srv.Client()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("测试客户端传输类型不符")
	}
	tr.TLSClientConfig.NextProtos = []string{"h2"}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("请求: %v", err)
	}
	defer resp.Body.Close()
	// 不读响应体：等待处理器写被流控钉住。
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	ctrl := rc
	mu.Unlock()
	if ctrl == nil {
		t.Fatal("处理器未启动")
	}
	select {
	case err := <-writeErr:
		t.Fatalf("写未被流控钉住（提前结束: %v），无法验证重置机制", err)
	default:
	}
	_ = ctrl.SetWriteDeadline(time.Now().Add(-time.Second))
	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("写截止重置后写应失败返回")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("R5 机制: 写截止重置未解除钉住的写")
	}
}
