package nodemgr

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

const dispatchTestToken = "dispatch-test-token"

// dispatchEndpoint 启动内部 dispatch 端点 httptest 服务（真实 DispatchServer + hub）。
func (f *fixture) dispatchEndpoint(t *testing.T) *httptest.Server {
	t.Helper()
	ds, err := NewDispatchServer(f.hub, f.st, dispatchTestToken)
	if err != nil {
		t.Fatalf("NewDispatchServer: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST "+DispatchPath, ds)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) dispatchClient(url, token string) *DispatchClient {
	return &DispatchClient{BaseURL: url, Token: token, WorkerID: "w"}
}

// 全链：领取 → DispatchClient → 内部端点 → hub 流下发 → 接收回执 → dispatched。
func TestDispatchFullChain(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)

	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)

	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + uuid.NewString()})
	claimed, err := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v", err)
	}
	receipt, err := dc.Send(context.Background(), claimed[0])
	if err != nil {
		t.Fatalf("DispatchClient.Send: %v", err)
	}
	if receipt.ConnectionGeneration != gen {
		t.Fatalf("接收回执代次应为 %d，得到 %d", gen, receipt.ConnectionGeneration)
	}
	msg := recvMessage(t, stream, 3*time.Second)
	td := msg.GetTaskDispatch()
	if td == nil || td.GetJobId() != job.ID.String() {
		t.Fatalf("节点应收到 TaskDispatch，得到 %v", msg)
	}
	if err := f.st.MarkJobDispatched(context.Background(), job.ID, "w"); err != nil {
		t.Fatal(err)
	}
	j, _ := f.st.GetJob(context.Background(), job.ID)
	if j.Status != store.JobDispatched {
		t.Fatalf("任务应 dispatched: %s", j.Status)
	}
}

// 共享密钥缺失/不符 → 401（客户端视为提交情况不明）。
func TestDispatchAuth(t *testing.T) {
	f := newFixture(t)
	nodeID := f.mustNode(t)
	ep := f.dispatchEndpoint(t)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, nil)
	if _, err := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	// 错误密钥。
	bad := f.dispatchClient(ep.URL, "wrong-token")
	_, err := bad.Send(context.Background(), job)
	if err == nil || errors.Is(err, jobs.ErrNotSubmitted) || errors.Is(err, jobs.ErrDispatchDeferred) {
		t.Fatalf("错误密钥应为提交情况不明错误，得到 %v", err)
	}
	// 服务端直接核验：缺失 Authorization → 401。
	ds, _ := NewDispatchServer(f.hub, f.st, dispatchTestToken)
	req := httptest.NewRequest(http.MethodPost, DispatchPath, nil)
	rec := httptest.NewRecorder()
	ds.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("缺失密钥应 401，得到 %d", rec.Code)
	}
}

// 任务非本 Worker 领取（未领取）→ invalid_state → ErrDispatchDeferred（退回）。
func TestDispatchInvalidState(t *testing.T) {
	f := newFixture(t)
	nodeID := f.mustNode(t)
	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, nil) // queued，未领取
	_, err := dc.Send(context.Background(), job)
	if !errors.Is(err, jobs.ErrDispatchDeferred) {
		t.Fatalf("非领取态应 ErrDispatchDeferred，得到 %v", err)
	}
}

// 无管理连接 → not_submitted → ErrNotSubmitted（确定未提交，取消）。
func TestDispatchNoConnection(t *testing.T) {
	f := newFixture(t)
	nodeID := f.mustNode(t) // 无流
	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	f.enqueueJob(t, nodeID, jobs.KindInstancePower, nil)
	claimed, err := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v", err)
	}
	_, err = dc.Send(context.Background(), claimed[0])
	if !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("无连接应 ErrNotSubmitted，得到 %v", err)
	}
}

// 请求上下文取消（网络/超时）→ 提交情况不明（非哨兵错误）。
func TestDispatchContextCancelled(t *testing.T) {
	f := newFixture(t)
	nodeID := f.mustNode(t)
	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, nil)
	if _, err := f.st.ClaimJobs(context.Background(), "w", 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := dc.Send(ctx, job)
	if err == nil || errors.Is(err, jobs.ErrNotSubmitted) || errors.Is(err, jobs.ErrDispatchDeferred) {
		t.Fatalf("上下文取消应为提交情况不明错误，得到 %v", err)
	}
}
