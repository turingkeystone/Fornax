package nodemgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 本文件为 F09 复查 M6 补齐的 dispatch 错误映射测试：服务端 502
// dispatch_unknown（写入失败/提交不明）与 500 pre_dispatch（分发前基础设施
// 错误）及其客户端语义映射（规格 §7.1）。

func newDispatchRequest(t *testing.T, jobID uuid.UUID, workerID string) *http.Request {
	t.Helper()
	body := fmt.Sprintf(`{"job_id":%q,"worker_id":%q}`, jobID.String(), workerID)
	req := httptest.NewRequest(http.MethodPost, DispatchPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+dispatchTestToken)
	return req
}

// TestDispatchWriteFailureMapsUnknown 下发写入失败（超流发送上限，确定非
// 哨兵错误）→ 服务端 502 dispatch_unknown；客户端视为提交情况不明（非哨兵，
// Worker 转待核对保留锁）。
func TestDispatchWriteFailureMapsUnknown(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	openStream(t, client, nodeID, nil)

	// 超大参数（>8MiB 流发送上限）→ stream.Send 立即失败（非拥塞、非哨兵）。
	pad := strings.Repeat("x", 9<<20)
	job, _, err := f.st.EnqueueJob(ctx, store.EnqueueJobParams{
		Kind:         jobs.KindInstancePower,
		NodeID:       &nodeID,
		TargetKind:   "instance",
		Params:       json.RawMessage(`{"action":"start","pad":"` + pad + `"}`),
		ResourceKeys: []string{"instance:" + uuid.NewString()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.ClaimJobs(ctx, "w", 1, time.Minute); err != nil {
		t.Fatal(err)
	}

	// 客户端映射：非哨兵错误（提交情况不明 → Worker 待核对保留锁），错误
	// 携带服务端 502/dispatch_unknown 口径。注意：grpc 流发送错误会写状态
	// 终结流（grpc stream.go SendMsg defer），本调用后连接关断，服务端直接
	// 核验须用新流。
	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	_, err = dc.Send(ctx, job)
	if err == nil || errors.Is(err, jobs.ErrNotSubmitted) || errors.Is(err, jobs.ErrDispatchDeferred) {
		t.Fatalf("dispatch_unknown 客户端应为提交情况不明错误，得到 %v", err)
	}
	if !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "dispatch_unknown") {
		t.Fatalf("客户端错误应携带 502/dispatch_unknown 口径，得到 %v", err)
	}
	// 任务状态未被服务端改写（仍 claimed，由 Worker 按不明处置）。
	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobClaimed {
		t.Fatalf("服务端不应改写任务状态，得到 %s", j.Status)
	}

	// 服务端直接核验 502 映射（新流 + 新任务）。
	openStream(t, client, nodeID, nil)
	job2, _, err := f.st.EnqueueJob(ctx, store.EnqueueJobParams{
		Kind:         jobs.KindInstancePower,
		NodeID:       &nodeID,
		TargetKind:   "instance",
		Params:       json.RawMessage(`{"action":"start","pad":"` + pad + `"}`),
		ResourceKeys: []string{"instance:" + uuid.NewString()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.ClaimJobs(ctx, "w", 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	ds, err := NewDispatchServer(f.hub, f.st, dispatchTestToken)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ds.ServeHTTP(rec, newDispatchRequest(t, job2.ID, "w"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("写入失败应 502 dispatch_unknown，得到 %d（%s）", rec.Code, rec.Body.String())
	}
	var parsed struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil || parsed.Error.Code != "dispatch_unknown" {
		t.Fatalf("502 响应 code 应为 dispatch_unknown: %s", rec.Body.String())
	}
}

// TestDispatchPreDispatchErrorMapsNotSubmitted 分发前读库基础设施错误 →
// 服务端 500 pre_dispatch（确定未下发）；客户端映射 ErrNotSubmitted（取消）。
func TestDispatchPreDispatchErrorMapsNotSubmitted(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	job := f.enqueueJob(t, nodeID, jobs.KindInstancePower, nil)
	if _, err := f.st.ClaimJobs(ctx, "w", 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	// 独立 Store 关闭连接池 → GetJob 基础设施错误（非 ErrNotFound）。
	st2 := newTestStore(t)
	st2.Close()
	ds, err := NewDispatchServer(f.hub, st2, dispatchTestToken)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ds.ServeHTTP(rec, newDispatchRequest(t, job.ID, "w"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("分发前读库错误应 500 pre_dispatch，得到 %d（%s）", rec.Code, rec.Body.String())
	}
	var parsed struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil || parsed.Error.Code != "pre_dispatch" {
		t.Fatalf("500 响应 code 应为 pre_dispatch: %s", rec.Body.String())
	}

	// 客户端映射：pre_dispatch → ErrNotSubmitted（确定未提交，取消）。
	mux := http.NewServeMux()
	mux.Handle("POST "+DispatchPath, ds)
	ep := httptest.NewServer(mux)
	t.Cleanup(ep.Close)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	_, err = dc.Send(ctx, job)
	if !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("pre_dispatch 客户端应 ErrNotSubmitted，得到 %v", err)
	}
}
