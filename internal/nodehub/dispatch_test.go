package nodehub

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// --- 分发 → 回执 → 确认 → ReceiptAck 全链 ---

func TestDispatchReceiptConfirmAckChain(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)

	resourceKey := "instance:" + uuid.NewString()
	job := f.enqueueJob(t, nodeID, []string{resourceKey})
	f.claimAndDispatch(t, job)

	// 节点侧收到任务分发（身份/种类/原始参数/期望配置/配置版本）。
	msg := recvMessage(t, stream, 3*time.Second)
	dispatch := msg.GetTaskDispatch()
	if dispatch == nil || dispatch.GetJobId() != job.ID.String() || dispatch.GetKind() != "instance_power" {
		t.Fatalf("任务分发不符: %v", msg)
	}
	var params map[string]any
	if err := json.Unmarshal(dispatch.GetParams(), &params); err != nil || params["action"] != "start" {
		t.Fatalf("原始参数不符: %s", dispatch.GetParams())
	}

	// 最终回执 → 落库 + 任务最终态 + 释放锁 → ReceiptAck。
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId:      job.ID.String(),
		Generation: gen,
		Status:     nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		Result:     json.RawMessage(`{"power":"on"}`),
		Submitted:  true,
		StartedAt:  timestamppb.Now(),
		FinishedAt: timestamppb.Now(),
	}}})
	if err != nil {
		t.Fatalf("发送回执: %v", err)
	}
	ackMsg := recvMessage(t, stream, 3*time.Second)
	ack := ackMsg.GetReceiptAck()
	if ack == nil || ack.GetRejected() || ack.GetReceiptId() == "" || ack.GetGeneration() != gen {
		t.Fatalf("应收到持久化确认: %v", ackMsg)
	}
	if ack.GetPersistedAt() == nil {
		t.Fatal("确认应携带持久化时间")
	}

	ctx := context.Background()
	got, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if got.Status != store.JobSucceeded {
		t.Fatalf("任务应 succeeded，得到 %s", got.Status)
	}
	var result map[string]any
	if err := json.Unmarshal(got.Result, &result); err != nil || result["power"] != "on" {
		t.Fatalf("任务结果不符: %s", got.Result)
	}
	locks, err := f.st.ListJobLocks(ctx, job.ID)
	if err != nil || len(locks) != 1 || locks[0].ReleasedAt == nil {
		t.Fatalf("资源锁应释放: %+v err=%v", locks, err)
	}
	receipts, err := f.st.ListJobReceipts(ctx, job.ID)
	if err != nil || len(receipts) != 1 {
		t.Fatalf("回执应落库 1 行: n=%d err=%v", len(receipts), err)
	}
	if receipts[0].ID.String() != ack.GetReceiptId() || receipts[0].ConnectionGeneration != gen {
		t.Fatalf("确认标识应与落库回执一致: %+v ack=%v", receipts[0], ack)
	}

	// 重复最终回执：幂等重确认（任务已最终态）。
	err = stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
	}}})
	if err != nil {
		t.Fatalf("重复回执: %v", err)
	}
	ackMsg = recvMessage(t, stream, 3*time.Second)
	if ack := ackMsg.GetReceiptAck(); ack == nil || ack.GetRejected() {
		t.Fatalf("重复回执应幂等确认: %v", ackMsg)
	}
}

func TestProgressReceiptKeepsJobThenFinalConfirms(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)
	job := f.enqueueJob(t, nodeID, nil)
	f.claimAndDispatch(t, job)
	_ = recvMessage(t, stream, 3*time.Second) // TaskDispatch

	// 进度回执：仅留证，不改任务状态、不释放锁。
	err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_RUNNING, Submitted: true,
	}}})
	if err != nil {
		t.Fatalf("发送进度回执: %v", err)
	}
	if ack := recvMessage(t, stream, 3*time.Second).GetReceiptAck(); ack == nil || ack.GetRejected() {
		t.Fatal("进度回执应确认")
	}
	got, _ := f.st.GetJob(context.Background(), job.ID)
	if got.Status != store.JobDispatched {
		t.Fatalf("进度回执不应终结任务，得到 %s", got.Status)
	}

	// 失败最终回执 → failed + error 落库。
	err = stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: job.ID.String(), Generation: gen, Status: nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED,
		Error: "incus 拒绝", Submitted: true,
	}}})
	if err != nil {
		t.Fatalf("发送最终回执: %v", err)
	}
	if ack := recvMessage(t, stream, 3*time.Second).GetReceiptAck(); ack == nil || ack.GetRejected() {
		t.Fatal("最终回执应确认")
	}
	got, _ = f.st.GetJob(context.Background(), job.ID)
	if got.Status != store.JobFailed || got.Error == nil || *got.Error != "incus 拒绝" {
		t.Fatalf("任务应 failed 且携带错误: %+v", got)
	}
}

func TestSendWithoutConnectionNotSubmitted(t *testing.T) {
	f := newFixture(t)
	nodeID := f.mustNode(t)
	job := f.enqueueJob(t, nodeID, nil)
	_, err := f.hub.Send(context.Background(), job)
	if !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("无连接应 ErrNotSubmitted，得到 %v", err)
	}
	// 无目标任务同样未提交。
	if _, err := f.hub.Send(context.Background(), &store.Job{ID: uuid.New(), Kind: "instance_power"}); !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("无节点应 ErrNotSubmitted，得到 %v", err)
	}
}

func TestReconcileRequestAndCancelPush(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	ctx := context.Background()
	if err := f.hub.RequestReconcile(ctx, nodeID, "周期对账"); err != nil {
		t.Fatalf("RequestReconcile: %v", err)
	}
	if rr := recvMessage(t, stream, 3*time.Second).GetReconcileRequest(); rr == nil || rr.GetReason() != "周期对账" {
		t.Fatal("应收到对账请求")
	}
	jobID := uuid.New()
	if err := f.hub.CancelTask(ctx, nodeID, jobID, "离线取消"); err != nil {
		t.Fatalf("CancelTask: %v", err)
	}
	if tc := recvMessage(t, stream, 3*time.Second).GetTaskCancel(); tc == nil || tc.GetJobId() != jobID.String() {
		t.Fatal("应收到任务取消")
	}
	if err := f.hub.SendSSHApply(ctx, nodeID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("无快照应 ErrNotFound，得到 %v", err)
	}

	// 无连接：ErrNoConnection。
	other := f.mustNode(t)
	if err := f.hub.RequestReconcile(ctx, other, ""); !errors.Is(err, ErrNoConnection) {
		t.Fatalf("无连接应 ErrNoConnection，得到 %v", err)
	}
	if err := f.hub.CancelTask(ctx, other, jobID, ""); !errors.Is(err, ErrNoConnection) {
		t.Fatalf("无连接应 ErrNoConnection，得到 %v", err)
	}
	if err := f.hub.SendSSHApply(ctx, other); !errors.Is(err, ErrNoConnection) {
		t.Fatalf("无连接应 ErrNoConnection，得到 %v", err)
	}
}

// --- 指标 unary ---

func fullMetricsReport(nodeID uuid.UUID) *nodev1.MetricsReport {
	return &nodev1.MetricsReport{
		NodeId:    nodeID.String(),
		SampledAt: timestamppb.Now(),
		CpuPressure: &nodev1.Pressure{
			Some: &nodev1.PressureStall{Avg10: 1.5, Avg60: 0.8, Avg300: 0.2, TotalUs: 1000},
			Full: &nodev1.PressureStall{},
		},
		MemoryPressure: &nodev1.Pressure{Some: &nodev1.PressureStall{Avg10: 0.1}},
		IoPressure:     &nodev1.Pressure{Some: &nodev1.PressureStall{Avg10: 2.0}, Full: &nodev1.PressureStall{Avg10: 0.5}},
		Memory:         &nodev1.MemoryUsage{TotalBytes: 16 << 30, UsedBytes: 8 << 30, AvailableBytes: 8 << 30},
		Oom:            &nodev1.OOMStats{KillCount: 2, LastEventAt: timestamppb.Now()},
		StoragePools: []*nodev1.StoragePoolUsage{
			{PoolId: uuid.NewString(), Name: "pool1", Driver: "zfs", UsedBytes: 100, TotalBytes: 500},
			{PoolId: uuid.NewString(), Name: "pool2", Driver: "dir", UsedBytes: 10, TotalBytes: 50},
		},
		Gpus: []*nodev1.GPUUsage{
			{GpuId: uuid.NewString(), Index: 0, MemoryUsedBytes: 1 << 30, MemoryTotalBytes: 8 << 30},
		},
	}
}

func TestReportMetricsPersistsSamples(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)

	// 指标通道独立于管理流：不建立 Stream 也可上报。
	ack, err := client.ReportMetrics(context.Background(), fullMetricsReport(nodeID))
	if err != nil {
		t.Fatalf("ReportMetrics: %v", err)
	}
	// 3 压力 + 内存 + OOM + 2 存储池 + 1 GPU = 8 条。
	if ack.GetSamplesRecorded() != 8 {
		t.Fatalf("应写入 8 条采样，得到 %d", ack.GetSamplesRecorded())
	}
	if ack.GetPersistedAt() == nil {
		t.Fatal("应携带持久化时间")
	}
	for _, metricType := range []string{"cpu_pressure", "memory_pressure", "io_pressure", "memory", "oom"} {
		if n := countTable(t, f.st, "metrics_samples", "node_id=$1 AND metric_type=$2", nodeID, metricType); n != 1 {
			t.Fatalf("%s 应 1 行，得到 %d", metricType, n)
		}
	}
	if n := countTable(t, f.st, "metrics_samples", "node_id=$1 AND metric_type='storage_pool'", nodeID); n != 2 {
		t.Fatalf("storage_pool 应 2 行，得到 %d", n)
	}
	if n := countTable(t, f.st, "metrics_samples", "node_id=$1 AND metric_type='gpu'", nodeID); n != 1 {
		t.Fatalf("gpu 应 1 行，得到 %d", n)
	}
	var payload json.RawMessage
	if err := f.st.Pool().QueryRow(context.Background(),
		`SELECT payload FROM metrics_samples WHERE node_id=$1 AND metric_type='memory'`, nodeID).Scan(&payload); err != nil {
		t.Fatalf("读取内存采样: %v", err)
	}
	var mem struct {
		TotalBytes string `json:"totalBytes"`
		UsedBytes  string `json:"usedBytes"`
	}
	if err := json.Unmarshal(payload, &mem); err != nil {
		t.Fatalf("解析内存采样: %v（%s）", err, payload)
	}
	if mem.TotalBytes != "17179869184" || mem.UsedBytes != "8589934592" {
		t.Fatalf("内存采样应区分上限与实际使用: %s", payload)
	}
	n, _ := f.st.NodeDetailByID(context.Background(), nodeID)
	if n.LastObservedAt == nil {
		t.Fatal("指标上报应更新最近观测时间")
	}
}

func TestReportMetricsIdentityGating(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeA := f.mustNode(t)
	nodeB := f.mustNode(t)
	certA, _ := f.nodeCert(t, nodeA)
	client := f.dial(t, srv, certA)

	// 节点标识与证书不符。
	report := fullMetricsReport(nodeB)
	if _, err := client.ReportMetrics(context.Background(), report); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("身份不符应 PermissionDenied，得到 %v", err)
	}
	if n := countTable(t, f.st, "metrics_samples", ""); n != 0 {
		t.Fatalf("拒绝的上报不应落库，得到 %d 行", n)
	}
}
