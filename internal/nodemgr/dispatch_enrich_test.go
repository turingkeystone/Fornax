package nodemgr

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// F12-fix 跨进程分发富化：Worker（DispatchClient）→ 内部 dispatch 端点 →
// nodehub 流下发，TaskDispatch.Params 为节点执行参数；富化失败映射
// not_submitted → ErrNotSubmitted（确定未提交，任务取消）。

func TestDispatchEnrichmentCrossProcess(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)

	user := f.mustUser(t)
	proj := f.mustProject(t, nodeID, user)
	var incusName string
	if err := f.st.Pool().QueryRow(ctx, `SELECT incus_name FROM projects WHERE id = $1`, proj).Scan(&incusName); err != nil {
		t.Fatalf("读取 Project 名: %v", err)
	}
	inst := f.mustInstance(t, proj, nodeID, "running")

	job, _, err := f.st.EnqueueJob(ctx, store.EnqueueJobParams{
		Kind: jobs.KindInstancePower, NodeID: &nodeID, TargetKind: "instance",
		TargetID: &inst, Params: json.RawMessage(`{"action":"stop"}`),
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	claimed, err := f.st.ClaimJobs(ctx, "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v n=%d", err, len(claimed))
	}

	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	if _, err := dc.Send(ctx, claimed[0]); err != nil {
		t.Fatalf("DispatchClient.Send: %v", err)
	}
	td := recvMessage(t, stream, 3*time.Second).GetTaskDispatch()
	if td == nil || td.GetJobId() != job.ID.String() {
		t.Fatalf("节点应收到 TaskDispatch: %v", td)
	}
	var p struct {
		InstanceID string `json:"instance_id"`
		Project    string `json:"project"`
		Name       string `json:"name"`
		Action     string `json:"action"`
	}
	if err := json.Unmarshal(td.GetParams(), &p); err != nil {
		t.Fatalf("下发参数应为节点执行参数: %v（%s）", err, td.GetParams())
	}
	if p.InstanceID != inst.String() || p.Project != incusName || p.Action != "stop" || p.Name == "" {
		t.Fatalf("跨进程富化字段不符: %+v", p)
	}
}

func TestDispatchEnrichmentFailureNotSubmitted(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	openStream(t, client, nodeID, nil)

	user := f.mustUser(t)
	proj := f.mustProject(t, nodeID, user)
	pool := f.mustPool(t, nodeID)
	fp := strings.Repeat("cd", 32)
	cfg, _ := json.Marshal(map[string]any{
		"image":     map[string]any{"source_id": uuid.NewString(), "fingerprint": fp, "architecture": "x86_64"},
		"root_disk": map[string]any{"pool_id": pool, "size_bytes": 10737418240},
	})
	var inst uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, $4::jsonb, 'pending') RETURNING id`,
		proj, nodeID, "inst-"+uuid.NewString()[:8], cfg).Scan(&inst); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	if _, err := f.st.Pool().Exec(ctx, `
		INSERT INTO linux_accounts (node_id, user_id, username, uid, gid)
		VALUES ($1, $2, 'alice', 10000, 10000)`, nodeID, user); err != nil {
		t.Fatalf("创建账户映射: %v", err)
	}
	// 节点 SSH Client 公钥未登记 → 富化 fail-closed。

	job, _, err := f.st.EnqueueJob(ctx, store.EnqueueJobParams{
		Kind: jobs.KindInstanceCreate, NodeID: &nodeID, TargetKind: "instance",
		TargetID: &inst, Params: json.RawMessage(`{"root_disk":{"size_bytes":10737418240}}`),
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	claimed, err := f.st.ClaimJobs(ctx, "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v n=%d", err, len(claimed))
	}
	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	_, err = dc.Send(ctx, claimed[0])
	if !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("富化失败应映射 ErrNotSubmitted（确定未提交），得到 %v", err)
	}
	// Worker 处置：取消（释放锁；创建登记撤销由 F05 cancelApply 执行）。
	status, err := f.st.CancelOrVerifyJob(ctx, job.ID, false, "富化失败: 节点 SSH 公钥未登记")
	if err != nil || status != store.JobCancelled {
		t.Fatalf("未提交任务应取消: %s %v", status, err)
	}
}
