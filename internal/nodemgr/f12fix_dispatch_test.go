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

// TestM13DispatchFailureReasonPropagates 跨进程分发链路须保留富化失败
// 具体原因（复查 M13，F12-fix 规格 §6：错误文本指明 node_ssh_material/
// linux_accounts/creation_job_id，错误原因落 jobs.error）。修复前：端点
// not_submitted 固定文本、客户端只解码 code → 裸 ErrNotSubmitted，
// 取消原因不可定位。
func TestM13DispatchFailureReasonPropagates(t *testing.T) {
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
	// 节点 SSH Client 公钥未登记 → 富化 fail-closed（原因须指明 node_ssh_material）。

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
		t.Fatalf("富化失败应映射 ErrNotSubmitted: %v", err)
	}
	if !strings.Contains(err.Error(), "node_ssh_material") {
		t.Fatalf("M13：跨进程分发错误须携带富化失败具体来源（node_ssh_material）: %v", err)
	}
	// Worker 处置口径（worker.go：取消原因="确定未提交: "+err.Error()）→
	// jobs.error 须含具体来源。
	reason := "确定未提交: " + err.Error()
	status, err := f.st.CancelOrVerifyJob(ctx, job.ID, false, reason)
	if err != nil || status != store.JobCancelled {
		t.Fatalf("未提交任务应取消: %s %v", status, err)
	}
	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if j.Error == nil || !strings.Contains(*j.Error, "node_ssh_material") {
		t.Fatalf("M13：jobs.error 须含富化失败具体来源: %v", j.Error)
	}
}
