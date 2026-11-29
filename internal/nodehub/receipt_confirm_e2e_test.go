package nodehub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// F05-review B2 / F15-review B1 端到端集成：真实管理流回执 → 服务层确认 →
// 生命周期/GPU/卷/Host Key/SSH 地址推进。此前最终回执直连 store 层
// （apply=nil），资源推进在生产路径不可达；本测试经 gRPC 管理流发送
// 最终回执，断言中央资源登记同事务推进。

// e2eKeyLine 生成测试 Host 公钥行（合成材料，非密钥）。
func e2eKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// e2eFixture 布置受理前置：用户/Project/授权/池/镜像来源/节点能力与 SSH 材料。
type e2eFixture struct {
	user    uuid.UUID
	project uuid.UUID
	pool    uuid.UUID
	source  uuid.UUID
}

func setupE2E(t *testing.T, f *fixture, nodeID uuid.UUID) e2eFixture {
	t.Helper()
	ctx := context.Background()
	st := f.st
	u, err := st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	var proj uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		nodeID, u.ID, "p-"+uuid.NewString()[:12]).Scan(&proj); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	var pool uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO storage_pools (node_id, name, driver, is_default_root)
		VALUES ($1, $2, 'zfs', true) RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&pool); err != nil {
		t.Fatalf("创建池: %v", err)
	}
	var source uuid.UUID
	if err := st.Pool().QueryRow(ctx, "SELECT id FROM image_sources WHERE name = 'images:'").Scan(&source); err != nil {
		t.Fatalf("读取镜像来源: %v", err)
	}
	admin, err := st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "admin-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	for _, perm := range []store.Permission{store.PermissionInstanceCreate, store.PermissionVolumeManage} {
		if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
			UserID: u.ID, Scope: store.ScopeProject, TargetID: &proj, Permission: perm, GrantedBy: admin.ID,
		}); err != nil {
			t.Fatalf("授权: %v", err)
		}
	}
	// 节点能力架构标记（受理校验）与 SSH Client 公钥（分发富化）。
	if _, err := st.Pool().Exec(ctx,
		`UPDATE nodes SET capabilities = '{"architecture":"x86_64"}'::jsonb WHERE id = $1`, nodeID); err != nil {
		t.Fatal(err)
	}
	if err := st.RegisterNodeSSHClientKey(ctx, nodeID, e2eKeyLine(t), "SHA256:"+uuid.NewString()); err != nil {
		t.Fatalf("登记节点 SSH 材料: %v", err)
	}
	return e2eFixture{user: u.ID, project: proj, pool: pool, source: source}
}

// dispatchJob 领取并经管理流分发，随后消费 TaskDispatch 消息（流上先于回执确认）。
func dispatchJob(t *testing.T, f *fixture, stream nodev1.NodeManagement_StreamClient, job *store.Job) {
	t.Helper()
	f.claimAndDispatch(t, job)
	msg := recvMessage(t, stream, 5*time.Second)
	if d := msg.GetTaskDispatch(); d == nil || d.GetJobId() != job.ID.String() {
		t.Fatalf("应收到任务分发，得到 %v", msg)
	}
}

// sendFinalReceipt 经管理流发送最终回执并等待持久化确认。
func sendFinalReceipt(t *testing.T, stream nodev1.NodeManagement_StreamClient, gen int64, jobID uuid.UUID, final nodev1.ReceiptStatus, result json.RawMessage) {
	t.Helper()
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Receipt{Receipt: &nodev1.TaskReceipt{
		JobId: jobID.String(), Generation: gen, Status: final, Result: result, Submitted: true,
	}}}); err != nil {
		t.Fatalf("发送最终回执: %v", err)
	}
	msg := recvMessage(t, stream, 5*time.Second)
	ack := msg.GetReceiptAck()
	if ack == nil || ack.GetRejected() || ack.GetReceiptId() == "" {
		t.Fatalf("最终回执应持久化确认，得到 %v", msg)
	}
}

func TestFinalReceiptAdvancesResources(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, gen := openStream(t, client, nodeID, nil)
	// 心跳置 synced（受理节点可用性三字段判定）。
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Heartbeat{Heartbeat: &nodev1.Heartbeat{
		AppHealthy: true, SyncStatus: nodev1.SyncStatus_SYNC_STATUS_SYNCED,
	}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		n, _ := f.st.NodeDetailByID(ctx, nodeID)
		return n.SyncStatus == "synced" && n.ConnectionStatus == "online"
	}, "节点在线同步")
	ef := setupE2E(t, f, nodeID)

	// 与生产接线同口径：受理与回执确认共用同一服务实例（Hub.Confirmer）。
	svc := f.jobs
	var sshNotify atomic.Int64
	svc.SetSSHNotifier(func(context.Context, uuid.UUID) { sshNotify.Add(1) })

	// 独立卷（创建选用）。
	var vol uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, $4, 1073741824, 'available') RETURNING id`,
		ef.project, nodeID, ef.pool, "vol-"+uuid.NewString()[:8]).Scan(&vol); err != nil {
		t.Fatal(err)
	}

	// 创建受理 → 分发 → 成功回执（携带 Host Key 与 SSH 地址）。
	createRes, err := svc.AcceptInstanceCreate(ctx, ef.user, jobs.InstanceCreateParams{
		ProjectID: ef.project,
		Name:      "inst-" + uuid.NewString()[:8],
		Image:     jobs.ImageParams{SourceID: ef.source, Fingerprint: "fp-test", Architecture: "x86_64"},
		VolumeID:  &vol,
		RootDisk:  jobs.RootDiskParams{SizeBytes: 10737418240},
	}, "")
	if err != nil {
		t.Fatalf("创建受理: %v", err)
	}
	instID := *createRes.Job.TargetID
	dispatchJob(t, f, stream, createRes.Job)
	keyLine := e2eKeyLine(t)
	result, err := json.Marshal(map[string]any{
		"address":          "10.0.0.5",
		"host_public_keys": []map[string]string{{"type": "ed25519", "key": keyLine}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sendFinalReceipt(t, stream, gen, createRes.Job.ID, nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, result)
	waitFor(t, 5*time.Second, func() bool {
		j, _ := f.st.GetJob(ctx, createRes.Job.ID)
		return j.Status == store.JobSucceeded
	}, "创建任务最终态")
	if sshNotify.Load() == 0 {
		t.Fatal("创建成功确认应触发 SSH 快照刷新通知（F15 确认触发点不可达）")
	}

	// 资源推进断言（B2：服务层 resultApply 经真实回执路径可达）。
	var lifecycle string
	if err := f.st.Pool().QueryRow(ctx, "SELECT lifecycle_state FROM instances WHERE id = $1", instID).Scan(&lifecycle); err != nil {
		t.Fatal(err)
	}
	if lifecycle != "running" {
		t.Fatalf("创建成功回执后实例应 running（B2 资源推进不可达），得到 %s", lifecycle)
	}
	var volState string
	var attached *uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, "SELECT state, attached_instance_id FROM volumes WHERE id = $1", vol).Scan(&volState, &attached); err != nil {
		t.Fatal(err)
	}
	if volState != "attached" || attached == nil || *attached != instID {
		t.Fatalf("创建成功后卷应 attached: %s %v", volState, attached)
	}
	keys, err := f.st.ActiveInstanceHostKeys(ctx, instID)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].PublicKey != keyLine {
		t.Fatalf("创建成功应登记 Host Key，得到 %+v", keys)
	}
	addr, err := f.st.InstanceSSHAddress(ctx, instID)
	if err != nil || addr != "10.0.0.5" {
		t.Fatalf("创建成功应登记 SSH 地址，得到 %q（%v）", addr, err)
	}

	// GPU 附加 → 成功回执 → 分配登记。
	var gpu uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO gpus (node_id, device_id, exclusive) VALUES ($1, $2, true) RETURNING id`,
		nodeID, "GPU-"+uuid.NewString()).Scan(&gpu); err != nil {
		t.Fatal(err)
	}
	grantInstanceResize(t, f.st, ef.user, instID)
	gpuRes, err := svc.AcceptGPUAttach(ctx, ef.user, instID, gpu, "")
	if err != nil {
		t.Fatalf("GPU 附加受理: %v", err)
	}
	dispatchJob(t, f, stream, gpuRes.Job)
	sendFinalReceipt(t, stream, gen, gpuRes.Job.ID, nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, json.RawMessage(`{"ok":true}`))
	waitFor(t, 5*time.Second, func() bool {
		j, _ := f.st.GetJob(ctx, gpuRes.Job.ID)
		return j.Status == store.JobSucceeded
	}, "GPU 任务最终态")
	if n, err := f.st.CountActiveGPUAssignments(ctx, gpu); err != nil || n != 1 {
		t.Fatalf("GPU 附加确认应登记分配，得到 %d（%v）", n, err)
	}

	// 实例删除 → 成功回执 → deleted、卷解除、Host Key 撤销、GPU 释放。
	grantInstanceDelete(t, f.st, ef.user, instID)
	delRes, err := svc.AcceptInstanceDelete(ctx, ef.user, instID, "")
	if err != nil {
		t.Fatalf("删除受理: %v", err)
	}
	dispatchJob(t, f, stream, delRes.Job)
	sendFinalReceipt(t, stream, gen, delRes.Job.ID, nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, json.RawMessage(`{"ok":true}`))
	waitFor(t, 5*time.Second, func() bool {
		j, _ := f.st.GetJob(ctx, delRes.Job.ID)
		return j.Status == store.JobSucceeded
	}, "删除任务最终态")
	if err := f.st.Pool().QueryRow(ctx, "SELECT lifecycle_state FROM instances WHERE id = $1", instID).Scan(&lifecycle); err != nil {
		t.Fatal(err)
	}
	if lifecycle != "deleted" {
		t.Fatalf("删除确认后实例应 deleted，得到 %s", lifecycle)
	}
	if err := f.st.Pool().QueryRow(ctx, "SELECT state, attached_instance_id FROM volumes WHERE id = $1", vol).Scan(&volState, &attached); err != nil {
		t.Fatal(err)
	}
	if volState != "available" || attached != nil {
		t.Fatalf("删除确认后卷应解除关联: %s %v", volState, attached)
	}
	keys, err = f.st.ActiveInstanceHostKeys(ctx, instID)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("删除确认应撤销 Host Key，得到 %+v", keys)
	}
	if n, err := f.st.CountActiveGPUAssignments(ctx, gpu); err != nil || n != 0 {
		t.Fatalf("删除确认应释放 GPU 分配，得到 %d（%v）", n, err)
	}
	if sshNotify.Load() < 2 {
		t.Fatalf("删除确认应再次触发 SSH 快照刷新通知，得到 %d", sshNotify.Load())
	}
}

func grantInstanceResize(t *testing.T, st *store.Store, userID, instID uuid.UUID) {
	t.Helper()
	admin, err := st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "admin-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: store.ScopeInstance, TargetID: &instID, Permission: store.PermissionResize, GrantedBy: admin.ID,
	}); err != nil {
		t.Fatal(err)
	}
}

func grantInstanceDelete(t *testing.T, st *store.Store, userID, instID uuid.UUID) {
	t.Helper()
	admin, err := st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "admin-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: store.ScopeInstance, TargetID: &instID, Permission: store.PermissionInstanceDelete, GrantedBy: admin.ID,
	}); err != nil {
		t.Fatal(err)
	}
}
