package executor_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/executor"
	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/store"
)

// F12-fix 端到端：Controller 受理（账户映射同事务分配）→ 领取 → 分发富化
//（nodehub.EnrichJobParams，Hub.Send 同款入口）→ Executor Execute 参数
// 校验通过并执行成功（fake Incus REST）。覆盖创建与删除两种 kind 的
// 平台标识 → 节点执行字段全链。embedded-postgres 真实进程（非 root、
// 无 Docker），仅本测试启动，不影响本包其余测试基建。
//
// 外部测试包（executor_test）：internal/jobs 导入 internal/executor 派生
// Project 名（F05 project_provision），内部测试再导入 jobs 会成环；
// 经 export_test.go 出口访问 fake Incus 夹具。

func e2eStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("获取空闲端口: %v", err)
	}
	port := uint32(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	cfg := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V18).
		Port(port).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(dir + "/runtime").
		StartTimeout(90 * time.Second).
		Logger(io.Discard)
	ep := embeddedpostgres.NewDatabase(cfg)
	if err := ep.Start(); err != nil {
		t.Fatalf("启动 embedded-postgres: %v", err)
	}
	t.Cleanup(func() { _ = ep.Stop() })
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)
	ctx := context.Background()
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatalf("初始化 Store: %v", err)
	}
	t.Cleanup(st.Close)
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		t.Fatalf("运行迁移: %v", err)
	}
	return st
}

func TestEnrichmentEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := e2eStore(t)

	// 中央目录夹具：用户 alice / 在线节点 / Project（Incus 名 testProject）/
	// 默认根盘池 pool-a / 已创建完成卷 home-vol / 节点 SSH Client 公钥。
	var userID, nodeID, projID, poolID, volID, srcID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ('https://id.example.test', $1, 'alice') RETURNING id`, uuid.NewString()).Scan(&userID); err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO nodes (name, state, connection_status, sync_status, capabilities)
		VALUES ($1, 'enabled', 'online', 'synced', '{"architecture":"x86_64"}'::jsonb) RETURNING id`,
		"node-"+uuid.NewString()[:8]).Scan(&nodeID); err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		nodeID, userID, executor.E2ETestProject).Scan(&projID); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO storage_pools (node_id, name, driver, is_default_root)
		VALUES ($1, 'pool-a', 'zfs', true) RETURNING id`, nodeID).Scan(&poolID); err != nil {
		t.Fatalf("创建池: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, 'home-vol', 1073741824, 'available') RETURNING id`,
		projID, nodeID, poolID).Scan(&volID); err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `SELECT id FROM image_sources WHERE name = 'images:'`).Scan(&srcID); err != nil {
		t.Fatalf("读取镜像来源: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO node_ssh_material (node_id, client_public_key, host_public_key)
		VALUES ($1, $2, $2)`, nodeID, executor.E2ETestNodeKey()); err != nil {
		t.Fatalf("登记节点 SSH 公钥: %v", err)
	}
	admin := userID
	for _, perm := range []store.Permission{store.PermissionInstanceCreate, store.PermissionVolumeManage} {
		if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
			UserID: userID, Scope: store.ScopeProject, TargetID: &projID, Permission: perm, GrantedBy: admin,
		}); err != nil {
			t.Fatalf("授权 %s: %v", perm, err)
		}
	}
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	svc, err := jobs.NewService(st, engine)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Executor + fake Incus（池/卷/镜像与中央目录同名）。
	f := executor.E2ENewFakeIncus(t)
	executor.E2ESeedLifecycle(f)
	e := executor.E2ENewTestExecutor(t, f)
	srv := executor.E2EGRPCServer(e)

	// ① 受理创建（账户映射同事务分配）。
	createRes, err := svc.AcceptInstanceCreate(ctx, userID, jobs.InstanceCreateParams{
		ProjectID:        projID,
		Name:             "inst-life",
		Image:            jobs.ImageParams{SourceID: srcID, Fingerprint: executor.E2ETestFingerprint, Architecture: "x86_64"},
		VolumeID:         &volID,
		CPULimit:         ptr64(2),
		MemoryLimitBytes: ptr64(1024 * 1024 * 1024),
		RootDisk:         jobs.RootDiskParams{SizeBytes: 10 * 1024 * 1024 * 1024},
	}, "")
	if err != nil {
		t.Fatalf("受理创建: %v", err)
	}
	createJob := createRes.Job
	acct, err := st.LinuxAccountByNodeUser(ctx, nodeID, userID)
	if err != nil || acct.Username != "alice" || acct.UID != store.AccountIDMin {
		t.Fatalf("受理应分配账户映射: %+v %v", acct, err)
	}

	// ② 领取 → 分发富化（Hub.Send 同款入口）。
	claimed, err := st.ClaimJobs(ctx, "e2e-worker", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("领取: %v n=%d", err, len(claimed))
	}
	params, err := nodehub.EnrichJobParams(ctx, st, claimed[0])
	if err != nil {
		t.Fatalf("分发富化: %v", err)
	}
	// Worker 分发成功后的状态推进（Hub.Send 成功 → MarkJobDispatched）。
	if err := st.MarkJobDispatched(ctx, createJob.ID, "e2e-worker"); err != nil {
		t.Fatalf("置 dispatched: %v", err)
	}

	// ③ Execute：节点执行参数校验通过并执行成功。
	resp, err := srv.Execute(ctx, &executorv1.ExecuteRequest{
		JobId:         createJob.ID.String(),
		Kind:          jobs.KindInstanceCreate,
		Params:        params,
		ConfigVersion: 1,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if resp.Status != executorv1.ExecuteStatus_EXECUTE_STATUS_SUCCEEDED || !resp.Submitted {
		t.Fatalf("创建应成功: %+v", resp)
	}
	executor.E2ELock(f)
	inst := executor.E2EFindInstance(f, executor.E2ETestProject, "inst-life")
	executor.E2EUnlock(f)
	if inst == nil {
		t.Fatal("实例未创建")
	}
	if inst.Config[executor.MetaAccount] != fmt.Sprintf("alice:%d:%d", acct.UID, acct.GID) {
		t.Fatalf("实例账户元数据应为平台分配映射: %q", inst.Config[executor.MetaAccount])
	}
	if inst.Config[executor.MetaNodeSSHPubkey] != executor.E2ETestNodeKey() {
		t.Fatalf("实例公钥元数据不符: %q", inst.Config[executor.MetaNodeSSHPubkey])
	}
	if inst.Config[executor.MetaJobID] != createJob.ID.String() {
		t.Fatalf("创建任务元数据不符: %q", inst.Config[executor.MetaJobID])
	}

	// ④ 回执确认：生命周期推进 running、卷关联 attached。
	if _, err := svc.ConfirmReceipt(ctx, store.ConfirmReceiptParams{
		ReceiptParams: store.ReceiptParams{
			JobID: createJob.ID, NodeID: nodeID, ConnectionGeneration: 1,
			Payload: json.RawMessage(`{"phase":"final"}`), ReceivedAt: time.Now(),
		},
		FinalStatus: store.JobSucceeded, Result: resp.Result,
	}); err != nil {
		t.Fatalf("确认创建回执: %v", err)
	}

	// ⑤ 删除全链：受理 → 富化（creation_job_id 解析）→ Execute 清理成功、卷保留。
	if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
		UserID: userID, Scope: store.ScopeInstance, TargetID: createJob.TargetID,
		Permission: store.PermissionInstanceDelete, GrantedBy: admin,
	}); err != nil {
		t.Fatalf("实例删除授权: %v", err)
	}
	delRes, err := svc.AcceptInstanceDelete(ctx, userID, *createJob.TargetID, "")
	if err != nil {
		t.Fatalf("受理删除: %v", err)
	}
	claimed, err = st.ClaimJobs(ctx, "e2e-worker", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("领取删除任务: %v n=%d", err, len(claimed))
	}
	delParams, err := nodehub.EnrichJobParams(ctx, st, claimed[0])
	if err != nil {
		t.Fatalf("删除富化: %v", err)
	}
	if err := st.MarkJobDispatched(ctx, delRes.Job.ID, "e2e-worker"); err != nil {
		t.Fatalf("置 dispatched: %v", err)
	}
	var cleanup struct {
		CreationJobID string `json:"creation_job_id"`
		Volume        *struct {
			Pool string `json:"pool"`
			Name string `json:"name"`
		} `json:"volume"`
	}
	if err := json.Unmarshal(delParams, &cleanup); err != nil {
		t.Fatalf("解析删除参数: %v", err)
	}
	if cleanup.CreationJobID != createJob.ID.String() {
		t.Fatalf("creation_job_id 应为原创建任务: %q", cleanup.CreationJobID)
	}
	if cleanup.Volume == nil || cleanup.Volume.Pool != "pool-a" || cleanup.Volume.Name != "home-vol" {
		t.Fatalf("删除卷引用不符: %+v", cleanup.Volume)
	}
	resp, err = srv.Execute(ctx, &executorv1.ExecuteRequest{
		JobId:  delRes.Job.ID.String(),
		Kind:   jobs.KindInstanceDelete,
		Params: delParams,
	})
	if err != nil {
		t.Fatalf("Execute 删除: %v", err)
	}
	if resp.Status != executorv1.ExecuteStatus_EXECUTE_STATUS_SUCCEEDED {
		t.Fatalf("删除应成功: %+v", resp)
	}
	executor.E2ELock(f)
	gone := executor.E2EFindInstance(f, executor.E2ETestProject, "inst-life") == nil
	volStill := executor.E2EVolumeExists(f, "pool-a", "home-vol")
	executor.E2EUnlock(f)
	if !gone || !volStill {
		t.Fatalf("实例应删除且卷保留: gone=%v vol=%v", gone, volStill)
	}
	if _, err := svc.ConfirmReceipt(ctx, store.ConfirmReceiptParams{
		ReceiptParams: store.ReceiptParams{
			JobID: delRes.Job.ID, NodeID: nodeID, ConnectionGeneration: 1,
			Payload: json.RawMessage(`{"phase":"final"}`), ReceivedAt: time.Now(),
		},
		FinalStatus: store.JobSucceeded, Result: resp.Result,
	}); err != nil {
		t.Fatalf("确认删除回执: %v", err)
	}
	vd, err := st.VolumeDetailByID(ctx, volID)
	if err != nil || vd.State != "available" || vd.AttachedInstanceID != nil {
		t.Fatalf("删除确认后卷应恢复 available: %+v %v", vd, err)
	}
	// 账户映射稳定保留（删除实例不回收映射）。
	if _, err := st.LinuxAccountByNodeUser(ctx, nodeID, userID); err != nil {
		t.Fatalf("映射应保留: %v", err)
	}
}

func ptr64(v int64) *int64 { return &v }
