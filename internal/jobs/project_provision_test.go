package jobs

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 管理员显式开通受管 Project 受理（设计 §5.1）：仅 platform_admin、
// 节点可用/用户存在、派生名、建行 + 获准池清单同事务、幂等复用、
// project:<id>:provision 锁串行化、回执通用路径。

// provisionFixture 布置开通前置：管理员 + 在线节点 + 目标用户 + 池。
type provisionFixture struct {
	admin uuid.UUID
	user  uuid.UUID
	node  uuid.UUID
	pool  uuid.UUID
}

func newProvisionFixture(t *testing.T, st *store.Store) provisionFixture {
	t.Helper()
	f := provisionFixture{admin: mustUser(t, st), user: mustUser(t, st), node: mustNode(t, st)}
	mustGrant(t, st, f.admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	f.pool = mustPool(t, st, f.node)
	return f
}

func (f provisionFixture) params() ProjectProvisionParams {
	return ProjectProvisionParams{NodeID: f.node, UserID: f.user}
}

func mustPoolName(t *testing.T, st *store.Store, poolID uuid.UUID) string {
	t.Helper()
	pool, err := st.StoragePoolByID(context.Background(), poolID)
	if err != nil {
		t.Fatalf("读取池: %v", err)
	}
	return pool.Name
}

// mustExtraPool 登记节点非默认根盘池（每节点至多一个默认根盘池，
// mustPool 已占用默认标记）。
func mustExtraPool(t *testing.T, st *store.Store, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver, is_default_root)
		VALUES ($1, $2, 'zfs', false) RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建存储池: %v", err)
	}
	return id
}

// TestAcceptProjectProvision 管理员开通：建行（派生名/上限）+ 获准池清单 +
// 任务行（节点执行参数）+ 资源锁 + 审计。
func TestAcceptProjectProvision(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	rec := &captureRecorder{}
	svc.SetAuditRecorder(rec)
	f := newProvisionFixture(t, st)
	limit := int32(8)
	p := f.params()
	p.InstanceLimit = &limit
	p.AllowedStoragePools = []string{f.pool.String()}

	res, err := svc.AcceptProjectProvision(ctx, f.admin, p, "")
	if err != nil {
		t.Fatalf("受理开通: %v", err)
	}
	if res.Replayed {
		t.Fatal("首次受理不应重放")
	}
	job := res.Job
	if job.Kind != KindProjectProvision || job.TargetKind != "project" || job.TargetID == nil {
		t.Fatalf("任务行字段不符: %+v", job)
	}
	if job.NodeID == nil || *job.NodeID != f.node {
		t.Fatalf("任务节点不符: %+v", job)
	}

	// projects 行：派生名 fornax-u-<用户UUID去横线hex> + 上限。
	proj, err := st.ProjectByID(ctx, *job.TargetID)
	if err != nil {
		t.Fatalf("读取 Project 行: %v", err)
	}
	wantName := "fornax-u-" + strings.ReplaceAll(f.user.String(), "-", "")
	if proj.IncusName != wantName || proj.NodeID != f.node || proj.UserID != f.user {
		t.Fatalf("Project 行归属/名称不符: %+v（期望名 %s）", proj, wantName)
	}
	if proj.InstanceLimit == nil || *proj.InstanceLimit != 8 {
		t.Fatalf("容器上限未登记: %+v", proj)
	}

	// 获准池清单同事务落库。
	grants, err := st.ListProjectPoolGrants(ctx, proj.ID)
	if err != nil || len(grants) != 1 || grants[0] != f.pool {
		t.Fatalf("获准池清单不符: %v %v", grants, err)
	}

	// 任务参数为节点执行参数（internal_id/limits_containers/池名）。
	var exec struct {
		InternalID          string   `json:"internal_id"`
		LimitsContainers    int64    `json:"limits_containers"`
		AllowedStoragePools []string `json:"allowed_storage_pools"`
	}
	if err := json.Unmarshal(job.Params, &exec); err != nil {
		t.Fatalf("解析任务参数: %v", err)
	}
	if exec.InternalID != f.user.String() || exec.LimitsContainers != 8 {
		t.Fatalf("执行参数不符: %+v", exec)
	}
	if len(exec.AllowedStoragePools) != 1 || exec.AllowedStoragePools[0] != mustPoolName(t, st, f.pool) {
		t.Fatalf("执行参数池名不符: %+v", exec)
	}

	// 资源锁：project:<id>:provision 未决。
	locks, err := st.ListJobLocks(ctx, job.ID)
	if err != nil || len(locks) != 1 {
		t.Fatalf("资源锁不符: %v %v", locks, err)
	}
	if locks[0].ResourceKey != "project:"+proj.ID.String()+":provision" || locks[0].ReleasedAt != nil {
		t.Fatalf("锁键/未决状态不符: %+v", locks[0])
	}

	// 审计：管理员开通动作 + 通用任务受理。
	provisions := rec.byAction(store.AuditProjectProvision)
	if len(provisions) != 1 {
		t.Fatalf("应记录 1 条 project_provision 审计，得到 %d", len(provisions))
	}
	ev := provisions[0]
	if ev.ActorID == nil || *ev.ActorID != f.admin || ev.TargetKind != "project" ||
		ev.TargetID == nil || *ev.TargetID != proj.ID || ev.JobID == nil || *ev.JobID != job.ID ||
		ev.AuthorizationResult != store.AuditAuthAllowed {
		t.Fatalf("开通审计字段不符: %+v", ev)
	}
	if len(rec.byAction(store.AuditJobAccept)) != 1 {
		t.Fatal("应记录通用任务受理审计")
	}
}

// TestAcceptProjectProvisionForbidden 非管理员拒绝（不留任务/行/锁）。
func TestAcceptProjectProvisionForbidden(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newProvisionFixture(t, st)

	// 普通用户（无任何授权）。
	_, err := svc.AcceptProjectProvision(ctx, f.user, f.params(), "")
	assertErrKind(t, err, ErrForbidden, "no_grant")
	// 持其他权限但非 platform_admin 的用户。
	other := mustUser(t, st)
	proj := mustProject(t, st, f.node, other)
	grantProject(t, st, other, proj, store.PermissionInstanceCreate)
	_, err = svc.AcceptProjectProvision(ctx, other, f.params(), "")
	assertErrKind(t, err, ErrForbidden, "no_grant")
	assertNoJobs(t, st)
	assertNoPendingLocks(t, st)
	if n := countRows(t, st, "projects"); n != 1 {
		t.Fatalf("拒绝受理不应新增 projects 行（仅夹具 1 行），得到 %d", n)
	}
}

// TestAcceptProjectProvisionNodeUnavailable 节点离线/禁用/不存在拒绝。
func TestAcceptProjectProvisionNodeUnavailable(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newProvisionFixture(t, st)

	setNodeField(t, st, f.node, "connection_status", "offline")
	_, err := svc.AcceptProjectProvision(ctx, f.admin, f.params(), "")
	assertErrKind(t, err, ErrNodeUnavailable, "node_unavailable")
	setNodeField(t, st, f.node, "connection_status", "online")
	setNodeField(t, st, f.node, "state", "disabled")
	_, err = svc.AcceptProjectProvision(ctx, f.admin, f.params(), "")
	assertErrKind(t, err, ErrNodeUnavailable, "node_unavailable")
	assertNoJobs(t, st)
	assertNoPendingLocks(t, st)

	p := f.params()
	p.NodeID = uuid.New()
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrNotFound, "node_not_found")
}

// TestAcceptProjectProvisionValidation 用户不存在/参数非法拒绝。
func TestAcceptProjectProvisionValidation(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newProvisionFixture(t, st)

	p := f.params()
	p.UserID = uuid.New()
	_, err := svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrNotFound, "user_not_found")

	p = f.params()
	p.NodeID = uuid.Nil
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrInvalid, "invalid_node_id")

	p = f.params()
	p.UserID = uuid.Nil
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrInvalid, "invalid_user_id")

	p = f.params()
	zero := int32(0)
	p.InstanceLimit = &zero
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrInvalid, "invalid_instance_limit")

	p = f.params()
	p.AllowedStoragePools = []string{"not-a-uuid"}
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrInvalid, "invalid_pool_id")

	p = f.params()
	p.AllowedStoragePools = []string{uuid.NewString()}
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrNotFound, "pool_not_found")

	// 池属于其他节点。
	otherNode := mustNode(t, st)
	otherPool := mustPool(t, st, otherNode)
	p = f.params()
	p.AllowedStoragePools = []string{otherPool.String()}
	_, err = svc.AcceptProjectProvision(ctx, f.admin, p, "")
	assertErrKind(t, err, ErrPrecondition, "pool_node_mismatch")

	assertNoJobs(t, st)
	assertNoPendingLocks(t, st)
	if n := countRows(t, st, "projects"); n != 0 {
		t.Fatalf("拒绝受理不应留 projects 行，得到 %d", n)
	}
}

// TestAcceptProjectProvisionIdempotentReuse 同 node+user 重复开通复用既有行；
// 幂等键重放返回原任务；在途开通锁串行化。
func TestAcceptProjectProvisionIdempotentReuse(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newProvisionFixture(t, st)
	limit := int32(3)
	p := f.params()
	p.InstanceLimit = &limit

	res, err := svc.AcceptProjectProvision(ctx, f.admin, p, "prov-key")
	if err != nil {
		t.Fatalf("首次受理: %v", err)
	}
	projID := *res.Job.TargetID

	// 幂等键重放：原任务，不新增行/任务。
	replay, err := svc.AcceptProjectProvision(ctx, f.admin, p, "prov-key")
	if err != nil || !replay.Replayed || replay.Job.ID != res.Job.ID {
		t.Fatalf("幂等重放不符: %+v %v", replay, err)
	}
	if n := countRows(t, st, "projects"); n != 1 {
		t.Fatalf("重放不应新增行，得到 %d", n)
	}

	// 在途开通（锁未释放）：并发开通按资源冲突拒绝。
	_, err = svc.AcceptProjectProvision(ctx, f.admin, f.params(), "")
	assertErrKind(t, err, ErrConflict, "resource_locked")

	// 确认成功后锁释放：重复开通复用既有行（更新上限），新任务。
	dispatchClaimed(t, st, res.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(res.Job, store.JobSucceeded)); err != nil {
		t.Fatalf("确认回执: %v", err)
	}
	assertJobStatus(t, st, res.Job.ID, store.JobSucceeded)
	assertLocksPending(t, st, res.Job.ID, false)

	limit2 := int32(12)
	p2 := f.params()
	p2.InstanceLimit = &limit2
	res2, err := svc.AcceptProjectProvision(ctx, f.admin, p2, "")
	if err != nil {
		t.Fatalf("重复开通: %v", err)
	}
	if res2.Replayed || res2.Job.ID == res.Job.ID {
		t.Fatal("确认后重复开通应为新任务")
	}
	if *res2.Job.TargetID != projID {
		t.Fatalf("重复开通应复用既有行: %s != %s", *res2.Job.TargetID, projID)
	}
	proj, err := st.ProjectByID(ctx, projID)
	if err != nil || proj.InstanceLimit == nil || *proj.InstanceLimit != 12 {
		t.Fatalf("重复开通应更新上限: %+v %v", proj, err)
	}
	if n := countRows(t, st, "projects"); n != 1 {
		t.Fatalf("重复开通不应新增行，得到 %d", n)
	}
}

// TestAcceptProjectProvisionPoolGrantsInherited 未指定池清单时沿用既有获准
// 清单（Incus 侧池限制不解除）；指定新清单整体替换。
func TestAcceptProjectProvisionPoolGrantsInherited(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newProvisionFixture(t, st)
	poolB := mustExtraPool(t, st, f.node)
	p := f.params()
	p.AllowedStoragePools = []string{f.pool.String()}

	res, err := svc.AcceptProjectProvision(ctx, f.admin, p, "")
	if err != nil {
		t.Fatalf("首次受理: %v", err)
	}
	dispatchClaimed(t, st, res.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(res.Job, store.JobSucceeded)); err != nil {
		t.Fatalf("确认: %v", err)
	}

	// 重复开通不带池清单：沿用既有获准池（参数含池名，清单不变）。
	res2, err := svc.AcceptProjectProvision(ctx, f.admin, f.params(), "")
	if err != nil {
		t.Fatalf("重复开通: %v", err)
	}
	var exec struct {
		AllowedStoragePools []string `json:"allowed_storage_pools"`
	}
	if err := json.Unmarshal(res2.Job.Params, &exec); err != nil {
		t.Fatalf("解析参数: %v", err)
	}
	if len(exec.AllowedStoragePools) != 1 || exec.AllowedStoragePools[0] != mustPoolName(t, st, f.pool) {
		t.Fatalf("应沿用既有获准池名: %+v", exec)
	}
	grants, err := st.ListProjectPoolGrants(ctx, *res2.Job.TargetID)
	if err != nil || len(grants) != 1 || grants[0] != f.pool {
		t.Fatalf("获准清单不应变化: %v %v", grants, err)
	}
	dispatchClaimed(t, st, res2.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(res2.Job, store.JobSucceeded)); err != nil {
		t.Fatalf("确认: %v", err)
	}

	// 指定新清单：整体替换。
	p3 := f.params()
	p3.AllowedStoragePools = []string{poolB.String()}
	res3, err := svc.AcceptProjectProvision(ctx, f.admin, p3, "")
	if err != nil {
		t.Fatalf("替换清单开通: %v", err)
	}
	grants, err = st.ListProjectPoolGrants(ctx, *res3.Job.TargetID)
	if err != nil || len(grants) != 1 || grants[0] != poolB {
		t.Fatalf("获准清单应整体替换: %v %v", grants, err)
	}
}

// TestProjectProvisionReceipt 回执通用路径：成功/失败均无资源状态推进
// （行已在受理时建立），锁释放；失败后重复开通幂等复用。
func TestProjectProvisionReceipt(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newProvisionFixture(t, st)

	res, err := svc.AcceptProjectProvision(ctx, f.admin, f.params(), "")
	if err != nil {
		t.Fatalf("受理: %v", err)
	}
	projID := *res.Job.TargetID
	dispatchClaimed(t, st, res.Job.ID)
	if _, err := svc.ConfirmReceipt(ctx, confirmParams(res.Job, store.JobFailed)); err != nil {
		t.Fatalf("失败确认: %v", err)
	}
	assertJobStatus(t, st, res.Job.ID, store.JobFailed)
	assertLocksPending(t, st, res.Job.ID, false)
	// 行保留（开通状态由任务体现；失败后管理员可重试）。
	if _, err := st.ProjectByID(ctx, projID); err != nil {
		t.Fatalf("失败确认后行应保留: %v", err)
	}

	// 失败后重复开通：复用行，新任务。
	res2, err := svc.AcceptProjectProvision(ctx, f.admin, f.params(), "")
	if err != nil {
		t.Fatalf("失败后重试: %v", err)
	}
	if *res2.Job.TargetID != projID {
		t.Fatal("重试应复用既有行")
	}

	// 未提交取消：锁释放，行保留（登记幂等可复用）。
	status, err := svc.CancelOrVerify(ctx, res2.Job.ID, false, "节点离线")
	if err != nil || status != store.JobCancelled {
		t.Fatalf("取消不符: %s %v", status, err)
	}
	assertLocksPending(t, st, res2.Job.ID, false)
	if _, err := st.ProjectByID(ctx, projID); err != nil {
		t.Fatalf("取消后行应保留: %v", err)
	}
}
