package jobs

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 任务可见性（服务层）：platform_admin 全量；本人提交；实例 view / 归属 Project view；
// 卷归属 Project view；跨用户/跨项目隔离。

func TestJobVisibility(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)

	owner := mustUser(t, st)
	node := mustNode(t, st)
	proj := mustProject(t, st, node, owner)
	pool := mustPool(t, st, node)
	grantProject(t, st, owner, proj, store.PermissionInstanceCreate)
	grantProject(t, st, owner, proj, store.PermissionVolumeManage)

	inst := mustInstance(t, st, proj, node, "running")
	grantInstance(t, st, owner, inst, store.PermissionPower)
	instJob, err := svc.AcceptInstancePower(ctx, owner, inst, "stop", "")
	if err != nil {
		t.Fatal(err)
	}
	vol := mustVolume(t, st, proj, node, pool)
	volJob, err := svc.AcceptVolumeDelete(ctx, owner, vol, "")
	if err != nil {
		t.Fatal(err)
	}

	admin := mustUser(t, st)
	mustGrant(t, st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	stranger := mustUser(t, st)
	projViewer := mustUser(t, st)
	grantProject(t, st, projViewer, proj, store.PermissionView)
	instViewer := mustUser(t, st)
	grantInstance(t, st, instViewer, inst, store.PermissionView)

	// 管理员全量。
	jobs, err := svc.ListJobsForUser(ctx, admin, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("管理员应见 2 任务，得到 %d", len(jobs))
	}
	// 提交者本人。
	jobs, err = svc.ListJobsForUser(ctx, owner, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("本人应见 2 任务，得到 %d", len(jobs))
	}
	// 陌生人不可见。
	jobs, err = svc.ListJobsForUser(ctx, stranger, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 {
		t.Fatalf("陌生人应见 0 任务，得到 %d", len(jobs))
	}
	if _, err := svc.GetJobForUser(ctx, stranger, instJob.Job.ID); err == nil {
		t.Fatal("陌生人详情应拒绝")
	} else {
		assertErrKind(t, err, ErrForbidden, "no_grant")
	}
	// Project view：实例与卷任务均可见（只读可见性）。
	jobs, err = svc.ListJobsForUser(ctx, projViewer, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("Project view 应见 2 任务，得到 %d", len(jobs))
	}
	if _, err := svc.GetJobForUser(ctx, projViewer, volJob.Job.ID); err != nil {
		t.Fatalf("Project view 卷任务详情: %v", err)
	}
	// 实例级 view：只见该实例任务，不见卷任务。
	jobs, err = svc.ListJobsForUser(ctx, instViewer, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].ID != instJob.Job.ID {
		t.Fatalf("实例 view 应只见实例任务，得到 %d", len(jobs))
	}
	if _, err := svc.GetJobForUser(ctx, instViewer, volJob.Job.ID); err == nil {
		t.Fatal("实例 view 不应见卷任务")
	}

	// 过滤：status / target_kind / actor。
	queued := store.JobQueued
	jobs, err = svc.ListJobsForUser(ctx, admin, store.JobFilter{Status: &queued, TargetKind: "volume"})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].ID != volJob.Job.ID {
		t.Fatalf("过滤结果非法，得到 %d", len(jobs))
	}
	jobs, err = svc.ListJobsForUser(ctx, admin, store.JobFilter{ActorID: &owner, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("limit 应生效，得到 %d", len(jobs))
	}

	// 跨项目隔离：另一 Project 的 view 不泄漏本项目任务。
	otherOwner := mustUser(t, st)
	otherProj := mustProject(t, st, node, otherOwner)
	otherViewer := mustUser(t, st)
	grantProject(t, st, otherViewer, otherProj, store.PermissionView)
	jobs, err = svc.ListJobsForUser(ctx, otherViewer, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 {
		t.Fatalf("跨项目不应泄漏，得到 %d", len(jobs))
	}

	// 已删除实例的任务：他人可见集合不含（本人/管理员仍可见）。
	if _, err := st.Pool().Exec(ctx, "UPDATE instances SET lifecycle_state = 'deleted' WHERE id = $1", inst); err != nil {
		t.Fatal(err)
	}
	jobs, err = svc.ListJobsForUser(ctx, projViewer, store.JobFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].ID != volJob.Job.ID {
		t.Fatalf("已删除实例任务不应出现在他人列表，得到 %d", len(jobs))
	}
	if _, err := svc.GetJobForUser(ctx, owner, instJob.Job.ID); err != nil {
		t.Fatalf("本人仍应可见: %v", err)
	}
}

func TestGetJobNotFound(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	user := mustUser(t, st)
	_, err := svc.GetJobForUser(ctx, user, uuid.New())
	assertErrKind(t, err, ErrNotFound, "not_found")
}
