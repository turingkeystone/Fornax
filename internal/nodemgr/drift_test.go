package nodemgr

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

func assertJobsErr(t *testing.T, err error, kind error, reason string) {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Fatalf("错误应为 %v，得到 %v", kind, err)
	}
	if reason != "" && jobs.Reason(err) != reason {
		t.Fatalf("reason 应为 %s，得到 %s", reason, jobs.Reason(err))
	}
}

// 采纳实际：更新实例期望配置 + config_version 递增 + 漂移 resolved（单事务）。
func TestDriftAdoptActualInstance(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	driftID := f.insertDrift(t, nodeID, "instance", inst,
		json.RawMessage(`{"cpu_limit":2}`), json.RawMessage(`{"cpu_limit":4,"root_disk":{"size_bytes":10737418240}}`))

	var versionBefore int64
	if err := f.st.Pool().QueryRow(ctx, `SELECT config_version FROM instances WHERE id=$1`, inst).Scan(&versionBefore); err != nil {
		t.Fatal(err)
	}
	updated, jobID, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "adopt_actual")
	if err != nil {
		t.Fatalf("采纳实际: %v", err)
	}
	if jobID != nil {
		t.Fatal("采纳实际不应产生任务")
	}
	if updated.Status != "resolved" || updated.Resolution == nil || *updated.Resolution != "adopt_actual" {
		t.Fatalf("漂移应 resolved/adopt_actual: %+v", updated)
	}
	var desired json.RawMessage
	var versionAfter int64
	if err := f.st.Pool().QueryRow(ctx, `SELECT desired_config, config_version FROM instances WHERE id=$1`, inst).Scan(&desired, &versionAfter); err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	_ = json.Unmarshal(desired, &cfg)
	if cfg["cpu_limit"] != float64(4) {
		t.Fatalf("期望配置应采纳实际 cpu_limit=4: %s", desired)
	}
	if versionAfter != versionBefore+1 {
		t.Fatalf("config_version 应递增: %d → %d", versionBefore, versionAfter)
	}
}

// 采纳实际：卷容量取自 actual_snapshot.size_bytes。
func TestDriftAdoptActualVolume(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	pool := f.mustPool(t, nodeID)
	vol := f.mustVolume(t, proj, nodeID, pool)
	driftID := f.insertDrift(t, nodeID, "volume", vol,
		json.RawMessage(`{"size_bytes":1073741824}`), json.RawMessage(`{"size_bytes":2147483648}`))
	if _, _, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "adopt_actual"); err != nil {
		t.Fatalf("采纳实际: %v", err)
	}
	var size int64
	if err := f.st.Pool().QueryRow(ctx, `SELECT size_bytes FROM volumes WHERE id=$1`, vol).Scan(&size); err != nil {
		t.Fatal(err)
	}
	if size != 2147483648 {
		t.Fatalf("卷容量应采纳实际: %d", size)
	}
}

// 恢复期望：受理 drift_restore 任务（冲突键/期望变更）+ 漂移 resolved + resolution_job_id。
func TestDriftRestoreDesiredInstance(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	driftID := f.insertDrift(t, nodeID, "instance", inst,
		json.RawMessage(`{"cpu_limit":2}`), json.RawMessage(`{"cpu_limit":4}`))

	updated, jobID, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "restore_desired")
	if err != nil {
		t.Fatalf("恢复期望: %v", err)
	}
	if jobID == nil {
		t.Fatal("恢复期望应产生任务")
	}
	if updated.Resolution == nil || *updated.Resolution != "restore_desired" || updated.ResolutionJobID == nil || *updated.ResolutionJobID != *jobID {
		t.Fatalf("漂移应 resolved/restore_desired 且关联任务: %+v", updated)
	}
	job, err := f.st.GetJob(ctx, *jobID)
	if err != nil {
		t.Fatal(err)
	}
	if job.Kind != KindDriftRestore || job.TargetKind != "instance" || job.TargetID == nil || *job.TargetID != inst {
		t.Fatalf("恢复任务种类/目标不符: %+v", job)
	}
	if job.Status != store.JobQueued {
		t.Fatalf("恢复任务应入队: %s", job.Status)
	}
	locks, err := f.st.ListJobLocks(ctx, *jobID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range locks {
		if l.ResourceKey == "instance:"+inst.String() {
			found = true
		}
	}
	if !found {
		t.Fatalf("恢复任务应持有实例冲突键: %+v", locks)
	}
	var desired map[string]any
	_ = json.Unmarshal(job.DesiredChanges, &desired)
	if desired["cpu_limit"] != float64(2) {
		t.Fatalf("恢复任务期望变更应为当前期望配置: %s", job.DesiredChanges)
	}
}

// 恢复期望要求节点接受写入；离线拒绝。采纳实际不要求节点在线。
func TestDriftRestoreRequiresOnlineAdoptDoesNot(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t) // 默认 offline（InsertNode 初始 offline）
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")

	driftRestore := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{"cpu_limit":2}`), json.RawMessage(`{"cpu_limit":4}`))
	_, _, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftRestore, "restore_desired")
	assertJobsErr(t, err, jobs.ErrNodeUnavailable, "node_offline")

	driftAdopt := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{"cpu_limit":2}`), json.RawMessage(`{"cpu_limit":8}`))
	if _, _, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftAdopt, "adopt_actual"); err != nil {
		t.Fatalf("离线节点采纳实际应允许: %v", err)
	}
}

// 授权：平台管理员或资源 resize 授权；仅 view 授权拒绝处置。
func TestDriftResolveAuthorization(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	owner := f.mustUser(t)
	proj := f.mustProject(t, nodeID, owner)
	inst := f.mustInstance(t, proj, nodeID, "running")

	// 无任何授权用户 → forbidden。
	nobody := f.mustUser(t)
	d1 := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"cpu_limit":4}`))
	_, _, err := f.driftSvc.Resolve(ctx, nobody, nodeID, d1, "restore_desired")
	assertJobsErr(t, err, jobs.ErrForbidden, "no_grant")

	// 仅 view 授权 → 处置 forbidden。
	viewer := f.mustUser(t)
	f.grantInstance(t, viewer, inst, store.PermissionView)
	_, _, err = f.driftSvc.Resolve(ctx, viewer, nodeID, d1, "restore_desired")
	assertJobsErr(t, err, jobs.ErrForbidden, "no_grant")

	// 实例 resize 授权 → 允许（相应资源授权）。
	resizer := f.mustUser(t)
	f.grantInstance(t, resizer, inst, store.PermissionResize)
	if _, _, err := f.driftSvc.Resolve(ctx, resizer, nodeID, d1, "restore_desired"); err != nil {
		t.Fatalf("资源 resize 授权应允许处置: %v", err)
	}
}

// 已处置漂移再处置 → invalid_transition；跨节点 → not_found；非法 resolution → invalid。
func TestDriftResolveEdgeCases(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	driftID := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"cpu_limit":4}`))

	// 非法 resolution。
	_, _, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "bogus")
	assertJobsErr(t, err, jobs.ErrInvalid, "invalid_resolution")

	// 跨节点漂移 → not_found。
	otherNode := f.mustNode(t)
	_, _, err = f.driftSvc.Resolve(ctx, admin, otherNode, driftID, "adopt_actual")
	assertJobsErr(t, err, jobs.ErrNotFound, "drift_not_found")

	// 采纳后已 resolved，再处置 → invalid_transition。
	if _, _, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "adopt_actual"); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "adopt_actual")
	if !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("已处置应 invalid_transition，得到 %v", err)
	}
}

// 恢复期望资源冲突：实例锁被未决任务持有 → resource_conflict。
func TestDriftRestoreResourceConflict(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	f.readyNodeSQL(t, nodeID)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	// 既有未决任务持有实例锁。
	f.enqueueJob(t, nodeID, jobs.KindInstancePower, []string{"instance:" + inst.String()})
	driftID := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"cpu_limit":4}`))
	_, _, err := f.driftSvc.Resolve(ctx, admin, nodeID, driftID, "restore_desired")
	assertJobsErr(t, err, jobs.ErrConflict, "resource_locked")
	// 冲突回滚：漂移仍 open。
	d, _ := f.st.DriftByID(ctx, driftID)
	if d.Status != "open" {
		t.Fatalf("冲突应回滚处置，漂移仍 open: %s", d.Status)
	}
}

// 列表可见性：管理员全量；仅 view 授权用户可见对应资源漂移；其他种类仅管理员可见。
func TestDriftListVisibility(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	proj := f.mustProject(t, nodeID, admin)
	inst := f.mustInstance(t, proj, nodeID, "running")
	otherInst := f.mustInstance(t, proj, nodeID, "running")
	d1 := f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"a":1}`))
	f.insertDrift(t, nodeID, "instance", otherInst, json.RawMessage(`{}`), json.RawMessage(`{"a":2}`))

	// 管理员见全部（2 条）。
	all, err := f.driftSvc.List(ctx, admin, nodeID, "open")
	if err != nil || len(all) != 2 {
		t.Fatalf("管理员应见 2 条: %d %v", len(all), err)
	}
	// 仅 inst view 授权用户只见 d1。
	viewer := f.mustUser(t)
	f.grantInstance(t, viewer, inst, store.PermissionView)
	visible, err := f.driftSvc.List(ctx, viewer, nodeID, "open")
	if err != nil || len(visible) != 1 || visible[0].ID != d1 {
		t.Fatalf("view 用户应只见对应资源漂移: %+v %v", visible, err)
	}
	// 无授权用户见空集。
	nobody := f.mustUser(t)
	empty, err := f.driftSvc.List(ctx, nobody, nodeID, "open")
	if err != nil || len(empty) != 0 {
		t.Fatalf("无授权用户应见空集: %+v %v", empty, err)
	}
	// 节点不存在 → not_found。
	_, err = f.driftSvc.List(ctx, admin, uuid.New(), "open")
	assertJobsErr(t, err, jobs.ErrNotFound, "node_not_found")
}
