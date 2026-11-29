package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 受理校验矩阵逐条（docs/specs/F05-jobs.md §2）：
// 权限拒绝 / 节点离线 / 归属不符 / 前置不满足 / 卷已关联 / 独占冲突 / 容器数上限，
// 以及原子性（受理失败不留任务/期望变更/锁）。

func TestAcceptInstanceCreateSuccess(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol
	cpu := int64(2)
	mem := int64(2147483648)
	p.CPULimit = &cpu
	p.MemoryLimitBytes = &mem

	res, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("受理创建: %v", err)
	}
	if res.Replayed {
		t.Fatal("首次受理不应重放")
	}
	job := res.Job
	if job.Kind != KindInstanceCreate || job.Status != store.JobQueued {
		t.Fatalf("任务种类/状态非法: %s %s", job.Kind, job.Status)
	}
	if job.TargetID == nil || job.NodeID == nil || *job.NodeID != f.node {
		t.Fatal("任务目标/节点登记非法")
	}

	// 期望变更与任务同事务落库：实例登记 pending + 期望配置 + created_job_id。
	inst, err := st.InstanceDetailByID(ctx, *job.TargetID)
	if err != nil {
		t.Fatalf("实例登记: %v", err)
	}
	if inst.LifecycleState != "pending" || inst.ConfigVersion != 1 {
		t.Fatalf("实例初始状态/版本非法: %s %d", inst.LifecycleState, inst.ConfigVersion)
	}
	if inst.CreatedJobID == nil || *inst.CreatedJobID != job.ID {
		t.Fatal("created_job_id 未指向创建任务")
	}
	var cfg InstanceDesiredConfig
	if err := json.Unmarshal(inst.DesiredConfig, &cfg); err != nil {
		t.Fatalf("解析期望配置: %v", err)
	}
	if cfg.Image == nil || cfg.Image.Fingerprint != "fp-test" || cfg.RootDisk == nil ||
		cfg.RootDisk.PoolID == nil || *cfg.RootDisk.PoolID != f.pool ||
		cfg.CPULimit == nil || *cfg.CPULimit != 2 {
		t.Fatalf("期望配置内容非法: %s", inst.DesiredConfig)
	}

	// 卷关联在受理事务内写入（attaching）。
	state, attached := volumeState(t, st, vol)
	if state != "attaching" || attached == nil || *attached != inst.ID {
		t.Fatalf("卷关联非法: %s %v", state, attached)
	}

	// 资源锁：instance + project:create + volume。
	locks, err := st.ListJobLocks(ctx, job.ID)
	if err != nil {
		t.Fatalf("读取锁: %v", err)
	}
	want := map[string]bool{instanceKey(inst.ID): false, projectCreateKey(f.project): false, volumeKey(vol): false}
	for _, l := range locks {
		if _, ok := want[l.ResourceKey]; ok {
			want[l.ResourceKey] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("缺少资源锁 %s", k)
		}
	}
	assertLocksPending(t, st, job.ID, true)
}

func TestAcceptInstanceCreateValidationMatrix(t *testing.T) {
	ctx := context.Background()

	t.Run("无权限", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		other := mustUser(t, st) // 无任何授权
		_, err := svc.AcceptInstanceCreate(ctx, other, f.createParams(), "")
		assertErrKind(t, err, ErrForbidden, "no_grant")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("节点离线", func(t *testing.T) {
		for _, field := range []struct{ name, value string }{
			{"connection_status", "offline"},
			{"state", "disabled"},
			{"sync_status", "syncing"},
		} {
			t.Run(field.name, func(t *testing.T) {
				svc, st := newTestService(t)
				f := newCreateFixture(t, st)
				setNodeField(t, st, f.node, field.name, field.value)
				_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
				assertErrKind(t, err, ErrNodeUnavailable, "node_unavailable")
				assertNoJobs(t, st)
				assertNoPendingLocks(t, st)
			})
		}
	})

	t.Run("镜像来源不受信任", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		if _, err := st.Pool().Exec(ctx, "UPDATE image_sources SET enabled = false WHERE id = $1", f.source); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
		assertErrKind(t, err, ErrPrecondition, "image_not_trusted")
		assertNoJobs(t, st)
	})

	t.Run("镜像来源不存在", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		p := f.createParams()
		p.Image.SourceID = uuid.New()
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrNotFound, "image_source_not_found")
	})

	t.Run("架构不匹配", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		p := f.createParams()
		p.Image.Architecture = "aarch64"
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrPrecondition, "architecture_mismatch")
		assertNoJobs(t, st)
	})

	t.Run("节点架构未知", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		if _, err := st.Pool().Exec(ctx, "UPDATE nodes SET capabilities = '{}'::jsonb WHERE id = $1", f.node); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
		assertErrKind(t, err, ErrPrecondition, "node_architecture_unknown")
	})

	t.Run("卷归属不符", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		otherUser := mustUser(t, st)
		otherProject := mustProject(t, st, f.node, otherUser)
		vol := mustVolume(t, st, otherProject, f.node, f.pool)
		p := f.createParams()
		p.VolumeID = &vol
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrPrecondition, "volume_project_mismatch")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("卷未创建完成", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		if _, err := st.Pool().Exec(ctx, "UPDATE volumes SET state = 'creating' WHERE id = $1", vol); err != nil {
			t.Fatal(err)
		}
		p := f.createParams()
		p.VolumeID = &vol
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrPrecondition, "volume_not_available")
	})

	t.Run("卷已关联", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		other := mustInstance(t, st, f.project, f.node, "stopped")
		attachVolume(t, st, vol, other)
		p := f.createParams()
		p.VolumeID = &vol
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrPrecondition, "volume_attached")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("存储池归属不符", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		otherNode := mustNode(t, st)
		otherPool := mustPool(t, st, otherNode)
		p := f.createParams()
		p.RootDisk.PoolID = &otherPool
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrPrecondition, "pool_node_mismatch")
	})

	t.Run("无默认根盘池", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		if _, err := st.Pool().Exec(ctx, "UPDATE storage_pools SET is_default_root = false WHERE id = $1", f.pool); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
		assertErrKind(t, err, ErrPrecondition, "no_default_root_pool")
	})

	t.Run("容器数上限", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		setInstanceLimit(t, st, f.project, 1)
		mustInstance(t, st, f.project, f.node, "running")
		_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
		assertErrKind(t, err, ErrQuota, "instance_limit")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("参数非法", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		bad := f.createParams()
		bad.Name = "非法名称"
		_, err := svc.AcceptInstanceCreate(ctx, f.user, bad, "")
		assertErrKind(t, err, ErrInvalid, "invalid_name")

		bad = f.createParams()
		bad.RootDisk.SizeBytes = 0
		_, err = svc.AcceptInstanceCreate(ctx, f.user, bad, "")
		assertErrKind(t, err, ErrInvalid, "invalid_root_disk")

		zero := int64(0)
		bad = f.createParams()
		bad.CPULimit = &zero
		_, err = svc.AcceptInstanceCreate(ctx, f.user, bad, "")
		assertErrKind(t, err, ErrInvalid, "invalid_cpu_limit")
		assertNoJobs(t, st)
	})

	t.Run("同名创建被冲突控制拒绝", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		p := f.createParams()
		first, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
		if err != nil {
			t.Fatalf("首次受理: %v", err)
		}
		// 同 Project 创建由 project:<id>:create 冲突键串行化，同名再次受理被拒。
		_, err = svc.AcceptInstanceCreate(ctx, f.user, p, "")
		assertErrKind(t, err, ErrConflict, "")
		if n := countRows(t, st, "jobs"); n != 1 {
			t.Fatalf("应只有首个任务，得到 %d", n)
		}
		if n := countRows(t, st, "instances"); n != 1 {
			t.Fatalf("应只有首个实例，得到 %d", n)
		}
		assertLocksPending(t, st, first.Job.ID, true)
	})

	t.Run("卷名称重复原子回滚", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		name := "vol-" + uuid.NewString()[:8]
		vp := VolumeCreateParams{ProjectID: f.project, Name: name, PoolID: f.pool, SizeBytes: 1073741824}
		first, err := svc.AcceptVolumeCreate(ctx, f.user, vp, "")
		if err != nil {
			t.Fatalf("首次建卷: %v", err)
		}
		// 同名再次建卷：锁键不同（新卷 ID），受理事务内唯一冲突 → 整体回滚，
		// 不留第二个任务/期望变更/锁。
		_, err = svc.AcceptVolumeCreate(ctx, f.user, vp, "")
		assertErrKind(t, err, ErrConflict, "")
		if n := countRows(t, st, "jobs"); n != 1 {
			t.Fatalf("应只有首个任务，得到 %d", n)
		}
		if n := countRows(t, st, "volumes"); n != 1 {
			t.Fatalf("应只有首个卷，得到 %d", n)
		}
		assertLocksPending(t, st, first.Job.ID, true)
		var pending int
		if err := st.Pool().QueryRow(ctx,
			"SELECT count(*) FROM job_resource_locks WHERE released_at IS NULL").Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 1 {
			t.Fatalf("应只留首个任务的锁，得到 %d", pending)
		}
	})

	t.Run("资源锁冲突", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		inst := mustInstance(t, st, f.project, f.node, "running")
		grantInstance(t, st, f.user, inst, store.PermissionPower)
		first, err := svc.AcceptInstancePower(ctx, f.user, inst, "stop", "")
		if err != nil {
			t.Fatalf("首次受理: %v", err)
		}
		// 同实例第二个操作：instance 冲突键被未决任务持有。
		_, err = svc.AcceptInstancePower(ctx, f.user, inst, "stop", "")
		assertErrKind(t, err, ErrConflict, "resource_locked")
		var e *Error
		if !errors.As(err, &e) || len(e.Keys) == 0 {
			t.Fatal("冲突应给出资源键")
		}
		if n := countRows(t, st, "jobs"); n != 1 {
			t.Fatalf("冲突受理不应留任务，得到 %d", n)
		}
		assertLocksPending(t, st, first.Job.ID, true)
	})

	t.Run("创建占用卷后不可再选", func(t *testing.T) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		p := f.createParams()
		p.VolumeID = &vol
		if _, err := svc.AcceptInstanceCreate(ctx, f.user, p, ""); err != nil {
			t.Fatalf("首次受理: %v", err)
		}
		// 首个创建已在受理事务内关联该卷（attaching），再次选择被前置校验拒绝。
		p2 := f.createParams()
		p2.VolumeID = &vol
		_, err := svc.AcceptInstanceCreate(ctx, f.user, p2, "")
		assertErrKind(t, err, ErrPrecondition, "volume_attached")
		// 首个创建的 3 把锁（instance/project:create/volume）保留，失败受理不新增。
		assertNoPendingLocksFor(t, st, 3)
	})
}

func TestAcceptInstanceDeleteMatrix(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T, lifecycle string) (*Service, *store.Store, uuid.UUID, uuid.UUID, uuid.UUID) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, lifecycle)
		grantInstance(t, st, user, inst, store.PermissionInstanceDelete)
		return svc, st, user, node, inst
	}

	t.Run("成功并锁定关联卷", func(t *testing.T) {
		svc, st, user, node, inst := setup(t, "stopped")
		pool := mustPool(t, st, node)
		proj, _ := st.InstanceByID(ctx, inst)
		vol := mustVolume(t, st, proj.ProjectID, node, pool)
		attachVolume(t, st, vol, inst)
		res, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
		if err != nil {
			t.Fatalf("受理删除: %v", err)
		}
		if res.Job.Kind != KindInstanceDelete {
			t.Fatalf("种类非法: %s", res.Job.Kind)
		}
		locks, _ := st.ListJobLocks(ctx, res.Job.ID)
		if len(locks) != 2 {
			t.Fatalf("删除应锁定实例与关联卷，得到 %d 锁", len(locks))
		}
		// 受理不改生命周期（确认时推进）。
		if got := instanceLifecycle(t, st, inst); got != "stopped" {
			t.Fatalf("受理不应推进生命周期: %s", got)
		}
	})

	t.Run("无删除授权", func(t *testing.T) {
		svc, st, user, node, inst := setup(t, "running")
		ref, err := st.InstanceByID(ctx, inst)
		if err != nil {
			t.Fatal(err)
		}
		// 另一实例仅 power，不含 instance_delete（模板不隐含删除）。
		other := mustInstance(t, st, ref.ProjectID, node, "running")
		grantInstance(t, st, user, other, store.PermissionPower)
		_, err = svc.AcceptInstanceDelete(ctx, user, other, "")
		assertErrKind(t, err, ErrForbidden, "no_grant")
		assertNoJobs(t, st)
	})

	t.Run("前置状态不满足", func(t *testing.T) {
		svc, st, user, _, inst := setup(t, "creating")
		_, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
		assertErrKind(t, err, ErrPrecondition, "instance_state_invalid")
		assertNoJobs(t, st)
	})

	t.Run("节点离线", func(t *testing.T) {
		svc, st, user, node, inst := setup(t, "running")
		setNodeField(t, st, node, "connection_status", "offline")
		_, err := svc.AcceptInstanceDelete(ctx, user, inst, "")
		assertErrKind(t, err, ErrNodeUnavailable, "node_unavailable")
	})

	t.Run("实例不存在", func(t *testing.T) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		_, err := svc.AcceptInstanceDelete(ctx, user, uuid.New(), "")
		assertErrKind(t, err, ErrNotFound, "target_not_found")
	})
}

func TestAcceptInstancePowerMatrix(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T, lifecycle string) (*Service, *store.Store, uuid.UUID, uuid.UUID) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, lifecycle)
		grantInstance(t, st, user, inst, store.PermissionPower)
		return svc, st, user, inst
	}

	cases := []struct {
		action, lifecycle string
		ok                bool
	}{
		{"start", "stopped", true},
		{"start", "running", false},
		{"stop", "running", true},
		{"stop", "stopped", false},
		{"restart", "running", true},
		{"restart", "stopped", false},
	}
	for _, c := range cases {
		t.Run(c.action+"_"+c.lifecycle, func(t *testing.T) {
			svc, st, user, inst := setup(t, c.lifecycle)
			res, err := svc.AcceptInstancePower(ctx, user, inst, c.action, "")
			if c.ok {
				if err != nil {
					t.Fatalf("受理 %s: %v", c.action, err)
				}
				if res.Job.Kind != KindInstancePower {
					t.Fatalf("种类非法: %s", res.Job.Kind)
				}
			} else {
				assertErrKind(t, err, ErrPrecondition, "instance_state_invalid")
				assertNoJobs(t, st)
			}
		})
	}

	t.Run("未知动作", func(t *testing.T) {
		svc, _, user, inst := setup(t, "running")
		_, err := svc.AcceptInstancePower(ctx, user, inst, "hibernate", "")
		assertErrKind(t, err, ErrInvalid, "invalid_action")
	})

	t.Run("无power授权", func(t *testing.T) {
		svc, st, _, inst := setup(t, "stopped")
		other := mustUser(t, st)
		_, err := svc.AcceptInstancePower(ctx, other, inst, "start", "")
		assertErrKind(t, err, ErrForbidden, "no_grant")
	})

	t.Run("start锁定关联卷", func(t *testing.T) {
		svc, st, user, inst := setup(t, "stopped")
		ref, _ := st.InstanceByID(ctx, inst)
		pool := mustPool(t, st, ref.NodeID)
		vol := mustVolume(t, st, ref.ProjectID, ref.NodeID, pool)
		attachVolume(t, st, vol, inst)
		res, err := svc.AcceptInstancePower(ctx, user, inst, "start", "")
		if err != nil {
			t.Fatal(err)
		}
		locks, _ := st.ListJobLocks(ctx, res.Job.ID)
		if len(locks) != 2 {
			t.Fatalf("start 应锁定实例与卷，得到 %d", len(locks))
		}
	})
}

func TestAcceptInstanceRebuildMatrix(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T, lifecycle string) (*Service, *store.Store, uuid.UUID, uuid.UUID) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, lifecycle)
		grantInstance(t, st, user, inst, store.PermissionPower)
		return svc, st, user, inst
	}

	t.Run("停机成功", func(t *testing.T) {
		svc, _, user, inst := setup(t, "stopped")
		res, err := svc.AcceptInstanceRebuild(ctx, user, inst, "")
		if err != nil {
			t.Fatalf("受理重建: %v", err)
		}
		if res.Job.Kind != KindInstanceRebuild {
			t.Fatalf("种类非法: %s", res.Job.Kind)
		}
		var dc map[string]any
		_ = json.Unmarshal(res.Job.DesiredChanges, &dc)
		if dc["lifecycle_after"] != "stopped" || dc["image"] == nil {
			t.Fatalf("重建期望变更非法: %s", res.Job.DesiredChanges)
		}
	})

	t.Run("运行中拒绝", func(t *testing.T) {
		svc, st, user, inst := setup(t, "running")
		_, err := svc.AcceptInstanceRebuild(ctx, user, inst, "")
		assertErrKind(t, err, ErrPrecondition, "instance_not_stopped")
		assertNoJobs(t, st)
	})

	t.Run("无镜像记录", func(t *testing.T) {
		svc, st, user, inst := setup(t, "stopped")
		if _, err := st.Pool().Exec(ctx, "UPDATE instances SET desired_config = '{}'::jsonb WHERE id = $1", inst); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AcceptInstanceRebuild(ctx, user, inst, "")
		assertErrKind(t, err, ErrPrecondition, "no_image_record")
	})
}

func TestAcceptInstanceResizeMatrix(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T, lifecycle string) (*Service, *store.Store, uuid.UUID, uuid.UUID) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, lifecycle)
		grantInstance(t, st, user, inst, store.PermissionResize)
		return svc, st, user, inst
	}

	t.Run("CPU内存在线调整", func(t *testing.T) {
		svc, st, user, inst := setup(t, "running")
		cpu := int64(4)
		res, err := svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{CPULimit: &cpu}, "")
		if err != nil {
			t.Fatalf("受理调整: %v", err)
		}
		// 期望配置与 config_version 递增同事务落库；生命周期不变。
		detail, _ := st.InstanceDetailByID(ctx, inst)
		if detail.ConfigVersion != 2 {
			t.Fatalf("config_version 应递增: %d", detail.ConfigVersion)
		}
		var cfg InstanceDesiredConfig
		_ = json.Unmarshal(detail.DesiredConfig, &cfg)
		if cfg.CPULimit == nil || *cfg.CPULimit != 4 {
			t.Fatalf("期望配置未更新: %s", detail.DesiredConfig)
		}
		if detail.LifecycleState != "running" {
			t.Fatal("受理不应推进生命周期")
		}
		locks, _ := st.ListJobLocks(ctx, res.Job.ID)
		if len(locks) != 1 {
			t.Fatalf("CPU 调整只锁实例，得到 %d", len(locks))
		}
	})

	t.Run("磁盘运行中拒绝", func(t *testing.T) {
		svc, st, user, inst := setup(t, "running")
		size := int64(21474836480)
		_, err := svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{RootDiskSizeBytes: &size}, "")
		assertErrKind(t, err, ErrPrecondition, "instance_not_stopped")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("磁盘停机调整并锁卷", func(t *testing.T) {
		svc, st, user, inst := setup(t, "stopped")
		ref, _ := st.InstanceByID(ctx, inst)
		pool := mustPool(t, st, ref.NodeID)
		vol := mustVolume(t, st, ref.ProjectID, ref.NodeID, pool)
		attachVolume(t, st, vol, inst)
		size := int64(21474836480)
		res, err := svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{RootDiskSizeBytes: &size}, "")
		if err != nil {
			t.Fatalf("受理磁盘调整: %v", err)
		}
		locks, _ := st.ListJobLocks(ctx, res.Job.ID)
		if len(locks) != 2 {
			t.Fatalf("磁盘调整应锁实例与卷，得到 %d", len(locks))
		}
	})

	t.Run("无变更与非法值", func(t *testing.T) {
		svc, _, user, inst := setup(t, "running")
		_, err := svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{}, "")
		assertErrKind(t, err, ErrInvalid, "no_change")
		zero := int64(0)
		_, err = svc.AcceptInstanceResize(ctx, user, inst, InstanceResizeParams{CPULimit: &zero}, "")
		assertErrKind(t, err, ErrInvalid, "invalid_limit")
	})

	t.Run("无resize授权", func(t *testing.T) {
		svc, st, _, inst := setup(t, "running")
		other := mustUser(t, st)
		cpu := int64(4)
		_, err := svc.AcceptInstanceResize(ctx, other, inst, InstanceResizeParams{CPULimit: &cpu}, "")
		assertErrKind(t, err, ErrForbidden, "no_grant")
	})
}

func TestAcceptVolumeMatrix(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T) (*Service, *store.Store, createFixture) {
		svc, st := newTestService(t)
		f := newCreateFixture(t, st)
		return svc, st, f
	}

	t.Run("创建成功", func(t *testing.T) {
		svc, st, f := setup(t)
		res, err := svc.AcceptVolumeCreate(ctx, f.user, VolumeCreateParams{
			ProjectID: f.project, Name: "vol-" + uuid.NewString()[:8], PoolID: f.pool, SizeBytes: 1073741824,
		}, "")
		if err != nil {
			t.Fatalf("受理建卷: %v", err)
		}
		vol, err := st.VolumeDetailByID(ctx, *res.Job.TargetID)
		if err != nil {
			t.Fatalf("卷登记: %v", err)
		}
		if vol.State != "pending" || vol.ConfigVersion != 1 || vol.SizeBytes != 1073741824 {
			t.Fatalf("卷初始登记非法: %+v", vol)
		}
		assertLocksPending(t, st, res.Job.ID, true)
	})

	t.Run("创建无卷管理授权", func(t *testing.T) {
		svc, st, f := setup(t)
		other := mustUser(t, st)
		_, err := svc.AcceptVolumeCreate(ctx, other, VolumeCreateParams{
			ProjectID: f.project, Name: "vol-x", PoolID: f.pool, SizeBytes: 1073741824,
		}, "")
		assertErrKind(t, err, ErrForbidden, "no_grant")
		assertNoJobs(t, st)
	})

	t.Run("创建池归属不符", func(t *testing.T) {
		svc, st, f := setup(t)
		otherNode := mustNode(t, st)
		otherPool := mustPool(t, st, otherNode)
		_, err := svc.AcceptVolumeCreate(ctx, f.user, VolumeCreateParams{
			ProjectID: f.project, Name: "vol-x", PoolID: otherPool, SizeBytes: 1073741824,
		}, "")
		assertErrKind(t, err, ErrPrecondition, "pool_node_mismatch")
	})

	t.Run("删除成功", func(t *testing.T) {
		svc, st, f := setup(t)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		res, err := svc.AcceptVolumeDelete(ctx, f.user, vol, "")
		if err != nil {
			t.Fatalf("受理删卷: %v", err)
		}
		if res.Job.Kind != KindVolumeDelete {
			t.Fatalf("种类非法: %s", res.Job.Kind)
		}
	})

	t.Run("删除已关联卷拒绝", func(t *testing.T) {
		svc, st, f := setup(t)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		inst := mustInstance(t, st, f.project, f.node, "stopped")
		attachVolume(t, st, vol, inst)
		_, err := svc.AcceptVolumeDelete(ctx, f.user, vol, "")
		assertErrKind(t, err, ErrPrecondition, "volume_attached")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("删除非available卷拒绝", func(t *testing.T) {
		svc, st, f := setup(t)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		if _, err := st.Pool().Exec(ctx, "UPDATE volumes SET state = 'creating' WHERE id = $1", vol); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AcceptVolumeDelete(ctx, f.user, vol, "")
		assertErrKind(t, err, ErrPrecondition, "volume_state_invalid")
	})

	t.Run("调整未关联卷", func(t *testing.T) {
		svc, st, f := setup(t)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		res, err := svc.AcceptVolumeResize(ctx, f.user, vol, VolumeResizeParams{SizeBytes: 2147483648}, "")
		if err != nil {
			t.Fatalf("受理卷调整: %v", err)
		}
		detail, _ := st.VolumeDetailByID(ctx, vol)
		if detail.SizeBytes != 2147483648 || detail.ConfigVersion != 2 {
			t.Fatalf("期望容量应同事务更新: %+v", detail)
		}
		assertLocksPending(t, st, res.Job.ID, true)
	})

	t.Run("调整已关联卷需实例停机", func(t *testing.T) {
		svc, st, f := setup(t)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		inst := mustInstance(t, st, f.project, f.node, "running")
		attachVolume(t, st, vol, inst)
		_, err := svc.AcceptVolumeResize(ctx, f.user, vol, VolumeResizeParams{SizeBytes: 2147483648}, "")
		assertErrKind(t, err, ErrPrecondition, "instance_not_stopped")
		assertNoJobs(t, st)

		// 停机后放开，且同时锁定实例与卷。
		if _, err := st.Pool().Exec(ctx, "UPDATE instances SET lifecycle_state = 'stopped' WHERE id = $1", inst); err != nil {
			t.Fatal(err)
		}
		res, err := svc.AcceptVolumeResize(ctx, f.user, vol, VolumeResizeParams{SizeBytes: 2147483648}, "")
		if err != nil {
			t.Fatalf("停机后受理: %v", err)
		}
		locks, _ := st.ListJobLocks(ctx, res.Job.ID)
		if len(locks) != 2 {
			t.Fatalf("应锁卷与实例，得到 %d", len(locks))
		}
	})

	t.Run("调整容量未变化", func(t *testing.T) {
		svc, st, f := setup(t)
		vol := mustVolume(t, st, f.project, f.node, f.pool)
		_, err := svc.AcceptVolumeResize(ctx, f.user, vol, VolumeResizeParams{SizeBytes: 1073741824}, "")
		assertErrKind(t, err, ErrInvalid, "no_change")
	})
}

func TestAcceptGPUMatrix(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T, exclusive bool) (*Service, *store.Store, uuid.UUID, uuid.UUID, uuid.UUID) {
		svc, st := newTestService(t)
		user := mustUser(t, st)
		node := mustNode(t, st)
		proj := mustProject(t, st, node, user)
		inst := mustInstance(t, st, proj, node, "running")
		grantInstance(t, st, user, inst, store.PermissionResize)
		g := mustGPU(t, st, node, exclusive)
		return svc, st, user, inst, g
	}

	t.Run("附加成功不立即登记分配", func(t *testing.T) {
		svc, st, user, inst, g := setup(t, false)
		res, err := svc.AcceptGPUAttach(ctx, user, inst, g, "")
		if err != nil {
			t.Fatalf("受理 GPU 附加: %v", err)
		}
		if res.Job.Kind != KindGPUAssign {
			t.Fatalf("种类非法: %s", res.Job.Kind)
		}
		// 分配关系在确认成功后登记（受理只锁资源）。
		if n := countRows(t, st, "gpu_assignments"); n != 0 {
			t.Fatalf("受理不应登记分配，得到 %d", n)
		}
		locks, _ := st.ListJobLocks(ctx, res.Job.ID)
		if len(locks) != 2 {
			t.Fatalf("应锁实例与 GPU，得到 %d", len(locks))
		}
	})

	t.Run("独占冲突", func(t *testing.T) {
		svc, st, user, inst, g := setup(t, true)
		other := mustInstance(t, st, mustProjectOf(t, st, inst), nodeOf(t, st, inst), "running")
		if _, err := st.CreateGPUAssignment(ctx, g, other); err != nil {
			t.Fatalf("预置独占分配: %v", err)
		}
		_, err := svc.AcceptGPUAttach(ctx, user, inst, g, "")
		assertErrKind(t, err, ErrConflict, "gpu_exclusive")
		assertNoJobs(t, st)
		assertNoPendingLocks(t, st)
	})

	t.Run("重复附加", func(t *testing.T) {
		svc, st, user, inst, g := setup(t, false)
		if _, err := st.CreateGPUAssignment(ctx, g, inst); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AcceptGPUAttach(ctx, user, inst, g, "")
		assertErrKind(t, err, ErrPrecondition, "gpu_already_assigned")
	})

	t.Run("GPU跨节点", func(t *testing.T) {
		svc, st, user, inst, _ := setup(t, false)
		otherNode := mustNode(t, st)
		otherGPU := mustGPU(t, st, otherNode, false)
		_, err := svc.AcceptGPUAttach(ctx, user, inst, otherGPU, "")
		assertErrKind(t, err, ErrPrecondition, "gpu_node_mismatch")
	})

	t.Run("无resize授权", func(t *testing.T) {
		svc, st, _, inst, g := setup(t, false)
		other := mustUser(t, st)
		_, err := svc.AcceptGPUAttach(ctx, other, inst, g, "")
		assertErrKind(t, err, ErrForbidden, "no_grant")
	})

	t.Run("移除成功", func(t *testing.T) {
		svc, st, user, inst, g := setup(t, false)
		if _, err := st.CreateGPUAssignment(ctx, g, inst); err != nil {
			t.Fatal(err)
		}
		res, err := svc.AcceptGPUDetach(ctx, user, inst, g, "")
		if err != nil {
			t.Fatalf("受理 GPU 移除: %v", err)
		}
		if res.Job.Kind != KindGPUUnassign {
			t.Fatalf("种类非法: %s", res.Job.Kind)
		}
	})

	t.Run("移除未分配拒绝", func(t *testing.T) {
		svc, st, user, inst, g := setup(t, false)
		_, err := svc.AcceptGPUDetach(ctx, user, inst, g, "")
		assertErrKind(t, err, ErrPrecondition, "gpu_not_assigned")
		assertNoJobs(t, st)
	})
}

// mustProjectOf / nodeOf 读取实例归属（测试布置用）。
func mustProjectOf(t *testing.T, st *store.Store, inst uuid.UUID) uuid.UUID {
	t.Helper()
	ref, err := st.InstanceByID(context.Background(), inst)
	if err != nil {
		t.Fatal(err)
	}
	return ref.ProjectID
}

func nodeOf(t *testing.T, st *store.Store, inst uuid.UUID) uuid.UUID {
	t.Helper()
	ref, err := st.InstanceByID(context.Background(), inst)
	if err != nil {
		t.Fatal(err)
	}
	return ref.NodeID
}

func TestAcceptIdempotency(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	p := f.createParams()

	first, err := svc.AcceptInstanceCreate(ctx, f.user, p, "key-1")
	if err != nil {
		t.Fatalf("首次受理: %v", err)
	}
	// 同键重放：返回原任务，不新建实例/锁。
	replay, err := svc.AcceptInstanceCreate(ctx, f.user, p, "key-1")
	if err != nil {
		t.Fatalf("重放受理: %v", err)
	}
	if !replay.Replayed || replay.Job.ID != first.Job.ID {
		t.Fatal("同键重放应返回原任务")
	}
	if n := countRows(t, st, "jobs"); n != 1 {
		t.Fatalf("重放不应新建任务，得到 %d", n)
	}
	if n := countRows(t, st, "instances"); n != 1 {
		t.Fatalf("重放不应新建实例，得到 %d", n)
	}

	// 不同用户同键：作用域化后互不影响。
	other := mustUser(t, st)
	otherProj := mustProject(t, st, f.node, other)
	grantProject(t, st, other, otherProj, store.PermissionInstanceCreate)
	p2 := f.createParams()
	p2.ProjectID = otherProj
	otherRes, err := svc.AcceptInstanceCreate(ctx, other, p2, "key-1")
	if err != nil {
		t.Fatalf("他用户同键受理: %v", err)
	}
	if otherRes.Replayed || otherRes.Job.ID == first.Job.ID {
		t.Fatal("幂等键应限定提交者作用域")
	}

	// 非法幂等键。
	_, err = svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "bad key")
	assertErrKind(t, err, ErrInvalid, "invalid_idempotency_key")
}
