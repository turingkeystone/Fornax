package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// F13 复查应修项验证测试（M8，验证先行：修复前运行须失败）。
// 置独占须计入持有 gpu:<id> 未决锁的在途任务：既受理 gpu_assign 确认时
// 复核 exclusive（active>0 → 冲突），若置独占放行在途任务将产生永久
// 冲突回执循环（节点管理流反复关断）。

func TestM8SetGPUExclusivePendingTaskConflict(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	gpu := mustGPU(t, s, node, false)
	i1 := mustInstance(t, s, proj, node)
	i2 := mustInstance(t, s, proj, node)
	// 实例 A 已有有效分配（共享态）。
	if _, err := s.CreateGPUAssignment(ctx, gpu, i1); err != nil {
		t.Fatalf("分配 i1: %v", err)
	}
	// 实例 B 的 gpu_assign 已受理在途（持有 gpu:<id> 未决锁，尚未确认）。
	job, _, err := s.EnqueueJob(ctx, EnqueueJobParams{
		Kind: "gpu_assign", NodeID: &node, TargetKind: "instance", TargetID: &i2,
		Params:         json.RawMessage(`{}`),
		DesiredChanges: json.RawMessage(`{}`),
		ResourceKeys:   []string{"instance:" + i2.String(), "gpu:" + gpu.String()},
	})
	if err != nil {
		t.Fatalf("受理 gpu_assign: %v", err)
	}
	// active=1 <=1 但存在在途任务：置独占应拒绝（否则 B 确认永久冲突）。
	err = s.SetGPUExclusive(ctx, gpu, true)
	if !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("M8：在途 gpu_assign 未决时置独占应冲突: %v", err)
	}
	if keys := ConflictKeys(err); len(keys) != 1 || keys[0] != "gpu:"+gpu.String() {
		t.Fatalf("冲突键应为 gpu:<id>: %+v", keys)
	}
	// 在途任务确认完成（锁释放）后可置独占（既有唯一持有者保留）。
	if _, err := s.Pool().Exec(ctx, `
		UPDATE job_resource_locks SET released_at = now() WHERE job_id = $1`, job.ID); err != nil {
		t.Fatalf("释放资源锁: %v", err)
	}
	if err := s.SetGPUExclusive(ctx, gpu, true); err != nil {
		t.Fatalf("锁释放后单分配置独占应成功: %v", err)
	}
}

func TestM8SetGPUExclusivePendingFirstAssign(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	gpu := mustGPU(t, s, node, false)
	i1 := mustInstance(t, s, proj, node)
	// 无有效分配，但首个 gpu_assign 在途（active=0 亦不得放行）。
	if _, _, err := s.EnqueueJob(ctx, EnqueueJobParams{
		Kind: "gpu_assign", NodeID: &node, TargetKind: "instance", TargetID: &i1,
		Params:         json.RawMessage(`{}`),
		DesiredChanges: json.RawMessage(`{}`),
		ResourceKeys:   []string{"instance:" + i1.String(), "gpu:" + gpu.String()},
	}); err != nil {
		t.Fatalf("受理 gpu_assign: %v", err)
	}
	if err := s.SetGPUExclusive(ctx, gpu, true); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("M8：首个在途 gpu_assign 未决时置独占应冲突: %v", err)
	}
	// 取消独占不受在途任务影响。
	if err := s.SetGPUExclusive(ctx, gpu, false); err != nil {
		t.Fatalf("取消独占应成功: %v", err)
	}
}
