package store

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestGPUSharedAssignments(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	instA := mustInstance(t, s, projectID, nodeID)
	instB := mustInstance(t, s, projectID, nodeID)
	gpuID := mustGPU(t, s, nodeID, false)

	// 共享 GPU 允许多个实例。
	if _, err := s.CreateGPUAssignment(ctx, gpuID, instA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGPUAssignment(ctx, gpuID, instB); err != nil {
		t.Fatal(err)
	}
	// 同一 (GPU, 实例) 重复有效分配被拒绝。
	if _, err := s.CreateGPUAssignment(ctx, gpuID, instA); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("期望冲突，得到 %v", err)
	}
}

func TestGPUExclusiveSingleActiveAssignment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	instA := mustInstance(t, s, projectID, nodeID)
	instB := mustInstance(t, s, projectID, nodeID)
	gpuID := mustGPU(t, s, nodeID, true)

	first, err := s.CreateGPUAssignment(ctx, gpuID, instA)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateGPUAssignment(ctx, gpuID, instB)
	if !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("独占 GPU 第二次分配应冲突，得到 %v", err)
	}
	// ConflictKeys 内容断言：独占冲突给出 gpu 键。
	if keys := ConflictKeys(err); !slices.Equal(keys, []string{"gpu:" + gpuID.String()}) {
		t.Fatalf("独占冲突键内容异常: %v", keys)
	}
	// 释放后可再次分配。
	if err := s.ReleaseGPUAssignment(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateGPUAssignment(ctx, gpuID, instB); err != nil {
		t.Fatalf("释放后应可分配: %v", err)
	}
	// 不存在的 GPU。
	if _, err := s.CreateGPUAssignment(ctx, uuid.New(), instA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望 ErrNotFound，得到 %v", err)
	}
}

// TestCreateGPUAssignmentInstanceNotFound 复查应修项 4 回归：实例不存在时
// 应返回统一哨兵 ErrNotFound（与 GPU 不存在的语义对称）。
func TestCreateGPUAssignmentInstanceNotFound(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	gpuID := mustGPU(t, s, nodeID, false)
	_, err := s.CreateGPUAssignment(ctx, gpuID, uuid.New())
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望 ErrNotFound，得到 %v（code=%s constraint=%s）",
			err, pgCode(err), pgConstraintName(err))
	}
}

func TestGPUExclusiveConcurrentAssignments(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	gpuID := mustGPU(t, s, nodeID, true)

	const workers = 10
	instances := make([]uuid.UUID, workers)
	for i := range workers {
		instances[i] = mustInstance(t, s, projectID, nodeID)
	}
	var success int
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{}) // 启动屏障：全部协程就绪后再竞争，扩大竞争窗口
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := s.CreateGPUAssignment(ctx, gpuID, instances[i])
			if err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			} else if !errors.Is(err, ErrResourceConflict) {
				t.Errorf("非预期错误: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if success != 1 {
		t.Fatalf("独占 GPU 并发分配应恰好 1 个成功，得到 %d", success)
	}
	var active int
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("有效分配应为 1，得到 %d", active)
	}
}

// TestGPUConcurrentReleaseAndAssign 并发释放+分配（独占 GPU）：gpus 行锁串行化
// 校验，任何交错下有效分配不超过 1（复查应修项 5）。
func TestGPUConcurrentReleaseAndAssign(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	instA := mustInstance(t, s, projectID, nodeID)
	instB := mustInstance(t, s, projectID, nodeID)
	gpuID := mustGPU(t, s, nodeID, true)

	first, err := s.CreateGPUAssignment(ctx, gpuID, instA)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var releaseErr, assignErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		releaseErr = s.ReleaseGPUAssignment(ctx, first.ID)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, assignErr = s.CreateGPUAssignment(ctx, gpuID, instB)
	}()
	close(start)
	wg.Wait()
	if releaseErr != nil {
		t.Fatalf("释放: %v", releaseErr)
	}
	if assignErr != nil && !errors.Is(assignErr, ErrResourceConflict) {
		t.Fatalf("分配非预期错误: %v", assignErr)
	}
	var active int
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	// 释放先提交 → 分配成功（active=1）；分配先校验 → 冲突（active=0）。
	want := 0
	if assignErr == nil {
		want = 1
	}
	if active != want {
		t.Fatalf("有效分配应为 %d（assignErr=%v），得到 %d", want, assignErr, active)
	}
}

// TestGPUSharedConcurrentDuplicatePair 共享 GPU 并发重复对：部分唯一索引兜底，
// 恰一个成功；ConflictKeys 给出 gpu 与 instance 两个键（复查应修项 5）。
func TestGPUSharedConcurrentDuplicatePair(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	instID := mustInstance(t, s, projectID, nodeID)
	gpuID := mustGPU(t, s, nodeID, false)

	const workers = 8
	var mu sync.Mutex
	var success int
	var conflictKeys [][]string
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := s.CreateGPUAssignment(ctx, gpuID, instID)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				success++
			case errors.Is(err, ErrResourceConflict):
				conflictKeys = append(conflictKeys, ConflictKeys(err))
			default:
				t.Errorf("非预期错误: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if success != 1 {
		t.Fatalf("并发重复对应恰好 1 个成功，得到 %d", success)
	}
	var active int
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM gpu_assignments WHERE gpu_id = $1 AND state = 'active'`, gpuID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("有效分配应为 1，得到 %d", active)
	}
	wantKeys := []string{"gpu:" + gpuID.String(), "instance:" + instID.String()}
	for _, keys := range conflictKeys {
		if !slices.Equal(keys, wantKeys) {
			t.Fatalf("重复对冲突键内容异常: %v（期望 %v）", keys, wantKeys)
		}
	}
}
