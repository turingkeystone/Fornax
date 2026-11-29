package executor

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"
)

func TestSortRefsFixedOrder(t *testing.T) {
	refs := []ResourceRef{
		{KindGPU, "gpu-0"},
		{KindVolume, "p/default/v2"},
		{KindInstance, "default/b"},
		{KindVolume, "p/default/v1"},
		{KindInstance, "default/a"},
		{KindInstance, "default/a"}, // 重复去重
	}
	out, err := sortRefs(refs)
	if err != nil {
		t.Fatalf("sortRefs: %v", err)
	}
	want := []ResourceRef{
		{KindInstance, "default/a"},
		{KindInstance, "default/b"},
		{KindVolume, "p/default/v1"},
		{KindVolume, "p/default/v2"},
		{KindGPU, "gpu-0"},
	}
	if len(out) != len(want) {
		t.Fatalf("去重失败: %v", out)
	}
	for i := range want {
		if out[i] != want[i] {
			t.Fatalf("锁顺序错误: %v，期望 %v", out, want)
		}
	}
	if _, err := sortRefs([]ResourceRef{{ResourceKind("bogus"), "x"}}); err == nil {
		t.Fatal("非法资源种类应拒绝")
	}
	if _, err := sortRefs([]ResourceRef{{KindInstance, ""}}); err == nil {
		t.Fatal("空 ID 应拒绝")
	}
}

// TestLockOrderPreventsDeadlock 验证固定顺序：持实例锁者等待卷锁时，
// 反序请求者不得先占卷（否则交叉等待成环）。
func TestLockOrderPreventsDeadlock(t *testing.T) {
	m := NewLockManager(nil)
	ctx := context.Background()
	i1 := ResourceRef{KindInstance, "default/a"}
	v1 := ResourceRef{KindVolume, "p/default/v"}

	relA, err := m.Acquire(ctx, "job-A", []ResourceRef{i1})
	if err != nil {
		t.Fatalf("A 获取实例锁: %v", err)
	}

	// B 以反序输入请求 [卷, 实例]：排序后先等实例，不得先占卷。
	bDone := make(chan error, 1)
	go func() {
		rel, err := m.Acquire(ctx, "job-B", []ResourceRef{v1, i1})
		if err == nil {
			rel()
		}
		bDone <- err
	}()

	// 等待 B 进入等待（Held 中无 B）。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(m.Held()) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// C 只请求卷：B 未先占卷，C 应立即获取。
	cCtx, cCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cCancel()
	relC, err := m.Acquire(cCtx, "job-C", []ResourceRef{v1})
	if err != nil {
		t.Fatalf("C 应能获取卷锁（B 按固定顺序先等实例）: %v", err)
	}
	relC()
	relA()
	if err := <-bDone; err != nil {
		t.Fatalf("B 最终应成功: %v", err)
	}
}

func TestLockCancelReleasesPartial(t *testing.T) {
	m := NewLockManager(nil)
	ctx := context.Background()
	i1 := ResourceRef{KindInstance, "default/a"}
	i2 := ResourceRef{KindInstance, "default/b"}

	relA, err := m.Acquire(ctx, "job-A", []ResourceRef{i2})
	if err != nil {
		t.Fatalf("A: %v", err)
	}

	// B 请求 [i1, i2]：i1 可得，i2 被 A 持有 → 超时后须释放 i1。
	bCtx, bCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer bCancel()
	if _, err := m.Acquire(bCtx, "job-B", []ResourceRef{i1, i2}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("B 应超时: %v", err)
	}
	held := m.Held()
	if len(held) != 1 || held[0].JobID != "job-A" {
		t.Fatalf("B 超时后不得残留锁: %v", held)
	}

	// i1 已释放：C 可获取。
	relC, err := m.Acquire(ctx, "job-C", []ResourceRef{i1})
	if err != nil {
		t.Fatalf("C 应能获取已释放的 i1: %v", err)
	}
	relC()
	relA()
	if len(m.Held()) != 0 {
		t.Fatalf("全部释放后应无持有: %v", m.Held())
	}
}

// TestLockConcurrentMutualExclusion 并发（-race）：乱序输入的重叠资源集
// 互斥且无死锁；每资源同一时刻至多一个持有者。
func TestLockConcurrentMutualExclusion(t *testing.T) {
	m := NewLockManager(nil)
	refs := []ResourceRef{
		{KindInstance, "default/a"},
		{KindInstance, "default/b"},
		{KindVolume, "p/default/v1"},
		{KindVolume, "p/default/v2"},
		{KindGPU, "gpu-0"},
	}
	var mu sync.Mutex
	active := map[ResourceRef]int{}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed))
			for it := 0; it < 50; it++ {
				// 随机子集 + 乱序输入（Acquire 内部固定排序）。
				set := append([]ResourceRef(nil), refs...)
				rng.Shuffle(len(set), func(i, j int) { set[i], set[j] = set[j], set[i] })
				set = set[:1+rng.Intn(len(set))]
				jobID := fmt.Sprintf("job-%d-%d", seed, it)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				rel, err := m.Acquire(ctx, jobID, set)
				cancel()
				if err != nil {
					t.Errorf("Acquire: %v", err)
					return
				}
				mu.Lock()
				for _, r := range set {
					active[r]++
					if active[r] > 1 {
						t.Errorf("资源 %v 被并发持有", r)
					}
				}
				mu.Unlock()
				time.Sleep(time.Microsecond)
				mu.Lock()
				for _, r := range set {
					active[r]--
				}
				mu.Unlock()
				rel()
				rel() // 幂等
			}
		}(int64(g))
	}
	wg.Wait()
	if len(m.Held()) != 0 {
		t.Fatalf("结束后应无持有: %v", m.Held())
	}
}

func TestCheckConfigVersion(t *testing.T) {
	inv := newInventoryManager(nil, nil, time.Hour)
	inv.current = &Inventory{Instances: []InstanceEntry{{
		Project: "default", Name: "a",
		Config: map[string]string{MetaConfigVersion: "3"},
	}}}
	m := NewLockManager(inv.metaLookup)
	ref := ResourceRef{KindInstance, "default/a"}

	if err := m.CheckConfigVersion(ref, 3); err != nil {
		t.Fatalf("版本相符应通过: %v", err)
	}
	if err := m.CheckConfigVersion(ref, 0); err != nil {
		t.Fatalf("expected=0 应跳过: %v", err)
	}
	if err := m.CheckConfigVersion(ref, 4); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("版本不符应拒绝: %v", err)
	}
	if err := m.CheckConfigVersion(ResourceRef{KindInstance, "default/missing"}, 4); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("库存无目标应拒绝: %v", err)
	}
	// 无库存查询函数：fail-closed。
	m2 := NewLockManager(nil)
	if err := m2.CheckConfigVersion(ref, 4); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("无库存应拒绝: %v", err)
	}
}
