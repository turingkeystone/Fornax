package observ

import (
	"context"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// TestRetentionCleanup 验证保留清理：删除早于保留期的采样，保留近期采样。
func TestRetentionCleanup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	// 过期采样（8 天前）与近期采样（1 小时前）。
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(10), now.Add(-8*24*time.Hour))
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(20), now.Add(-1*time.Hour))
	f.insertSample(t, f.node, store.MetricMemory, `{"totalBytes":"1","usedBytes":"0","availableBytes":"1"}`, now.Add(-9*24*time.Hour))

	cleaner, err := NewRetentionCleaner(f.st, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewRetentionCleaner: %v", err)
	}
	n, err := cleaner.CleanupOnce(ctx)
	if err != nil {
		t.Fatalf("CleanupOnce: %v", err)
	}
	if n != 2 {
		t.Fatalf("应删除 2 条过期采样，得到 %d", n)
	}
	if total := countTable(t, f.st, "metrics_samples", ""); total != 1 {
		t.Fatalf("应保留 1 条近期采样，得到 %d", total)
	}
	// 再次清理无过期行。
	n2, _ := cleaner.CleanupOnce(ctx)
	if n2 != 0 {
		t.Fatalf("再次清理应删除 0 条，得到 %d", n2)
	}
}

// TestRetentionRun 验证周期清理任务启动即执行并可取消退出。
func TestRetentionRun(t *testing.T) {
	f := newFixture(t)
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(10), time.Now().Add(-8*24*time.Hour))
	cleaner, err := NewRetentionCleaner(f.st, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewRetentionCleaner: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		cleaner.Run(ctx, 10*time.Millisecond)
	}()
	// 启动即执行一次清理。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if countTable(t, f.st, "metrics_samples", "") == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run 未在取消后退出")
	}
	if total := countTable(t, f.st, "metrics_samples", ""); total != 0 {
		t.Fatalf("周期清理应删除过期采样，剩余 %d", total)
	}
}
