package observ

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// TestRetentionCleansResourceEvents 验证 R6：node_resource_events 报告流水
// （reconcile/resource/ssh_status）须随保留清理按 received_at 删除过期行，
// 不得无界增长。
func TestRetentionCleansResourceEvents(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	insert := func(at time.Time, kind string) {
		t.Helper()
		if err := f.st.InsertResourceEvent(ctx, store.ResourceEventParams{
			NodeID: f.node, Generation: 1, Kind: kind,
			Payload: json.RawMessage(`{}`), ReceivedAt: at,
		}); err != nil {
			t.Fatalf("写入报告流水: %v", err)
		}
	}
	insert(now.Add(-8*24*time.Hour), "reconcile")
	insert(now.Add(-9*24*time.Hour), "resource")
	insert(now.Add(-1*time.Hour), "ssh_status")

	cleaner, err := NewRetentionCleaner(f.st, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewRetentionCleaner: %v", err)
	}
	n, err := cleaner.CleanupOnce(ctx)
	if err != nil {
		t.Fatalf("CleanupOnce: %v", err)
	}
	if total := countTable(t, f.st, "node_resource_events", ""); total != 1 {
		t.Fatalf("R6: 过期报告流水应被保留清理删除，剩余 %d 行", total)
	}
	if n < 2 {
		t.Fatalf("删除行数应包含报告流水，得到 %d", n)
	}
	// 再次清理无过期行。
	if n2, err := cleaner.CleanupOnce(ctx); err != nil || n2 != 0 {
		t.Fatalf("再次清理应删除 0 行: %v (n=%d)", err, n2)
	}
}
