package nodemgr

import (
	"context"
	"testing"
)

// 本文件为 F09 复查 M8 的验证测试：漂移列表须限量（无界历史不得单请求全量加载）。

// TestDriftListBounded 大量 resolved 历史漂移下，列表返回须有上限且最新优先。
func TestDriftListBounded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID := f.mustNode(t)
	admin := f.mustUser(t)
	f.grantPlatformAdmin(t, admin)
	// 批量插入 600 条 resolved 历史（模拟节点长期运行累积）。
	if _, err := f.st.Pool().Exec(ctx, `
		INSERT INTO drift_records
			(node_id, resource_kind, resource_id, desired_snapshot, actual_snapshot, detected_at, status, resolution, resolved_at)
		SELECT $1, 'instance', gen_random_uuid(), '{}'::jsonb, '{}'::jsonb,
			now() - (i || ' minutes')::interval, 'resolved', 'adopt_actual', now()
		FROM generate_series(1, 600) AS i`, nodeID); err != nil {
		t.Fatalf("批量插入漂移: %v", err)
	}
	records, err := f.driftSvc.List(ctx, admin, nodeID, "resolved")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) > 500 {
		t.Fatalf("M8: 漂移列表应限量（≤%d），得到 %d", 500, len(records))
	}
	if len(records) != 500 {
		t.Fatalf("限量窗口应取满最新 %d 条，得到 %d", 500, len(records))
	}
	for i := 1; i < len(records); i++ {
		if records[i-1].DetectedAt.Before(records[i].DetectedAt) {
			t.Fatal("M8: 列表应按发现时间降序（最新优先）")
		}
	}
}
