package jobs

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 本文件为 F09 复查 M2 的验证测试：离线处置代次守卫须与取消同事务——
// 旧离线事件不得取消重连后新代次受理的任务。

func offlineFixJob(t *testing.T, st *store.Store, node uuid.UUID) *store.Job {
	t.Helper()
	job, _, err := st.EnqueueJob(context.Background(), store.EnqueueJobParams{
		Kind:         "instance_power",
		NodeID:       &node,
		TargetKind:   "instance",
		Params:       json.RawMessage(`{"action":"start"}`),
		ResourceKeys: []string{"instance:" + uuid.NewString()},
	})
	if err != nil {
		t.Fatalf("入队任务: %v", err)
	}
	return job
}

// TestHandleNodeOfflineStaleGenerationSkipsNewJobs 旧代次离线事件到达时节点
// 已重连（代次推进）：新代次受理的未提交任务不得被取消。
func TestHandleNodeOfflineStaleGenerationSkipsNewJobs(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	node := mustNode(t, st)
	// 模拟完整重连：代次推进到 2、online（旧离线事件代次为 1）。
	if _, err := st.Pool().Exec(ctx,
		`UPDATE nodes SET connection_generation = 2, connection_status = 'online' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	// 重连后新受理的任务（queued，未提交）。
	job := offlineFixJob(t, st, node)

	cancelled, pending, err := svc.HandleNodeOffline(ctx, node, 1)
	if err != nil {
		t.Fatalf("离线处置: %v", err)
	}
	if cancelled != 0 || pending != 0 {
		t.Fatalf("M2: 旧代次离线事件不应处置任何任务，得到 cancelled=%d pending=%d", cancelled, pending)
	}
	j, err := st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobQueued {
		t.Fatalf("M2: 新代次受理任务应保留 queued，得到 %s", j.Status)
	}
	n, err := st.NodeByID(ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	if n.ConnectionStatus != "online" || n.ConnectionGeneration != 2 {
		t.Fatalf("M2: 节点重连状态不应被旧事件覆盖，得到 %s/%d", n.ConnectionStatus, n.ConnectionGeneration)
	}
}

// TestHandleNodeOfflineMatchingGenerationCancels 代次匹配的正向对照：
// 离线处置仍取消未提交任务（守卫不过度拦截）。
func TestHandleNodeOfflineMatchingGenerationCancels(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	node := mustNode(t, st)
	if _, err := st.Pool().Exec(ctx,
		`UPDATE nodes SET connection_generation = 2, connection_status = 'offline' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	job := offlineFixJob(t, st, node)

	cancelled, _, err := svc.HandleNodeOffline(ctx, node, 2)
	if err != nil {
		t.Fatalf("离线处置: %v", err)
	}
	if cancelled != 1 {
		t.Fatalf("代次匹配应取消 1 个未提交任务，得到 %d", cancelled)
	}
	j, err := st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobCancelled {
		t.Fatalf("未提交任务应取消，得到 %s", j.Status)
	}
}
