package authz

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestF15M2SSHRefreshDetachedFromRequestCtx 授权提交后的 SSH 快照刷新
// 不得随请求 ctx 取消（复查 M2：管理员撤权提交后客户端即断开，
// InstanceByID/Regenerate 随 ctx 取消失败 → 期望快照仍含已撤销授权，
// 撤权悬空无兜底）。刷新须与请求生命周期解耦并有独立超时上界。
func TestF15M2SSHRefreshDetachedFromRequestCtx(t *testing.T) {
	e, st := newTestEngine(t)
	node := mustNode(t, st)
	regular := mustUser(t, st)
	project := mustProject(t, st, node, regular)
	inst := mustInstance(t, st, project, node)

	var notified []uuid.UUID
	var hookErr error
	var hookDeadline time.Time
	var hasDeadline bool
	e.SetSSHRefresh(func(ctx context.Context, nodeID uuid.UUID) {
		// 调用时点捕获（返回后 defer cancel 会取消超时 ctx）。
		hookErr = ctx.Err()
		hookDeadline, hasDeadline = ctx.Deadline()
		notified = append(notified, nodeID)
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.notifySSHRefresh(ctx, inst)
	if len(notified) != 1 || notified[0] != node {
		t.Fatalf("M2: 请求 ctx 取消不得使提交后刷新通知丢失: %+v", notified)
	}
	if hookErr != nil {
		t.Fatalf("M2: 刷新 ctx 不得随请求取消: %v", hookErr)
	}
	if !hasDeadline {
		t.Fatal("M2: 刷新须有独立超时上界")
	}
	if time.Until(hookDeadline) > time.Minute {
		t.Fatalf("M2: 独立超时上界过大: %v", time.Until(hookDeadline))
	}
}
