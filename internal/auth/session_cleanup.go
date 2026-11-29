package auth

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// 会话保留清理（F03 规格 §10 遗留缺口承接，F03 复查 R5 / F22-fix）：
// sessions 表过期/撤销行此前无任何清理路径，长期运行无界增长（表与索引
// 膨胀、备份体积增长）。本清理器周期删除过期或撤销时刻早于 (now - 宽限期)
// 的会话行；宽限期内过期/撤销的行保留供排查追溯，有效会话不受影响。
// 与 internal/observ.RetentionCleaner（指标采样/节点报告流水）同一运维
// 循环模式，共用 retention-cleanup-interval 清理周期配置。

// DefaultSessionRetention 为过期/撤销会话行缺省宽限期（24 小时）。
const DefaultSessionRetention = 24 * time.Hour

// SessionCleaner 周期清理过期/撤销会话行。
type SessionCleaner struct {
	st        *store.Store
	retention time.Duration
	log       *slog.Logger
}

// NewSessionCleaner 构建会话清理器；retention<=0 用缺省 24 小时。
func NewSessionCleaner(st *store.Store, retention time.Duration) (*SessionCleaner, error) {
	if st == nil {
		return nil, fmt.Errorf("auth: SessionCleaner 需要 Store")
	}
	if retention <= 0 {
		retention = DefaultSessionRetention
	}
	return &SessionCleaner{st: st, retention: retention, log: slog.Default()}, nil
}

// CleanupOnce 执行一次清理，返回删除行数。
func (c *SessionCleaner) CleanupOnce(ctx context.Context) (int64, error) {
	return c.st.DeleteSessionsBefore(ctx, time.Now().Add(-c.retention))
}

// Run 启动周期清理（间隔 interval；启动即执行一次）。ctx 取消退出。
func (c *SessionCleaner) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	c.cleanup(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.cleanup(ctx)
		}
	}
}

func (c *SessionCleaner) cleanup(ctx context.Context) {
	n, err := c.CleanupOnce(ctx)
	if err != nil {
		c.log.ErrorContext(ctx, "会话保留清理失败", "error", err)
		return
	}
	if n > 0 {
		c.log.InfoContext(ctx, "会话保留清理完成", "deleted", n, "retention", c.retention.String())
	}
}
