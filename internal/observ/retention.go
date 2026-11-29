package observ

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// 指标采样与节点报告流水保留清理（设计 §10.1 采样保留策略）：可配置保留期，
// 周期任务删除采样时刻早于 (now - 保留期) 的 metrics_samples 行，并按同一
// 保留期删除接收时刻早于截止的 node_resource_events 报告流水（复查 R6：
// reconcile/resource/ssh_status 流水无清理则存储无界增长）。审计事件与告警
// 记录不在本清理范围（审计长期保留，告警历史保留供处置追溯）。

// DefaultMetricsRetention 为指标采样缺省保留期（7 天）。
const DefaultMetricsRetention = 7 * 24 * time.Hour

// DefaultRetentionCleanupInterval 为保留清理周期（缺省 1 小时）。
const DefaultRetentionCleanupInterval = time.Hour

// RetentionCleaner 周期清理过期指标采样与节点报告流水。
type RetentionCleaner struct {
	st        *store.Store
	retention time.Duration
	log       *slog.Logger
}

// NewRetentionCleaner 构建保留清理器；retention<=0 用缺省 7 天。
func NewRetentionCleaner(st *store.Store, retention time.Duration) (*RetentionCleaner, error) {
	if st == nil {
		return nil, fmt.Errorf("observ: RetentionCleaner 需要 Store")
	}
	if retention <= 0 {
		retention = DefaultMetricsRetention
	}
	return &RetentionCleaner{st: st, retention: retention, log: slog.Default()}, nil
}

// CleanupOnce 执行一次清理，返回删除行数（指标采样 + 节点报告流水）。
func (c *RetentionCleaner) CleanupOnce(ctx context.Context) (int64, error) {
	cutoff := time.Now().Add(-c.retention)
	n, err := c.st.DeleteMetricsSamplesBefore(ctx, cutoff)
	if err != nil {
		return n, err
	}
	m, err := c.st.DeleteResourceEventsBefore(ctx, cutoff)
	return n + m, err
}

// Run 启动周期清理（间隔 interval；启动即执行一次）。ctx 取消退出。
func (c *RetentionCleaner) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultRetentionCleanupInterval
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

func (c *RetentionCleaner) cleanup(ctx context.Context) {
	n, err := c.CleanupOnce(ctx)
	if err != nil {
		c.log.ErrorContext(ctx, "保留清理失败", "error", err)
		return
	}
	if n > 0 {
		c.log.InfoContext(ctx, "保留清理完成", "deleted", n, "retention", c.retention.String())
	}
}
