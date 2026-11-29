// Package observ 实现可观测性与管理操作审计（F18，设计 §10.1）：
// 指标查询（节点最近采样、上限 vs 实际；实例用量摘要）、压力告警（阈值配置、
// 评估、触发/恢复/确认状态机）、审计查询与写入钩子、指标采样保留清理。
//
// 指标上报通道（ReportMetrics → metrics_samples）由 F08 internal/nodehub 实现；
// 本包消费已入库采样提供查询与告警评估，不重复实现上报。审计写入经
// store.AuditRecorder 钩子注入既有管理路径（enroll/authz/jobs/nodemgr），最小侵入。
// 日志与审计只含标识与结果，绝不输出凭据（设计 §10.1，编程约束 MUST-6）。
package observ

import (
	"context"
	"log/slog"

	"github.com/turingkeystone/fornax/internal/store"
)

// recorder 为尽力执行的审计写入包装器（store.AuditRecorder 实现）：
// 写入失败仅记录日志（含动作/节点/目标标识），不阻塞或失败管理操作本身。
type recorder struct {
	st  *store.Store
	log *slog.Logger
}

// NewRecorder 构建审计写入钩子（注入 enroll/authz/jobs/nodemgr）。
func NewRecorder(st *store.Store) store.AuditRecorder {
	return &recorder{st: st, log: slog.Default()}
}

func (r *recorder) RecordAudit(ctx context.Context, ev store.AuditEvent) {
	if err := r.st.InsertAuditEvent(ctx, ev); err != nil {
		r.log.ErrorContext(ctx, "审计写入失败", "action", ev.Action,
			"node_id", ev.NodeID, "target_kind", ev.TargetKind, "target_id", ev.TargetID, "error", err)
	}
}
