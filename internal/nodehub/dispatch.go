package nodehub

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Send 实现 jobs.Dispatcher（F05 分发接口接入）：把已领取任务经节点管理流
// 下发。F12-fix：实例生命周期四种 kind 下发前经 EnrichJobParams 把平台
// 标识富化为节点执行参数（F12 规格 §11；docs/specs/F12-fix-enrichment.md）。
// 提交确认口径：TaskDispatch 成功写入双向流（gRPC 流控下交付传输层）
// 即视为已提交给节点，返回接收回执（连接代次/时间）；执行结果经 TaskReceipt
// 跟踪。无管理连接 → ErrNotSubmitted（任务按设计 §3.4 取消）；写入超时/
// 连接中断 → 其他错误（提交情况不明，任务转待核对保留锁）。
func (h *Hub) Send(ctx context.Context, job *store.Job) (*jobs.SendReceipt, error) {
	if job.NodeID == nil {
		return nil, jobs.ErrNotSubmitted
	}
	conn := h.getConn(*job.NodeID)
	if conn == nil || conn.ctx.Err() != nil {
		return nil, jobs.ErrNotSubmitted
	}
	// F15 破坏性前置撤权门控（设计 §7.4/§9.2）：删除/重建分发前先撤下
	// 该目标的 SSH 配置并等待应用确认；未确认不分发（确定未提交 → 取消）。
	if gate := h.getDestructiveGate(); gate != nil &&
		(job.Kind == jobs.KindInstanceDelete || job.Kind == jobs.KindInstanceRebuild) {
		if err := gate.PrepareDestructive(ctx, job); err != nil {
			return nil, fmt.Errorf("%w: 破坏性前置撤权未确认: %v", jobs.ErrNotSubmitted, err)
		}
	}
	// 分发富化（F12-fix）：平台标识 → 节点执行字段（F12 规格 §11）。
	// 富化失败为确定性前置缺失（未提交给节点）→ ErrNotSubmitted，
	// 任务按设计 §3.4 取消并携带明确原因（创建登记同事务撤销）。
	params, err := EnrichJobParams(ctx, h.st, job)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", jobs.ErrNotSubmitted, err)
	}
	var configVersion int64
	if job.TargetID != nil {
		v, err := h.st.ResourceConfigVersion(ctx, job.TargetKind, *job.TargetID)
		if err != nil {
			// 版本读取失败不阻断分发（节点侧按实际配置校验，设计 §4.3）。
			h.log.WarnContext(ctx, "读取资源配置版本失败", "job_id", job.ID, "error", err)
		}
		configVersion = v
	}
	msg := &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_TaskDispatch{
		TaskDispatch: &nodev1.TaskDispatch{
			JobId:          job.ID.String(),
			Kind:           job.Kind,
			Params:         params,
			DesiredChanges: job.DesiredChanges,
			ConfigVersion:  configVersion,
		},
	}}
	if err := conn.sendCtx(ctx, msg); err != nil {
		return nil, err
	}
	return &jobs.SendReceipt{
		ConnectionGeneration: conn.generation,
		ReceivedAt:           time.Now(),
		Payload:              json.RawMessage(`{"phase":"dispatched"}`),
	}, nil
}

// SendSSHApply 向节点下发当前期望 SSH 快照（版本 + 完整内容）。
// 无管理连接返回 ErrNoConnection；无快照登记返回 nil（无可应用内容）。
func (h *Hub) SendSSHApply(ctx context.Context, nodeID uuid.UUID) error {
	conn := h.getConn(nodeID)
	if conn == nil || conn.ctx.Err() != nil {
		return ErrNoConnection
	}
	version, snapshot, err := h.st.SSHSnapshot(ctx, nodeID)
	if err != nil {
		return err
	}
	return conn.sendCtx(ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_SshApply{
		SshApply: &nodev1.SSHApply{Version: version, Snapshot: snapshot},
	}})
}

// RequestReconcile 请求节点完整对账（库存/未决任务/SSH 状态，设计 §3.3；
// 周期编排由 F09 使用）。无管理连接返回 ErrNoConnection。
func (h *Hub) RequestReconcile(ctx context.Context, nodeID uuid.UUID, reason string) error {
	conn := h.getConn(nodeID)
	if conn == nil || conn.ctx.Err() != nil {
		return ErrNoConnection
	}
	return conn.sendCtx(ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReconcileRequest{
		ReconcileRequest: &nodev1.ReconcileRequest{Reason: reason},
	}})
}

// CancelTask 向节点下发任务取消（设计 §3.4：未提交任务取消；已提交操作
// 可完成，节点保存结果与未确认回执）。无管理连接返回 ErrNoConnection。
func (h *Hub) CancelTask(ctx context.Context, nodeID uuid.UUID, jobID uuid.UUID, reason string) error {
	conn := h.getConn(nodeID)
	if conn == nil || conn.ctx.Err() != nil {
		return ErrNoConnection
	}
	return conn.sendCtx(ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_TaskCancel{
		TaskCancel: &nodev1.TaskCancel{JobId: jobID.String(), Reason: reason},
	}})
}
