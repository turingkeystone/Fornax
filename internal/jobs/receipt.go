package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/turingkeystone/fornax/internal/store"
)

// 状态跟踪与结果确认（设计 §2.4/§3.4）：
//   - 进度回执只登记并推进 running，不释放锁；
//   - 最终回执确认（ConfirmReceipt）在同一事务登记回执、置最终态、推进资源状态、释放锁；
//   - 结果不明 → pending_verification 保留锁，核对明确后（Resolve）再释放；
//   - 节点离线按实际确认的提交情况（以回执为执行记录）取消或转核对。

// RecordProgress 登记节点进度回执；任务处于 dispatched 时推进为 running。
// 不释放资源锁（设计 §2.4：冲突控制保留到结果明确）。
func (s *Service) RecordProgress(ctx context.Context, p store.ReceiptParams) error {
	if _, err := s.st.RecordReceipt(ctx, p); err != nil {
		return fmt.Errorf("jobs: 登记进度回执: %w", err)
	}
	job, err := s.st.GetJob(ctx, p.JobID)
	if err != nil {
		return fmt.Errorf("jobs: 读取任务: %w", err)
	}
	if job.Status == store.JobDispatched && job.ClaimedBy != nil {
		if err := s.st.MarkJobRunning(ctx, p.JobID, *job.ClaimedBy); err != nil {
			if errors.Is(err, store.ErrInvalidTransition) {
				// 并发确认/回收已推进状态：进度回执已登记，无需再推进。
				return nil
			}
			return fmt.Errorf("jobs: 推进 running: %w", err)
		}
	}
	return nil
}

// ConfirmReceipt 确认最终回执：同事务登记回执确认、置最终态、推进资源状态、释放锁。
// 资源推进按任务种类与最终态执行（resultApply）；失败确认不改变已确认的生命周期。
// 返回登记的回执行（管理通道持久化确认 ReceiptAck 用，复查 B2：真实回执
// 路径经本服务层确认，资源推进/审计/SSH 通知可达）。
func (s *Service) ConfirmReceipt(ctx context.Context, p store.ConfirmReceiptParams) (*store.Receipt, error) {
	job, err := s.st.GetJob(ctx, p.JobID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	if job.NodeID != nil && p.NodeID != *job.NodeID {
		return nil, errf(ErrInvalid, "receipt_node_mismatch", "回执节点与任务节点不一致")
	}
	apply, err := s.resultApply(ctx, job, p.FinalStatus, p.Result)
	if err != nil {
		return nil, err
	}
	receipt, err := s.st.ConfirmReceiptWithApply(ctx, p, apply)
	if err != nil {
		return nil, mapStoreError(err)
	}
	// F18：任务结果审计（含创建失败确认＝初始化失败清理结果，设计 §7.3/§10.1）。
	s.recordAudit(ctx, store.AuditEvent{
		ActorID: job.ActorID, NodeID: job.NodeID, TargetKind: job.TargetKind, TargetID: job.TargetID,
		Action: store.AuditJobResult, AuthorizationResult: store.AuditAuthNotApplicable, JobID: &job.ID,
		JobResult: string(p.FinalStatus),
		Details:   mustJSON(map[string]any{"kind": job.Kind, "final_status": string(p.FinalStatus)}),
	})
	// F15：实例状态变化（创建就绪/删除/重建/启停）触发节点 SSH 快照刷新。
	s.notifySSH(ctx, job)
	return receipt, nil
}

// ResolvePendingVerification 核对明确后处置待核对任务并释放资源锁。
// succeeded/failed 按结果推进资源；cancelled 表示核实底层从未执行，撤销未提交的登记。
func (s *Service) ResolvePendingVerification(ctx context.Context, jobID uuid.UUID, status store.JobStatus, result json.RawMessage, errText string) error {
	job, err := s.st.GetJob(ctx, jobID)
	if err != nil {
		return mapStoreError(err)
	}
	var apply func(context.Context, pgx.Tx) error
	if status == store.JobCancelled {
		apply = s.cancelApply(job)
	} else {
		apply, err = s.resultApply(ctx, job, status, result)
		if err != nil {
			return err
		}
	}
	if err := s.st.ResolvePendingVerificationWithApply(ctx, jobID, status, result, errText, apply); err != nil {
		return mapStoreError(err)
	}
	// F18：待核对任务核对明确审计。
	s.recordAudit(ctx, store.AuditEvent{
		ActorID: job.ActorID, NodeID: job.NodeID, TargetKind: job.TargetKind, TargetID: job.TargetID,
		Action: store.AuditJobResolve, AuthorizationResult: store.AuditAuthNotApplicable, JobID: &job.ID,
		JobResult: string(status),
		Details:   mustJSON(map[string]any{"kind": job.Kind, "final_status": string(status)}),
	})
	s.notifySSH(ctx, job)
	return nil
}

// CancelOrVerify 按实际确认的提交情况处置未决任务（设计 §3.4）：
// submitted=false → cancelled（释放锁，撤销未提交的创建登记）；
// submitted=true → pending_verification（保留锁）。
func (s *Service) CancelOrVerify(ctx context.Context, jobID uuid.UUID, submitted bool, reason string) (store.JobStatus, error) {
	job, err := s.st.GetJob(ctx, jobID)
	if err != nil {
		return "", mapStoreError(err)
	}
	status, err := s.st.CancelOrVerifyJobWithApply(ctx, jobID, submitted, reason, s.cancelApply(job))
	if err != nil {
		return "", mapStoreError(err)
	}
	s.auditCancelOrVerify(ctx, job, submitted, reason, status)
	// 复查 M14：破坏性撤权门控先于富化，富化失败等取消发生时目标可能
	// 已被撤下 SSH 快照；取消（底层从未执行）后触发快照刷新恢复目标，
	// 否则运行中实例 SSH 接入持续缺失（设计 §7.4/§9.2）。转待核对不
	// 刷新（撤权保持生效，结果明确前不恢复，fail-closed）。
	if status == store.JobCancelled {
		s.notifySSH(ctx, job)
	}
	return status, nil
}

// auditCancelOrVerify 未决任务取消/转核对审计（F18）。
func (s *Service) auditCancelOrVerify(ctx context.Context, job *store.Job, submitted bool, reason string, status store.JobStatus) {
	s.recordAudit(ctx, store.AuditEvent{
		ActorID: job.ActorID, NodeID: job.NodeID, TargetKind: job.TargetKind, TargetID: job.TargetID,
		Action: store.AuditJobCancelOrVerify, AuthorizationResult: store.AuditAuthNotApplicable, JobID: &job.ID,
		JobResult: string(status),
		Details:   mustJSON(map[string]any{"kind": job.Kind, "submitted": submitted, "reason": reason, "final_status": string(status)}),
	})
}

// CancelVerifiedNeverExecuted 按对账核实证据取消未决任务（F09 核对编排用）：
// 节点权威 synced 报告无此任务记录且无执行回执 → 核实底层从未执行，即使
// 状态已 dispatched 也安全取消并撤销未提交登记。与 CancelOrVerify 的快照
// 复核（复查 R5）区分：核实证据强于分发状态，不走提交情况重新判定；但取消
// 事务内仍复核回执存在性（复查 M1），核对读取后落库的回执使命中任务转待核对
// 保留（返回 pending_verification，回执路径处置）。
func (s *Service) CancelVerifiedNeverExecuted(ctx context.Context, jobID uuid.UUID, reason string) (store.JobStatus, error) {
	job, err := s.st.GetJob(ctx, jobID)
	if err != nil {
		return "", mapStoreError(err)
	}
	status, err := s.st.CancelVerifiedJobWithApply(ctx, jobID, reason, s.cancelApply(job))
	if err != nil {
		return "", mapStoreError(err)
	}
	// F18：核实取消审计（证据来自节点权威对账报告）。
	s.recordAudit(ctx, store.AuditEvent{
		ActorID: job.ActorID, NodeID: job.NodeID, TargetKind: job.TargetKind, TargetID: job.TargetID,
		Action: store.AuditJobCancelOrVerify, AuthorizationResult: store.AuditAuthNotApplicable, JobID: &job.ID,
		JobResult: string(status),
		Details:   mustJSON(map[string]any{"kind": job.Kind, "verified_never_executed": true, "reason": reason, "final_status": string(status)}),
	})
	// 复查 M14：核实从未执行的取消同样恢复被撤权目标（同类取消路径）。
	if status == store.JobCancelled {
		s.notifySSH(ctx, job)
	}
	return status, nil
}

// HandleNodeOffline 节点离线处置编排（设计 §3.4，由 F09 连接状态变化触发）：
// 对节点全部未决任务，按实际确认的提交情况分流——回执（实际执行记录）或
// dispatched/running 状态（Controller 已确认分发）视为已提交 → pending_verification；
// 其余（queued/claimed 且无回执，未确认提交）→ cancelled。
// generation 为触发事件的连接代次：每个任务的取消事务内联结 nodes 复核代次
// 仍匹配（F09 复查 M2），节点已重连（代次推进）即停止处置——旧离线事件不得
// 取消重连后新代次受理的任务。返回取消与转核对的数量。
func (s *Service) HandleNodeOffline(ctx context.Context, nodeID uuid.UUID, generation int64) (cancelled, pending int, err error) {
	jobs, err := s.st.ListActiveJobsByNode(ctx, nodeID)
	if err != nil {
		return 0, 0, err
	}
	for _, job := range jobs {
		receipts, err := s.st.ListJobReceipts(ctx, job.ID)
		if err != nil {
			return cancelled, pending, err
		}
		submitted := len(receipts) > 0 || job.Status == store.JobDispatched || job.Status == store.JobRunning
		status, err := s.st.CancelOrVerifyJobOffline(ctx, job.ID, nodeID, generation, submitted, "节点离线", s.cancelApply(job))
		if errors.Is(err, store.ErrNodeReconnected) {
			// 节点已重连（代次推进）：本代次离线处置失效，剩余任务不再处置。
			break
		}
		if err != nil {
			return cancelled, pending, fmt.Errorf("jobs: 离线处置任务 %s: %w", job.ID, mapStoreError(err))
		}
		s.auditCancelOrVerify(ctx, job, submitted, "节点离线", status)
		switch status {
		case store.JobCancelled:
			cancelled++
			// 复查 M14：离线取消（未提交）后恢复被撤权目标。
			s.notifySSH(ctx, job)
		case store.JobPendingVerification:
			pending++
		}
	}
	// F18：节点离线处置编排审计（系统事件，操作者空）。
	s.recordAudit(ctx, store.AuditEvent{
		NodeID: &nodeID, TargetKind: "node", TargetID: &nodeID,
		Action: store.AuditNodeOffline, AuthorizationResult: store.AuditAuthNotApplicable,
		Details: mustJSON(map[string]any{"cancelled": cancelled, "pending_verification": pending}),
	})
	return cancelled, pending, nil
}

// resultApply 返回最终态对应的资源推进事务回调（无变更时返回 nil）。
// 调用前任务资源锁仍由本任务持有，预读关联资源不竞态。
// F15：创建/启动成功同事务登记 Executor 上报的 Host Key 与 SSH 地址
// （设计 §7.2 步骤 4：Controller 根据实际结果生成 SSH 期望配置）；
// 删除/重建/创建失败确认同事务撤销 Host Key 信任（设计 §7.4/§9.2）。
func (s *Service) resultApply(ctx context.Context, job *store.Job, final store.JobStatus, result json.RawMessage) (func(context.Context, pgx.Tx) error, error) {
	if job.TargetID == nil {
		return nil, nil
	}
	target := *job.TargetID
	switch job.Kind {
	case KindInstanceCreate:
		var p InstanceCreateParams
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, fmt.Errorf("jobs: 解析创建参数: %w", err)
		}
		volID := p.VolumeID
		switch final {
		case store.JobSucceeded:
			// 创建流程含启动与挂载核验（设计 §7.2），成功后实例运行、卷关联生效。
			var rr instanceResult
			if len(result) > 0 {
				if err := json.Unmarshal(result, &rr); err != nil {
					return nil, fmt.Errorf("jobs: 解析创建结果: %w", err)
				}
			}
			hostKeys := parseReceiptHostKeys(rr.HostPublicKeys)
			return func(ctx context.Context, tx pgx.Tx) error {
				if err := store.SetInstanceLifecycleTx(ctx, tx, target, "running"); err != nil {
					return err
				}
				if volID != nil {
					if err := store.SetVolumeAttachmentTx(ctx, tx, *volID, &target, "attached"); err != nil {
						return err
					}
				}
				if len(hostKeys) > 0 {
					if err := store.RegisterInstanceHostKeysTx(ctx, tx, target, hostKeys); err != nil {
						return err
					}
				}
				if rr.Address != "" {
					return store.SetInstanceSSHAddressTx(ctx, tx, target, rr.Address)
				}
				return nil
			}, nil
		case store.JobFailed:
			// 初始化失败由原创建 Job 清理（设计 §7.3）：失败确认以底层核验
			// 实例已删除、卷保留为前提（Executor 职责，F12）。
			return func(ctx context.Context, tx pgx.Tx) error {
				if err := store.SetInstanceLifecycleTx(ctx, tx, target, "deleted"); err != nil {
					return err
				}
				if volID != nil {
					if err := store.SetVolumeAttachmentTx(ctx, tx, *volID, nil, "available"); err != nil {
						return err
					}
				}
				return store.RevokeInstanceHostKeysTx(ctx, tx, target)
			}, nil
		}
	case KindInstanceDelete:
		if final != store.JobSucceeded {
			return nil, nil
		}
		// 删除确认后解除卷关联（设计 §6.3）并撤销实例 GPU 分配（§5.2）。
		var volID *uuid.UUID
		if vol, err := s.st.VolumeByAttachedInstance(ctx, target); err == nil {
			volID = &vol.ID
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		return func(ctx context.Context, tx pgx.Tx) error {
			if err := store.SetInstanceLifecycleTx(ctx, tx, target, "deleted"); err != nil {
				return err
			}
			if volID != nil {
				if err := store.SetVolumeAttachmentTx(ctx, tx, *volID, nil, "available"); err != nil {
					return err
				}
			}
			if err := store.ReleaseInstanceGPUAssignmentsTx(ctx, tx, target); err != nil {
				return err
			}
			// F15：删除确认撤销 Host Key 信任（目标撤下已由分发前置门控落实）。
			return store.RevokeInstanceHostKeysTx(ctx, tx, target)
		}, nil
	case KindInstancePower:
		if final != store.JobSucceeded {
			return nil, nil
		}
		var p struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, fmt.Errorf("jobs: 解析启停参数: %w", err)
		}
		after := "running"
		if p.Action == PowerStop {
			after = "stopped"
		}
		// F15：启动/重启结果可能携带补做初始化（重建后启动）的新 Host Key
		// 与新鲜 SSH 地址（设计 §7.4：下次启动核验账户和 SSH）。
		var rr instanceResult
		if len(result) > 0 {
			if err := json.Unmarshal(result, &rr); err != nil {
				return nil, fmt.Errorf("jobs: 解析启停结果: %w", err)
			}
		}
		hostKeys := parseReceiptHostKeys(rr.HostPublicKeys)
		return func(ctx context.Context, tx pgx.Tx) error {
			if err := store.SetInstanceLifecycleTx(ctx, tx, target, after); err != nil {
				return err
			}
			if p.Action != PowerStop {
				if len(hostKeys) > 0 {
					if err := store.RegisterInstanceHostKeysTx(ctx, tx, target, hostKeys); err != nil {
						return err
					}
				}
				if rr.Address != "" {
					return store.SetInstanceSSHAddressTx(ctx, tx, target, rr.Address)
				}
			}
			return nil
		}, nil
	case KindInstanceRebuild:
		if final != store.JobSucceeded {
			return nil, nil
		}
		// 重建完成后实例保持停止（设计 §7.4）；旧根盘 Host Key 失效，
		// 撤销信任（新 Host Key 在下次启动补做初始化后登记）。
		return func(ctx context.Context, tx pgx.Tx) error {
			if err := store.SetInstanceLifecycleTx(ctx, tx, target, "stopped"); err != nil {
				return err
			}
			return store.RevokeInstanceHostKeysTx(ctx, tx, target)
		}, nil
	case KindVolumeCreate:
		switch final {
		case store.JobSucceeded:
			return func(ctx context.Context, tx pgx.Tx) error {
				return store.SetVolumeStateTx(ctx, tx, target, "available")
			}, nil
		case store.JobFailed:
			return func(ctx context.Context, tx pgx.Tx) error {
				return store.SetVolumeStateTx(ctx, tx, target, "failed")
			}, nil
		}
	case KindVolumeDelete:
		if final != store.JobSucceeded {
			return nil, nil
		}
		return func(ctx context.Context, tx pgx.Tx) error {
			return store.SetVolumeStateTx(ctx, tx, target, "deleted")
		}, nil
	case KindProjectProvision:
		// projects 行已在受理时建立（开通状态由任务体现，无状态列）；
		// 成功/失败均无资源状态推进，失败后管理员可重复开通（幂等复用）。
		return nil, nil
	case KindGPUAssign:
		if final != store.JobSucceeded {
			return nil, nil
		}
		gpuID, err := gpuParam(job)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, tx pgx.Tx) error {
			return store.CreateGPUAssignmentTx(ctx, tx, gpuID, target)
		}, nil
	case KindGPUUnassign:
		if final != store.JobSucceeded {
			return nil, nil
		}
		gpuID, err := gpuParam(job)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, tx pgx.Tx) error {
			return store.ReleaseGPUAssignmentTx(ctx, tx, gpuID, target)
		}, nil
	}
	// instance_resize / volume_resize：期望变更已在受理时落库，
	// 实际结果以底层为准（失败表现为配置漂移，F09/F18 处置），无状态推进。
	return nil, nil
}

// cancelApply 返回“未确认提交即取消”的资源撤销回调：
// 创建类任务撤销登记行并恢复卷关联；其余种类无受理期资源写入，返回 nil。
func (s *Service) cancelApply(job *store.Job) func(context.Context, pgx.Tx) error {
	if job.TargetID == nil {
		return nil
	}
	target := *job.TargetID
	switch job.Kind {
	case KindInstanceCreate:
		var p InstanceCreateParams
		if err := json.Unmarshal(job.Params, &p); err != nil {
			s.log.Error("解析创建参数失败，取消时无法撤销登记", "job_id", job.ID, "error", err)
			return nil
		}
		volID := p.VolumeID
		return func(ctx context.Context, tx pgx.Tx) error {
			if err := store.DeleteInstanceTx(ctx, tx, target); err != nil {
				return err
			}
			if volID != nil {
				return store.SetVolumeAttachmentTx(ctx, tx, *volID, nil, "available")
			}
			return nil
		}
	case KindVolumeCreate:
		return func(ctx context.Context, tx pgx.Tx) error {
			return store.DeleteVolumeTx(ctx, tx, target)
		}
	}
	return nil
}

// instanceResult 为 Executor 实例创建/启停结果中 F15 消费的字段
// （F12 结果契约的加性扩展：host_public_keys 原已上报，address 为 F15 新增；
// 其余字段忽略）。HostKey 结构对齐 internal/executor.HostKey{type,key}。
type instanceResult struct {
	Address        string `json:"address"`
	HostPublicKeys []struct {
		Type string `json:"type"`
		Key  string `json:"key"`
	} `json:"host_public_keys"`
}

// parseReceiptHostKeys 把 Executor 上报的 Host 公钥行解析为登记输入：
// 完整公钥行 <类型> <base64> [注释]，类型取自行首（OpenSSH 口径），
// 指纹经 x/crypto/ssh 计算。非法行跳过（fail-closed 不登记，不阻断确认）。
// 同算法仅保留首条有效行（复查 M4：部分唯一索引 uq_instance_host_keys_active
// 每算法一枚，异常/恶意回执的同算法重复行使确认事务整体回滚、任务反复
// 确认反复失败；规格 §8 冲突行跳过不阻断确认）。
func parseReceiptHostKeys(keys []struct {
	Type string `json:"type"`
	Key  string `json:"key"`
}) []store.HostKeyInput {
	out := make([]store.HostKeyInput, 0, len(keys))
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		fields := strings.Fields(k.Key)
		if len(fields) < 2 {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
		if err != nil {
			continue
		}
		if seen[fields[0]] {
			continue
		}
		seen[fields[0]] = true
		out = append(out, store.HostKeyInput{
			Algorithm:         fields[0],
			PublicKey:         strings.TrimSpace(k.Key),
			FingerprintSHA256: ssh.FingerprintSHA256(pub),
		})
	}
	return out
}

func gpuParam(job *store.Job) (uuid.UUID, error) {
	var p struct {
		GPUID string `json:"gpu_id"`
	}
	if err := json.Unmarshal(job.Params, &p); err != nil {
		return uuid.Nil, fmt.Errorf("jobs: 解析 GPU 参数: %w", err)
	}
	id, err := uuid.Parse(p.GPUID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("jobs: GPU 参数非法: %w", err)
	}
	return id, nil
}
