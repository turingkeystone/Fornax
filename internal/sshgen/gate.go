package sshgen

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 破坏性前置撤权门控（设计 §7.4/§9.2：删除实例前撤下该目标、相关会话和
// Host Key 信任；重建前同样撤下）。实现 nodehub.DestructiveGate：在
// instance_delete/instance_rebuild 分发前，先生成撤下该目标的快照并等待
// 节点确认应用（会话终止/Host Key 移除/目标删除由 F14 Adapter 差异应用落实）。
//
// 超时/离线语义（设计 §3.4）：门控失败时破坏性任务确定未提交给节点，
// nodehub.Send 以 jobs.ErrNotSubmitted 包装 → Worker 取消任务并记录原因；
// 已下发的撤权快照保持生效（fail-closed，不回滚），后续触发点重新生成恢复。

// PrepareDestructive 执行破坏性前置撤权：生成排除目标实例的快照 → 下发 →
// 等待 applied_version 收敛到该版本。非破坏性种类直接放行。
// 同节点门控串行（设计 §4.3 SSH 按节点和版本串行应用）。
func (s *Service) PrepareDestructive(ctx context.Context, job *store.Job) error {
	if job.Kind != jobs.KindInstanceDelete && job.Kind != jobs.KindInstanceRebuild {
		return nil
	}
	if job.NodeID == nil || job.TargetID == nil {
		return fmt.Errorf("sshgen: 破坏性任务缺少节点/目标标识")
	}
	nodeID, instanceID := *job.NodeID, *job.TargetID

	unlock, err := s.teardownMu.lock(ctx, nodeID)
	if err != nil {
		return fmt.Errorf("sshgen: 撤权门控等待串行锁: %w", err)
	}
	defer unlock()

	deadline := time.Now().Add(s.cfg.TeardownTimeout)
	for {
		// 生成撤下该目标的快照并下发（离线时仅记录待应用版本）。
		version, err := s.regenerate(ctx, nodeID, instanceID)
		if err != nil {
			return fmt.Errorf("sshgen: 撤权快照生成失败: %w", err)
		}
		err = s.waitTeardownApplied(ctx, nodeID, instanceID, version, deadline)
		if err == nil {
			s.log.InfoContext(ctx, "破坏性前置撤权已确认应用",
				"node_id", nodeID, "instance_id", instanceID, "version", version, "job_kind", job.Kind)
			return nil
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			s.log.WarnContext(ctx, "破坏性前置撤权未确认（任务按未提交取消）",
				"node_id", nodeID, "instance_id", instanceID, "version", version, "error", err)
			return fmt.Errorf("sshgen: 撤权应用确认未完成: %w", err)
		}
		// 期望版本被并发触发点推进（目标可能被重新纳入）：重新生成排除快照再等待。
	}
}

// waitTeardownApplied 轮询等待节点确认应用撤权版本：
// applied_version == 期望版本 且 最后有效版本同步 且 快照不含该目标。
// 期望版本变化（并发触发）返回 errVersionMoved 供外层重新排除。
func (s *Service) waitTeardownApplied(ctx context.Context, nodeID, instanceID uuid.UUID, version int64, deadline time.Time) error {
	for {
		st, err := s.st.SSHSnapshotStatus(ctx, nodeID)
		if err != nil {
			return fmt.Errorf("读取快照状态: %w", err)
		}
		if st.Version != version {
			return errVersionMoved
		}
		if st.AppliedVersion != nil && *st.AppliedVersion == version &&
			st.LastValidVersion != nil && *st.LastValidVersion == version &&
			!snapshotHasTarget(st.Snapshot, instanceID) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("等待应用确认超时（期望版本 %d）", version)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.cfg.TeardownPollInterval):
		}
	}
}

var errVersionMoved = fmt.Errorf("期望版本已变化")
