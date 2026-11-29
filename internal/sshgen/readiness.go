package sshgen

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/adapter"
	"github.com/turingkeystone/fornax/internal/store"
)

// 就绪门控（设计 §7.2：目标地址、Host Key、Linux 账户和访问权限均核验后
// 开放 SSH；§3.4：新节点以首次有效授权生效为开放 SSH 的前置条件）。
// 实例 SSH 就绪 = 创建完成 + Host Key 登记 + 账户核验 + 存在有效 ssh 授权
// + 所需快照版本已被该节点确认应用（完整快照语义：节点收敛到当前期望版本）。

// 就绪拒绝原因码（稳定，供面板定位；Ready=true 时为空）。
const (
	ReasonInstanceDeleted      = "instance_deleted"       // 实例已删除
	ReasonInstanceNotCreated   = "instance_not_created"   // 创建未完成（pending/creating/failed/过渡态）
	ReasonHostKeyMissing       = "host_key_missing"       // LXC Host Key 未登记
	ReasonAddressMissing       = "address_missing"        // LXC SSH 地址未登记
	ReasonAccountMissing       = "account_missing"        // Linux 账户映射缺失
	ReasonNodeEndpointMissing  = "node_endpoint_missing"  // 节点 Warpgate SSH 入口未登记
	ReasonNoSSHGrant           = "no_ssh_grant"           // 不存在有效 ssh 授权
	ReasonSnapshotNotGenerated = "snapshot_not_generated" // 期望快照未生成
	ReasonSSHNeverValid        = "ssh_never_valid"        // 节点首次有效授权尚未生效（新节点门控）
	ReasonSnapshotNotApplied   = "snapshot_not_applied"   // 所需快照版本未被节点确认应用
	ReasonTargetNotInSnapshot  = "target_not_in_snapshot" // 实例目标不在当前期望快照
)

// ConnectionInfo 为 SSH 连接信息（节点 Warpgate 入口 + 容器内登录账户）。
type ConnectionInfo struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	TargetName string `json:"target_name"`
}

// InstanceSSHInfo 为实例 SSH 就绪评估结果。
type InstanceSSHInfo struct {
	InstanceID     uuid.UUID
	NodeID         uuid.UUID
	LifecycleState string
	Ready          bool
	Reasons        []string
	DesiredVersion int64
	AppliedVersion *int64
	// Connection 在节点入口与账户映射均已登记时非 nil（是否对调用方展示
	// 由 HTTP 层按 ssh 授权决定）。
	Connection *ConnectionInfo
}

// InstanceSSHStatus 评估实例 SSH 就绪（逐条核验，收集全部未满足原因）。
// 实例不存在返回 store.ErrNotFound。
func (s *Service) InstanceSSHStatus(ctx context.Context, instanceID uuid.UUID) (*InstanceSSHInfo, error) {
	inst, err := s.st.InstanceDetailByID(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	info := &InstanceSSHInfo{
		InstanceID:     inst.ID,
		NodeID:         inst.NodeID,
		LifecycleState: inst.LifecycleState,
		Reasons:        []string{},
	}

	// ① 创建完成（已确认的实际生命周期；停机仍视为创建完成，
	// 运行状态由面板另行展示，设计 §2.1）。
	switch inst.LifecycleState {
	case "running", "stopped":
	case "deleted":
		info.Reasons = append(info.Reasons, ReasonInstanceDeleted)
	default:
		info.Reasons = append(info.Reasons, ReasonInstanceNotCreated)
	}

	// ② Host Key 登记。
	hostKeys, err := s.st.ActiveInstanceHostKeys(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if _, ok := selectHostKey(hostKeys); !ok {
		info.Reasons = append(info.Reasons, ReasonHostKeyMissing)
	}

	// ③ 目标地址（LXC SSH 地址）。
	addr, err := s.st.InstanceSSHAddress(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if addr == "" {
		info.Reasons = append(info.Reasons, ReasonAddressMissing)
	}

	// ④ Linux 账户核验（Project 归属用户在实例所在节点的账户映射）。
	proj, err := s.st.ProjectByID(ctx, inst.ProjectID)
	if err != nil {
		return nil, err
	}
	var username string
	acct, err := s.st.LinuxAccountByNodeUser(ctx, inst.NodeID, proj.UserID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		info.Reasons = append(info.Reasons, ReasonAccountMissing)
	case err != nil:
		return nil, err
	default:
		username = acct.Username
	}

	// ⑤ 节点 Warpgate SSH 入口（连接信息；未登记不就绪，fail-closed）。
	host, port, err := s.st.NodeSSHEndpoint(ctx, inst.NodeID)
	if err != nil {
		return nil, err
	}
	if host == "" || port == 0 {
		info.Reasons = append(info.Reasons, ReasonNodeEndpointMissing)
	}
	if host != "" && port != 0 && username != "" {
		info.Connection = &ConnectionInfo{Host: host, Port: port, Username: username, TargetName: inst.Name}
	}

	// ⑥ 存在有效 ssh 授权。
	hasGrant, err := s.st.InstanceHasSSHGrant(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if !hasGrant {
		info.Reasons = append(info.Reasons, ReasonNoSSHGrant)
	}

	// ⑦ 所需快照版本已被节点确认应用（含新节点首次有效授权门控）。
	st, err := s.st.SSHSnapshotStatus(ctx, inst.NodeID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		info.Reasons = append(info.Reasons, ReasonSnapshotNotGenerated)
	case err != nil:
		return nil, err
	default:
		info.DesiredVersion = st.Version
		info.AppliedVersion = st.AppliedVersion
		if st.Version == 0 {
			info.Reasons = append(info.Reasons, ReasonSnapshotNotGenerated)
		} else if st.AppliedVersion == nil || st.LastValidVersion == nil {
			info.Reasons = append(info.Reasons, ReasonSSHNeverValid)
		} else if *st.AppliedVersion != st.Version {
			info.Reasons = append(info.Reasons, ReasonSnapshotNotApplied)
		} else if !snapshotHasTarget(st.Snapshot, instanceID) {
			info.Reasons = append(info.Reasons, ReasonTargetNotInSnapshot)
		} else if info.Connection != nil {
			// 目标名以快照登记为准（重名消歧后可能与实例名不同）。
			if name := snapshotTargetName(st.Snapshot, instanceID); name != "" {
				info.Connection.TargetName = name
			}
		}
	}

	info.Ready = len(info.Reasons) == 0
	return info, nil
}

// snapshotHasTarget 判定快照是否包含实例目标。
func snapshotHasTarget(raw []byte, instanceID uuid.UUID) bool {
	snap, err := adapter.ParseSnapshot(raw)
	if err != nil {
		return false
	}
	for _, t := range snap.Targets {
		if t.ID == instanceID.String() {
			return true
		}
	}
	return false
}

// snapshotTargetName 取快照中实例目标名；不存在返回空串。
func snapshotTargetName(raw []byte, instanceID uuid.UUID) string {
	snap, err := adapter.ParseSnapshot(raw)
	if err != nil {
		return ""
	}
	for _, t := range snap.Targets {
		if t.ID == instanceID.String() {
			return t.Name
		}
	}
	return ""
}

// NodeSSHStatus 为节点 SSH 同步状态（管理员视图）。
type NodeSSHStatus struct {
	NodeID           uuid.UUID
	DesiredVersion   int64
	AppliedVersion   *int64
	LastValidVersion *int64
}

// NodeSSHStatus 读取节点期望/已应用/最后有效版本；节点不存在返回
// store.ErrNotFound；无快照登记按期望版本 0 返回（应用状态为 nil）。
func (s *Service) NodeSSHStatus(ctx context.Context, nodeID uuid.UUID) (*NodeSSHStatus, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return nil, err
	}
	out := &NodeSSHStatus{NodeID: nodeID}
	st, err := s.st.SSHSnapshotStatus(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.DesiredVersion = st.Version
	out.AppliedVersion = st.AppliedVersion
	out.LastValidVersion = st.LastValidVersion
	return out, nil
}
