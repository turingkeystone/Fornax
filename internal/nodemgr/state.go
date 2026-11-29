// Package nodemgr 实现 Controller 节点管理服务（F09，设计 §3.3/§3.4/§4.2）：
// 节点状态机与写入接受判定、对账编排（回执恢复→核验→授权应用→恢复写入）、
// 离线处置与兜底巡检、配置漂移处置、Worker 跨进程分发的内部 dispatch 端点。
//
// 连接/心跳/回执/资源事件落库复用 F08 internal/nodehub；任务处置复用 F05
// internal/jobs；门控与状态事件复用 F07 internal/enroll。Agent 应用逻辑（F10）、
// Executor/Adapter（F11–F14）、SSH 期望快照生成（F15）不在本包范围。
package nodemgr

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/store"
)

// KindDriftRestore 为漂移恢复期望任务种类（F09 新增，Executor 执行属 F11–F13）：
// 由漂移处置服务直接受理（不经 F05 用户端点），冲突键与期望变更同事务。
const KindDriftRestore = "drift_restore"

// 依赖组件名约定（F10 HealthProvider 须按此上报 ComponentHealth.name，设计 §4.1）。
const (
	ComponentExecutor   = "executor"    // Incus Executor
	ComponentSSHAdapter = "ssh-adapter" // SSH Policy Adapter
	ComponentWarpgate   = "warpgate"    // Warpgate
)

// Rejection 为写入接受拒绝（稳定原因码 + 可读消息）。
type Rejection struct {
	Reason  string
	Message string
}

func (r *Rejection) Error() string {
	return fmt.Sprintf("节点拒绝写入: %s (%s)", r.Message, r.Reason)
}

func reject(reason, format string, args ...any) *Rejection {
	return &Rejection{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// operationComponents 为操作→依赖组件映射（设计 §3.3：部分能力按操作依赖判定）。
// 未知操作不在表内，fail-closed 拒绝。
var operationComponents = map[string][]string{
	jobs.KindInstanceCreate:   {ComponentExecutor},
	jobs.KindInstanceDelete:   {ComponentExecutor},
	jobs.KindInstancePower:    {ComponentExecutor},
	jobs.KindInstanceRebuild:  {ComponentExecutor},
	jobs.KindInstanceResize:   {ComponentExecutor},
	jobs.KindVolumeCreate:     {ComponentExecutor},
	jobs.KindVolumeDelete:     {ComponentExecutor},
	jobs.KindVolumeResize:     {ComponentExecutor},
	jobs.KindGPUAssign:        {ComponentExecutor},
	jobs.KindGPUUnassign:      {ComponentExecutor},
	jobs.KindProjectProvision: {ComponentExecutor},
	KindDriftRestore:          {ComponentExecutor},
	"ssh_apply":               {ComponentSSHAdapter, ComponentWarpgate},
}

// heartbeatHealth 为 nodes.health_summary（Heartbeat protojson，camelCase）的解析视图。
type heartbeatHealth struct {
	AppHealthy bool `json:"appHealthy"`
	Components []struct {
		Name    string `json:"name"`
		Healthy bool   `json:"healthy"`
	} `json:"components"`
}

func parseHealth(raw json.RawMessage) heartbeatHealth {
	var h heartbeatHealth
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &h)
	}
	return h
}

// CanAcceptWrite 按库内节点记录与操作种类判定能否接受管理写入（设计 §3.3/§3.4）。
// 纯函数，跨进程一致（受理在 Controller、分发领取在 Worker 共用）。接受返回 nil；
// 拒绝返回 *Rejection（稳定原因码，HTTP 映射见规格 §8）。判定顺序先命中先拒绝。
func CanAcceptWrite(n store.Node, operation string, now time.Time) error {
	if n.State != "enabled" {
		return reject("node_disabled", "节点已禁用")
	}
	switch n.ConnectionStatus {
	case "offline":
		return reject("node_offline", "节点离线")
	case "connecting":
		return reject("node_connecting", "节点连接中")
	case "online":
	default:
		return reject("node_offline", "节点连接状态未知: %s", n.ConnectionStatus)
	}
	if n.LastSeenAt == nil || now.Sub(*n.LastSeenAt) > nodehub.DefaultHeartbeatTimeout {
		return reject("heartbeat_expired", "应用心跳超时")
	}
	switch n.SyncStatus {
	case "synced":
	case "failed":
		return reject("sync_failed", "节点同步失败")
	default: // syncing / unknown
		return reject("node_syncing", "节点同步中")
	}
	if n.ReconcileStatus != "ready" {
		return reject("reconcile_pending", "对账未完成")
	}
	health := parseHealth(n.HealthSummary)
	if !health.AppHealthy {
		return reject("app_unhealthy", "节点应用不健康")
	}
	components, ok := operationComponents[operation]
	if !ok {
		return reject("unknown_operation", "未知操作: %s", operation)
	}
	byName := make(map[string]bool, len(health.Components))
	for _, c := range health.Components {
		byName[c.Name] = c.Healthy
	}
	for _, name := range components {
		healthy, reported := byName[name]
		if !reported {
			return reject("component_unknown", "组件健康未知: %s", name)
		}
		if !healthy {
			return reject("component_unhealthy", "组件不健康: %s", name)
		}
	}
	return nil
}

// WriteGate 把 CanAcceptWrite 适配为 jobs.WriteGate（F05 受理与 Worker 分发前校验
// 经 jobs.Service.SetWriteGate 注入）。拒绝映射为 jobs.ErrNodeUnavailable + 细化原因码。
func WriteGate(n store.Node, kind string, now time.Time) *jobs.Error {
	err := CanAcceptWrite(n, kind, now)
	if err == nil {
		return nil
	}
	r, ok := err.(*Rejection)
	if !ok {
		return &jobs.Error{Kind: jobs.ErrNodeUnavailable, Reason: "node_unavailable", Message: err.Error()}
	}
	return &jobs.Error{Kind: jobs.ErrNodeUnavailable, Reason: r.Reason, Message: r.Message}
}

// 管理状态派生视图取值（规格 §2，由库内字段推导，不新增状态列）。
const (
	MgmtOffline    = "offline"    // 已登记离线
	MgmtConnecting = "connecting" // 连接中
	MgmtSyncing    = "syncing"    // 同步中（含同步失败）
	MgmtReady      = "ready"      // 就绪
	MgmtDegraded   = "degraded"   // 降级（部分能力）
	MgmtDisabled   = "disabled"   // 禁用
)

// MgmtState 推导节点管理状态（规格 §2 文字图）。未注册不是库内状态（节点不存在）。
func MgmtState(n store.Node) string {
	if n.State != "enabled" {
		return MgmtDisabled
	}
	switch n.ConnectionStatus {
	case "offline":
		return MgmtOffline
	case "connecting":
		return MgmtConnecting
	case "online":
	default:
		return MgmtOffline
	}
	if n.SyncStatus != "synced" || n.ReconcileStatus != "ready" {
		return MgmtSyncing
	}
	health := parseHealth(n.HealthSummary)
	if !health.AppHealthy {
		return MgmtDegraded
	}
	for _, c := range health.Components {
		if !c.Healthy {
			return MgmtDegraded
		}
	}
	return MgmtReady
}
