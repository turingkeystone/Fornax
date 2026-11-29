// Package jobs 实现异步任务框架的业务层（设计 §2.4，任务 F05）：
// 受理校验（权限、节点可用性、资源归属、操作前置条件）、任务与期望变更同事务落库、
// Worker 领取分发与状态跟踪、回执确认、待核对流程、幂等重试与离线处置。
//
// 持久化事务沿用 internal/store（F02）；授权判定沿用 internal/authz（F04）。
// 真实节点分发（gRPC 管理通道）在 F08/F09 接入，本包以 Dispatcher 接口解耦；
// Incus 实际执行属 F11–F13。节点可用性按库内登记/连接/同步状态字段判定
// （实时连接维护属 F09）。
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// 受理/处置错误的种类哨兵（HTTP 映射见 handler.go 与规格 §5）。
var (
	// ErrInvalid 请求参数非法（400）。
	ErrInvalid = errors.New("jobs: 请求参数非法")
	// ErrForbidden 无授权（403）。
	ErrForbidden = errors.New("jobs: 无授权")
	// ErrNotFound 目标不存在（404）。
	ErrNotFound = errors.New("jobs: 目标不存在")
	// ErrNodeUnavailable 节点不可用：禁用/离线/未同步（409，设计 §3.4 拒绝新变更）。
	ErrNodeUnavailable = errors.New("jobs: 节点不可用")
	// ErrPrecondition 操作前置条件不满足（409）。
	ErrPrecondition = errors.New("jobs: 前置条件不满足")
	// ErrConflict 资源冲突：冲突键被未决任务持有、名称重复、独占 GPU 已分配（409）。
	ErrConflict = errors.New("jobs: 资源冲突")
	// ErrQuota 容器数量上限（409，设计 §5.2）。
	ErrQuota = errors.New("jobs: 超出数量上限")
)

// Error 为带稳定原因码的业务错误。Reason 供调用方精确定位（测试逐条断言），
// Keys 为冲突涉及的资源键（仅 ErrConflict）。
type Error struct {
	Kind    error // 上述哨兵之一
	Reason  string
	Message string
	Keys    []string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%v: %s (%s)", e.Kind, e.Message, e.Reason)
}

func (e *Error) Unwrap() error { return e.Kind }

func errf(kind error, reason, format string, args ...any) *Error {
	return &Error{Kind: kind, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// Reason 返回业务错误的稳定原因码；非本包错误返回空串。
func Reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// WriteGate 为节点写入接受判定函数（F09 注入，设计 §3.3/§3.4）：按库内节点
// 记录与操作种类判定能否执行管理写入，接受返回 nil，拒绝返回 *Error
// （Kind=ErrNodeUnavailable，Reason 为细化原因码）。未注入时沿用三字段判定。
type WriteGate func(n store.Node, kind string, now time.Time) *Error

// Service 为任务受理与状态跟踪服务。
type Service struct {
	st        *store.Store
	az        *authz.Engine
	log       *slog.Logger
	gate      WriteGate
	sshNotify SSHNotifier
	audit     store.AuditRecorder
}

// SetAuditRecorder 注入 F18 审计写入钩子（任务受理与结果落审计）；nil 关闭审计。
func (s *Service) SetAuditRecorder(r store.AuditRecorder) { s.audit = r }

// recordAudit 尽力写入审计（未注入时跳过）。
func (s *Service) recordAudit(ctx context.Context, ev store.AuditEvent) {
	if s.audit != nil {
		s.audit.RecordAudit(ctx, ev)
	}
}

// SSHNotifier 为实例状态变化后的 SSH 快照刷新通知（F15 注入）：
// 实例创建受理（账户映射分配）/回执确认/核对明确后按节点触发快照重新生成。
// 实现方尽力执行（错误自行记录），不得阻塞任务流程。
type SSHNotifier func(ctx context.Context, nodeID uuid.UUID)

// SetSSHNotifier 注入 F15 SSH 快照刷新通知；nil 关闭通知。
func (s *Service) SetSSHNotifier(n SSHNotifier) { s.sshNotify = n }

// sshNotifyTimeout 为提交后 SSH 刷新通知的独立超时上界（复查 M2）。
const sshNotifyTimeout = 30 * time.Second

// notifySSH 对实例种类任务触发节点 SSH 快照刷新（未注入时跳过）。
// 提交后刷新与请求生命周期解耦（复查 M2）：任务状态已落库，客户端断开/
// 管理流关断（ctx 取消）不得使刷新半途而废（撤权悬空）；独立超时上界。
func (s *Service) notifySSH(ctx context.Context, job *store.Job) {
	if s.sshNotify == nil || job.NodeID == nil {
		return
	}
	switch job.Kind {
	case KindInstanceCreate, KindInstanceDelete, KindInstancePower, KindInstanceRebuild:
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sshNotifyTimeout)
		defer cancel()
		s.sshNotify(ctx, *job.NodeID)
	}
}

// NewService 构建任务服务；store 与授权引擎不能为空。
func NewService(st *store.Store, az *authz.Engine) (*Service, error) {
	if st == nil {
		return nil, fmt.Errorf("jobs: store 不能为空")
	}
	if az == nil {
		return nil, fmt.Errorf("jobs: 授权引擎不能为空")
	}
	return &Service{st: st, az: az, log: slog.Default()}, nil
}

// SetWriteGate 注入 F09 写入接受判定（受理与分发前校验共用）；nil 恢复默认判定。
func (s *Service) SetWriteGate(g WriteGate) { s.gate = g }

// Store 暴露底层存储（Worker 与测试用）。
func (s *Service) Store() *store.Store { return s.st }

// authorize 执行逐项授权并把拒绝映射为业务错误（归属由引擎读库解析，F04）。
func (s *Service) authorize(ctx context.Context, actorID uuid.UUID, action authz.Action, target authz.Target) error {
	dec, err := s.az.Authorize(ctx, actorID, action, target)
	if err != nil {
		return fmt.Errorf("jobs: 授权判定: %w", err)
	}
	if dec.Allowed {
		return nil
	}
	switch dec.Reason {
	case authz.DenyUnauthenticated:
		return errf(ErrForbidden, "unauthenticated", "未认证")
	case authz.DenyTargetNotFound:
		return errf(ErrNotFound, "target_not_found", "目标不存在")
	case authz.DenyScopeMismatch:
		return errf(ErrInvalid, "scope_mismatch", "目标与操作不匹配")
	default: // DenyNoGrant
		return errf(ErrForbidden, "no_grant", "无此操作权限")
	}
}

// nodeAvailable 按库内状态判定节点是否接受管理写入（设计 §3.3/§3.4）：
// 登记启用 + 连接在线 + 同步完成。F09 注入 WriteGate 后按连接/心跳/组件健康/
// 同步/对账阶段细化判定（nodemgr.CanAcceptWrite）；未注入时沿用本三字段判定。
func nodeAvailable(n store.Node) bool {
	return n.State == "enabled" && n.ConnectionStatus == "online" && n.SyncStatus == "synced"
}

// nodeWritable 校验节点对指定操作是否接受写入：优先用注入的 F09 判定，
// 否则回退三字段判定。接受返回 nil。
func (s *Service) nodeWritable(n store.Node, kind string) *Error {
	if s.gate != nil {
		return s.gate(n, kind, time.Now())
	}
	if !nodeAvailable(n) {
		return errf(ErrNodeUnavailable, "node_unavailable",
			"节点不可用（state=%s connection=%s sync=%s）", n.State, n.ConnectionStatus, n.SyncStatus)
	}
	return nil
}

// requireNodeAvailable 读取节点并校验对指定操作的可用性；不存在 → ErrNotFound。
func (s *Service) requireNodeAvailable(ctx context.Context, nodeID uuid.UUID, kind string) (store.Node, error) {
	n, err := s.st.NodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.Node{}, errf(ErrNotFound, "node_not_found", "节点不存在")
		}
		return store.Node{}, err
	}
	if e := s.nodeWritable(n, kind); e != nil {
		return store.Node{}, e
	}
	return n, nil
}

// AcceptResult 为受理结果。Replayed=true 表示幂等键重放，返回原任务。
type AcceptResult struct {
	Job      *store.Job
	Replayed bool
}

// mapStoreError 把存储层错误映射为业务错误（冲突/不存在），其余原样返回。
func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, store.ErrResourceConflict) {
		return &Error{Kind: ErrConflict, Reason: "resource_locked", Message: "资源被未决任务占用", Keys: store.ConflictKeys(err)}
	}
	if errors.Is(err, store.ErrNotFound) {
		return errf(ErrNotFound, "not_found", "目标不存在")
	}
	return err
}
