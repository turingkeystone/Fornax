package authz

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// DenyReason 为拒绝原因分类。
type DenyReason string

const (
	// DenyUnauthenticated 未认证（调用方未携带有效身份）。
	DenyUnauthenticated DenyReason = "unauthenticated"
	// DenyNoGrant 无授权（目标存在，但用户未持有所需权限）。
	DenyNoGrant DenyReason = "no_grant"
	// DenyTargetNotFound 目标不存在（经存储层核验）。
	DenyTargetNotFound DenyReason = "target_not_found"
	// DenyScopeMismatch 作用域不符（动作未知、目标种类与动作不匹配或目标标识缺失）。
	DenyScopeMismatch DenyReason = "scope_mismatch"
)

// Decision 为授权判定结果。Allowed=true 时 Reason 为空。
type Decision struct {
	Allowed bool
	Reason  DenyReason
}

func allow() Decision                 { return Decision{Allowed: true} }
func deny(reason DenyReason) Decision { return Decision{Reason: reason} }

// Engine 为授权判定引擎。每次判定实时读库（无缓存），撤销即时生效。
type Engine struct {
	st         *store.Store
	sshRefresh SSHRefreshFunc
	audit      store.AuditRecorder
}

// SetAuditRecorder 注入 F18 审计写入钩子（授权变更落审计）；nil 关闭审计。
func (e *Engine) SetAuditRecorder(r store.AuditRecorder) { e.audit = r }

// recordAudit 尽力写入审计（未注入时跳过）。
func (e *Engine) recordAudit(ctx context.Context, ev store.AuditEvent) {
	if e.audit != nil {
		e.audit.RecordAudit(ctx, ev)
	}
}

// SSHRefreshFunc 为 SSH 授权变化后的节点快照刷新通知（F15 注入）：
// 实例 ssh 授权授予/撤销后按目标实例所在节点触发快照重新生成。
// 实现方尽力执行（错误自行记录），不得阻塞授权管理流程。
type SSHRefreshFunc func(ctx context.Context, nodeID uuid.UUID)

// SetSSHRefresh 注入 F15 SSH 快照刷新通知；nil 关闭通知。
func (e *Engine) SetSSHRefresh(f SSHRefreshFunc) { e.sshRefresh = f }

// sshRefreshTimeout 为提交后 SSH 刷新通知的独立超时上界（复查 M2）。
const sshRefreshTimeout = 30 * time.Second

// notifySSHRefresh 解析实例所在节点并触发快照刷新（未注入时跳过）。
// 尽力执行：解析/刷新失败仅记录（授权已生效，后续触发点/重连对账兜底）。
// 提交后刷新与请求生命周期解耦（复查 M2）：授权变更已落库，客户端断开
// （请求 ctx 取消）不得使刷新半途而废（撤权悬空）；独立超时上界。
func (e *Engine) notifySSHRefresh(ctx context.Context, instanceID uuid.UUID) {
	if e.sshRefresh == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sshRefreshTimeout)
	defer cancel()
	inst, err := e.st.InstanceByID(ctx, instanceID)
	if err != nil {
		slog.ErrorContext(ctx, "SSH 授权变化后解析实例节点失败", "instance_id", instanceID, "error", err)
		return
	}
	e.sshRefresh(ctx, inst.NodeID)
}

// NewEngine 构建授权引擎；store 不能为空。
func NewEngine(st *store.Store) (*Engine, error) {
	if st == nil {
		return nil, fmt.Errorf("authz: store 不能为空")
	}
	return &Engine{st: st}, nil
}

// Authorize 判定用户对目标执行动作是否获准（设计 §2.2：逐项授权，每次提交都校验）。
//
// 判定顺序：
//  1. userID 为零值 → 未认证；
//  2. 动作未知或目标种类/标识与动作需求不符 → 作用域不符；
//  3. 经存储层解析目标存在性与归属（project→node/user，instance/volume→project），
//     不存在 → 目标不存在；不信任调用方传入的归属声明；
//  4. platform_admin 隐含对全部资源的查看与操作能力（解释项，见规格 §3）→ 允许；
//  5. 校验所需作用域×目标×权限的授权记录；实例查看类权限另可由归属 Project 的
//     view 满足（Project view 的只读可见性，解释项 E4）；均缺失 → 无授权。
//
// 仅基础设施错误（数据库等）返回 error；授权拒绝以 Decision 表达。
func (e *Engine) Authorize(ctx context.Context, userID uuid.UUID, action Action, target Target) (Decision, error) {
	if userID == uuid.Nil {
		return deny(DenyUnauthenticated), nil
	}
	req, ok := ActionRequirement(action)
	if !ok {
		return deny(DenyScopeMismatch), nil
	}
	if target.Kind != req.TargetKind {
		return deny(DenyScopeMismatch), nil
	}
	if target.Kind != TargetPlatform && target.ID == uuid.Nil {
		return deny(DenyScopeMismatch), nil
	}

	// 解析目标存在性与授权校验落点（grantTarget）。
	// 实例作用域权限（含 instance_delete，迁移 00008）一律落在实例本身；
	// 卷权限落在归属 Project。instanceProjectID 供 Project view 只读可见性判定。
	grantTarget := target.ID
	var instanceProjectID uuid.UUID
	switch target.Kind {
	case TargetPlatform:
		// 平台目标无对象记录。
	case TargetProject:
		if _, err := e.st.ProjectByID(ctx, target.ID); err != nil {
			return notFoundOrErr(err)
		}
	case TargetInstance:
		inst, err := e.st.InstanceByID(ctx, target.ID)
		if err != nil {
			return notFoundOrErr(err)
		}
		instanceProjectID = inst.ProjectID
	case TargetVolume:
		vol, err := e.st.VolumeByID(ctx, target.ID)
		if err != nil {
			return notFoundOrErr(err)
		}
		if req.Scope == store.ScopeProject {
			grantTarget = vol.ProjectID
		}
	}

	// platform_admin 全通（目标存在性已核验）。
	admin, err := e.st.HasGrant(ctx, userID, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	if err != nil {
		return Decision{}, fmt.Errorf("authz: 查询平台管理员授权: %w", err)
	}
	if admin {
		return allow(), nil
	}

	var targetPtr *uuid.UUID
	if req.Scope != store.ScopePlatform {
		targetPtr = &grantTarget
	}
	granted, err := e.st.HasGrant(ctx, userID, req.Scope, targetPtr, req.Permission)
	if err != nil {
		return Decision{}, fmt.Errorf("authz: 查询授权: %w", err)
	}
	if !granted {
		// Project view 授予项目内实例的只读可见性（设计 §2.2，解释项 E4）：
		// 仅实例查看类权限（view）可由归属 Project 的 view 满足；
		// ssh/power/resize/instance_delete 等操作权限不隐含，仍须逐项显式授权。
		if target.Kind == TargetInstance && req.Permission == store.PermissionView {
			projectView, err := e.st.HasGrant(ctx, userID, store.ScopeProject, &instanceProjectID, store.PermissionView)
			if err != nil {
				return Decision{}, fmt.Errorf("authz: 查询 Project 查看授权: %w", err)
			}
			if projectView {
				return allow(), nil
			}
		}
		return deny(DenyNoGrant), nil
	}
	return allow(), nil
}

func notFoundOrErr(err error) (Decision, error) {
	if errors.Is(err, store.ErrNotFound) {
		return deny(DenyTargetNotFound), nil
	}
	return Decision{}, fmt.Errorf("authz: 解析目标: %w", err)
}
