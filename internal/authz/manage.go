package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

var (
	// ErrForbidden 表示操作者不具备所需权限（授权管理仅 platform_admin）。
	ErrForbidden = errors.New("authz: 无权限")
	// ErrInvalid 表示授予/撤销请求参数非法（作用域×权限组合、角色名、目标形态）。
	ErrInvalid = errors.New("authz: 非法请求")
)

// requireAdmin 校验操作者持有 platform_admin；授权管理接口本身仅平台管理员可用。
func (e *Engine) requireAdmin(ctx context.Context, adminID uuid.UUID) error {
	if adminID == uuid.Nil {
		return ErrForbidden
	}
	admin, err := e.st.HasGrant(ctx, adminID, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	if err != nil {
		return fmt.Errorf("authz: 查询平台管理员授权: %w", err)
	}
	if !admin {
		return ErrForbidden
	}
	return nil
}

// Grant 授予单条权限（幂等：重复授予返回既有记录）。
// 操作者必须为 platform_admin；授予对象与目标必须存在（store.ErrNotFound）。
// 作用域×权限组合非法返回 ErrInvalid。
func (e *Engine) Grant(ctx context.Context, adminID uuid.UUID, p store.CreateGrantParams) (store.Grant, error) {
	if err := e.requireAdmin(ctx, adminID); err != nil {
		return store.Grant{}, err
	}
	p.GrantedBy = adminID
	if err := p.Validate(); err != nil {
		return store.Grant{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := validateGrantTarget(ctx, e, p); err != nil {
		return store.Grant{}, err
	}
	g, err := e.st.CreateGrant(ctx, p)
	if err != nil {
		return store.Grant{}, err
	}
	// F18：授权变更审计（操作者/目标/动作/授权结果）。
	e.recordAudit(ctx, store.AuditEvent{
		ActorID: &adminID, TargetKind: string(p.Scope), TargetID: p.TargetID,
		Action: store.AuditGrantCreate, AuthorizationResult: store.AuditAuthAllowed,
		Details: grantAuditDetails(p.UserID, p.Scope, p.TargetID, p.Permission),
	})
	// F15：实例 ssh 授权授予即时触发目标节点快照刷新（设计 §9.2）。
	if p.Scope == store.ScopeInstance && p.Permission == store.PermissionSSH && p.TargetID != nil {
		e.notifySSHRefresh(ctx, *p.TargetID)
	}
	return g, nil
}

// GrantRole 按角色模板对实例批量授予（单事务、幂等）。
// 模板沿用 F02 常量：viewer=view；operator=view+ssh+power；manager=view+ssh+power+resize。
// 模板只适用于实例作用域（解释项，见规格 §4）；实例创建/删除/卷管理一律单独授予。
func (e *Engine) GrantRole(ctx context.Context, adminID, userID, instanceID uuid.UUID, role string) ([]store.Grant, error) {
	if err := e.requireAdmin(ctx, adminID); err != nil {
		return nil, err
	}
	tmpl, ok := roleByName(role)
	if !ok {
		return nil, fmt.Errorf("%w: 未知角色模板 %q", ErrInvalid, role)
	}
	if _, err := e.st.UserByID(ctx, userID); err != nil {
		return nil, err
	}
	if _, err := e.st.InstanceByID(ctx, instanceID); err != nil {
		return nil, err
	}
	params := make([]store.CreateGrantParams, 0, len(tmpl.Permissions))
	hasSSH := false
	for _, perm := range tmpl.Permissions {
		if perm == store.PermissionSSH {
			hasSSH = true
		}
		params = append(params, store.CreateGrantParams{
			UserID:     userID,
			Scope:      store.ScopeInstance,
			TargetID:   &instanceID,
			Permission: perm,
			GrantedBy:  adminID,
		})
	}
	grants, err := e.st.CreateGrants(ctx, params)
	if err != nil {
		return nil, err
	}
	// F18：角色模板批量授予审计。
	e.recordAudit(ctx, store.AuditEvent{
		ActorID: &adminID, TargetKind: string(store.ScopeInstance), TargetID: &instanceID,
		Action: store.AuditGrantRole, AuthorizationResult: store.AuditAuthAllowed,
		Details: mustAuditJSON(map[string]any{"user_id": userID.String(), "role": role, "count": len(grants)}),
	})
	// F15：角色模板含 ssh 时即时触发目标节点快照刷新。
	if hasSSH {
		e.notifySSHRefresh(ctx, instanceID)
	}
	return grants, nil
}

// Revoke 撤销单条授权，即时生效（判定每次读库）。不存在返回 store.ErrNotFound；
// 作用域×权限组合或目标形态非法返回 ErrInvalid。
func (e *Engine) Revoke(ctx context.Context, adminID, userID uuid.UUID, scope store.Scope, targetID *uuid.UUID, permission store.Permission) error {
	if err := e.requireAdmin(ctx, adminID); err != nil {
		return err
	}
	p := store.CreateGrantParams{UserID: userID, Scope: scope, TargetID: targetID, Permission: permission, GrantedBy: adminID}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := e.st.DeleteGrant(ctx, userID, scope, targetID, permission); err != nil {
		return err
	}
	// F18：授权撤销审计。
	e.recordAudit(ctx, store.AuditEvent{
		ActorID: &adminID, TargetKind: string(scope), TargetID: targetID,
		Action: store.AuditGrantRevoke, AuthorizationResult: store.AuditAuthAllowed,
		Details: grantAuditDetails(userID, scope, targetID, permission),
	})
	// F15：实例 ssh 授权撤销即时触发目标节点快照刷新（撤权先生效，设计 §9.2）。
	if scope == store.ScopeInstance && permission == store.PermissionSSH && targetID != nil {
		e.notifySSHRefresh(ctx, *targetID)
	}
	return nil
}

// ListGrants 列出授权（仅 platform_admin），过滤条件见 store.GrantFilter。
func (e *Engine) ListGrants(ctx context.Context, adminID uuid.UUID, filter store.GrantFilter) ([]store.Grant, error) {
	if err := e.requireAdmin(ctx, adminID); err != nil {
		return nil, err
	}
	return e.st.ListGrants(ctx, filter)
}

// validateGrantTarget 校验授予对象与目标存在性（平台作用域无目标对象）。
func validateGrantTarget(ctx context.Context, e *Engine, p store.CreateGrantParams) error {
	if _, err := e.st.UserByID(ctx, p.UserID); err != nil {
		return err
	}
	if p.TargetID != nil {
		switch p.Scope {
		case store.ScopeProject:
			if _, err := e.st.ProjectByID(ctx, *p.TargetID); err != nil {
				return err
			}
		case store.ScopeInstance:
			if _, err := e.st.InstanceByID(ctx, *p.TargetID); err != nil {
				return err
			}
		}
	}
	return nil
}

func roleByName(name string) (store.RoleTemplate, bool) {
	for _, tmpl := range store.RoleTemplates() {
		if tmpl.Name == name {
			return tmpl, true
		}
	}
	return store.RoleTemplate{}, false
}

// --- 有效权限查询（供面板按权限渲染） ---

// ProjectPermissions 为单个 Project 上的有效权限摘要。
type ProjectPermissions struct {
	ProjectID   uuid.UUID
	Permissions []store.Permission
}

// InstancePermissions 为单个实例上的有效权限摘要：
// 实例作用域授权（含 instance_delete，迁移 00008 起登记在实例作用域），
// 并入归属 Project 的 view（Project view 授予项目内实例的只读可见性，
// 解释项 E4；不隐含任何操作能力）。
type InstancePermissions struct {
	InstanceID  uuid.UUID
	ProjectID   uuid.UUID
	Permissions []store.Permission
}

// Summary 为用户有效权限摘要。PlatformAdmin=true 时隐含全部资源的
// 查看与操作能力（面板据此放开渲染）；Projects 只列显式 Project 授权，
// Instances 列显式实例授权及 Project view 派生的只读可见性（E4）。
// 已删除（lifecycle_state='deleted'）实例与已不存在的 Project 不出现在摘要中
// （目标存在性兜底，规格 §8）。
type Summary struct {
	PlatformAdmin bool
	Projects      []ProjectPermissions
	Instances     []InstancePermissions
}

// EffectivePermissions 汇总用户在可见目标上的有效权限（本人查询，无需管理员）。
func (e *Engine) EffectivePermissions(ctx context.Context, userID uuid.UUID) (Summary, error) {
	if userID == uuid.Nil {
		return Summary{}, ErrForbidden
	}
	grants, err := e.st.ListGrants(ctx, store.GrantFilter{UserID: &userID})
	if err != nil {
		return Summary{}, err
	}
	summary := Summary{
		Projects:  make([]ProjectPermissions, 0),
		Instances: make([]InstancePermissions, 0),
	}
	projectPerms := make(map[uuid.UUID]map[store.Permission]bool)
	instancePerms := make(map[uuid.UUID]map[store.Permission]bool)
	viewProjects := make(map[uuid.UUID]bool)
	for _, g := range grants {
		switch g.Scope {
		case store.ScopePlatform:
			if g.Permission == store.PermissionPlatformAdmin {
				summary.PlatformAdmin = true
			}
		case store.ScopeProject:
			if g.TargetID == nil {
				continue
			}
			if projectPerms[*g.TargetID] == nil {
				projectPerms[*g.TargetID] = make(map[store.Permission]bool)
			}
			projectPerms[*g.TargetID][g.Permission] = true
			if g.Permission == store.PermissionView {
				viewProjects[*g.TargetID] = true
			}
		case store.ScopeInstance:
			if g.TargetID == nil {
				continue
			}
			if instancePerms[*g.TargetID] == nil {
				instancePerms[*g.TargetID] = make(map[store.Permission]bool)
			}
			instancePerms[*g.TargetID][g.Permission] = true
		}
	}
	// projects 汇总以目标存在性兜底（规格 §8）：grants.target_id 为多态引用
	// 无外键，Project 删除后残留授权不出现在摘要（与实例侧过滤一致），
	// 也不再对已删除 Project 发起实例查询。
	projectIDs := make([]uuid.UUID, 0, len(projectPerms))
	for id := range projectPerms {
		projectIDs = append(projectIDs, id)
	}
	existingProjects, err := e.st.ProjectsByIDs(ctx, projectIDs)
	if err != nil {
		return Summary{}, err
	}
	existing := make(map[uuid.UUID]bool, len(existingProjects))
	for _, p := range existingProjects {
		existing[p.ID] = true
	}
	for id := range projectPerms {
		if !existing[id] {
			delete(projectPerms, id)
			delete(viewProjects, id)
		}
	}
	for id, perms := range projectPerms {
		summary.Projects = append(summary.Projects, ProjectPermissions{ProjectID: id, Permissions: sortedPermissions(perms)})
	}
	sort.Slice(summary.Projects, func(i, j int) bool {
		return summary.Projects[i].ProjectID.String() < summary.Projects[j].ProjectID.String()
	})

	// 实例摘要覆盖：持有实例授权的目标 + 持有 Project view 的 Project 下实例
	// （只读可见性，解释项 E4）。卷的可见性由 projects 列表中的 view 表达，
	// 摘要不单列卷（卷查看/管理权限均登记在 Project 作用域）。
	instanceIDs := make([]uuid.UUID, 0, len(instancePerms))
	for id := range instancePerms {
		instanceIDs = append(instanceIDs, id)
	}
	viewProjectIDs := make([]uuid.UUID, 0, len(viewProjects))
	for id := range viewProjects {
		viewProjectIDs = append(viewProjectIDs, id)
	}
	byIDs, err := e.st.InstancesByIDs(ctx, instanceIDs)
	if err != nil {
		return Summary{}, err
	}
	byProjects, err := e.st.InstancesByProjects(ctx, viewProjectIDs)
	if err != nil {
		return Summary{}, err
	}
	seen := make(map[uuid.UUID]bool)
	for _, inst := range append(byIDs, byProjects...) {
		if seen[inst.ID] || inst.LifecycleState == "deleted" {
			continue
		}
		seen[inst.ID] = true
		perms := make(map[store.Permission]bool)
		for p := range instancePerms[inst.ID] {
			perms[p] = true
		}
		if viewProjects[inst.ProjectID] {
			perms[store.PermissionView] = true
		}
		summary.Instances = append(summary.Instances, InstancePermissions{
			InstanceID:  inst.ID,
			ProjectID:   inst.ProjectID,
			Permissions: sortedPermissions(perms),
		})
	}
	sort.Slice(summary.Instances, func(i, j int) bool {
		return summary.Instances[i].InstanceID.String() < summary.Instances[j].InstanceID.String()
	})
	return summary, nil
}

func sortedPermissions(set map[store.Permission]bool) []store.Permission {
	perms := make([]store.Permission, 0, len(set))
	for p := range set {
		perms = append(perms, p)
	}
	sort.Slice(perms, func(i, j int) bool { return perms[i] < perms[j] })
	return perms
}

// grantAuditDetails 构造授权变更审计摘要（只含标识，不含凭据）。
func grantAuditDetails(userID uuid.UUID, scope store.Scope, targetID *uuid.UUID, permission store.Permission) json.RawMessage {
	d := map[string]any{"user_id": userID.String(), "scope": string(scope), "permission": string(permission)}
	if targetID != nil {
		d["target_id"] = targetID.String()
	}
	return mustAuditJSON(d)
}

func mustAuditJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}
