package authz

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供授权管理与有效权限 HTTP 端点（路径与错误映射见 docs/specs/F04-authorization.md）：
//
//	GET    /api/grants          列出授权（platform_admin）
//	POST   /api/grants          授予权限 / 按角色模板批量授予（platform_admin）
//	DELETE /api/grants          撤销授权，即时生效（platform_admin）
//	GET    /api/me/permissions  当前用户有效权限摘要（需会话）
type Handler struct {
	engine *Engine
	log    *slog.Logger
}

// NewHandler 构建授权 HTTP 处理器。
func NewHandler(e *Engine) (*Handler, error) {
	if e == nil {
		return nil, fmt.Errorf("authz: engine 不能为空")
	}
	return &Handler{engine: e, log: slog.Default()}, nil
}

// Register 在 mux 上挂载授权路由。认证与 CSRF 复用 internal/auth 中间件；
// 授权管理三个端点叠加 RequirePermission(grant_manage)（仅 platform_admin）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler) {
	admin := func(next http.Handler) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(
			h.RequirePermission(ActionGrantManage, PlatformTargetResolver)(next)))
	}
	mux.Handle("GET /api/grants", admin(http.HandlerFunc(h.handleListGrants)))
	mux.Handle("POST /api/grants", admin(http.HandlerFunc(h.handleCreateGrant)))
	mux.Handle("DELETE /api/grants", admin(http.HandlerFunc(h.handleDeleteGrant)))
	mux.Handle("GET /api/me/permissions", ah.RequireSession(http.HandlerFunc(h.handleMyPermissions)))
}

// --- RequirePermission 中间件助手（供后续业务路由使用） ---

// TargetResolver 从请求解析授权目标（如路径参数）。解析失败返回错误 → 400。
type TargetResolver func(r *http.Request) (Target, error)

// PlatformTargetResolver 解析平台目标（平台管理动作用）。
func PlatformTargetResolver(_ *http.Request) (Target, error) { return PlatformTarget(), nil }

// RequirePermission 是逐项授权中间件：要求请求上下文已注入身份
// （先经 auth.RequireSession），解析目标后调用判定引擎。
// 拒绝映射：未认证 401；无授权 403；目标不存在 404；作用域不符 400。
func (h *Handler) RequirePermission(action Action, resolve TargetResolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := auth.IdentityFromContext(r.Context())
			if !ok {
				auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
				return
			}
			target, err := resolve(r)
			if err != nil {
				auth.WriteError(w, http.StatusBadRequest, "invalid_request", "目标参数非法")
				return
			}
			dec, err := h.engine.Authorize(r.Context(), id.UserID, action, target)
			if err != nil {
				h.log.ErrorContext(r.Context(), "授权判定失败", "error", err)
				auth.WriteError(w, http.StatusInternalServerError, "internal_error", "内部错误")
				return
			}
			if !dec.Allowed {
				status, code, msg := denyResponse(dec.Reason)
				auth.WriteError(w, status, code, msg)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func denyResponse(reason DenyReason) (int, string, string) {
	switch reason {
	case DenyUnauthenticated:
		return http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效"
	case DenyTargetNotFound:
		return http.StatusNotFound, "not_found", "目标不存在"
	case DenyScopeMismatch:
		return http.StatusBadRequest, "invalid_target", "目标与操作不匹配"
	default: // DenyNoGrant
		return http.StatusForbidden, "forbidden", "无此操作权限"
	}
}

// --- JSON 表示 ---

type grantJSON struct {
	ID         string  `json:"id"`
	UserID     string  `json:"user_id"`
	Scope      string  `json:"scope"`
	TargetID   *string `json:"target_id"`
	Permission string  `json:"permission"`
	GrantedBy  *string `json:"granted_by"`
	CreatedAt  string  `json:"created_at"`
}

func toGrantJSON(g store.Grant) grantJSON {
	out := grantJSON{
		ID:         g.ID.String(),
		UserID:     g.UserID.String(),
		Scope:      string(g.Scope),
		Permission: string(g.Permission),
		CreatedAt:  g.CreatedAt.UTC().Format(time.RFC3339),
	}
	if g.TargetID != nil {
		s := g.TargetID.String()
		out.TargetID = &s
	}
	if g.GrantedBy != nil {
		s := g.GrantedBy.String()
		out.GrantedBy = &s
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeManageError 把授权管理错误映射为 HTTP 状态（规格 §5）。
func (h *Handler) writeManageError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrForbidden):
		auth.WriteError(w, http.StatusForbidden, "forbidden", "无此操作权限")
	case errors.Is(err, ErrInvalid):
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "目标不存在")
	default:
		h.log.ErrorContext(r.Context(), "授权管理失败", "error", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal_error", "内部错误")
	}
}

// --- 端点 ---

func (h *Handler) handleListGrants(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	q := r.URL.Query()
	var filter store.GrantFilter
	if v := q.Get("user_id"); v != "" {
		uid, err := uuid.Parse(v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		filter.UserID = &uid
	}
	if v := q.Get("scope"); v != "" {
		scope := store.Scope(v)
		if store.ScopePermissions(scope) == nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		filter.Scope = &scope
	}
	if v := q.Get("target_id"); v != "" {
		tid, err := uuid.Parse(v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		filter.TargetID = &tid
	}
	grants, err := h.engine.ListGrants(r.Context(), id.UserID, filter)
	if err != nil {
		h.writeManageError(w, r, err)
		return
	}
	out := make([]grantJSON, 0, len(grants))
	for _, g := range grants {
		out = append(out, toGrantJSON(g))
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": out})
}

// createGrantRequest 为授予请求体：permission 单条授予，或 role 按模板批量授予（二选一）。
type createGrantRequest struct {
	UserID     string `json:"user_id"`
	Scope      string `json:"scope"`
	TargetID   string `json:"target_id"`
	Permission string `json:"permission"`
	Role       string `json:"role"`
}

func (h *Handler) handleCreateGrant(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	var req createGrantRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
		return
	}
	userID, err := uuid.Parse(req.UserID)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
		return
	}

	if req.Role != "" {
		// 角色模板批量授予：仅实例作用域（解释项，规格 §4）。
		if req.Permission != "" || req.Scope != string(store.ScopeInstance) || req.TargetID == "" {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		instanceID, err := uuid.Parse(req.TargetID)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		grants, err := h.engine.GrantRole(r.Context(), id.UserID, userID, instanceID, req.Role)
		if err != nil {
			h.writeManageError(w, r, err)
			return
		}
		out := make([]grantJSON, 0, len(grants))
		for _, g := range grants {
			out = append(out, toGrantJSON(g))
		}
		writeJSON(w, http.StatusOK, map[string]any{"grants": out})
		return
	}

	scope := store.Scope(req.Scope)
	var targetID *uuid.UUID
	if req.TargetID != "" {
		tid, err := uuid.Parse(req.TargetID)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		targetID = &tid
	}
	g, err := h.engine.Grant(r.Context(), id.UserID, store.CreateGrantParams{
		UserID:     userID,
		Scope:      scope,
		TargetID:   targetID,
		Permission: store.Permission(req.Permission),
	})
	if err != nil {
		h.writeManageError(w, r, err)
		return
	}
	// 幂等授予：重复授予返回既有记录，统一 200。
	writeJSON(w, http.StatusOK, map[string]any{"grants": []grantJSON{toGrantJSON(g)}})
}

func (h *Handler) handleDeleteGrant(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	q := r.URL.Query()
	userID, err := uuid.Parse(q.Get("user_id"))
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
		return
	}
	scope := store.Scope(q.Get("scope"))
	permission := store.Permission(q.Get("permission"))
	var targetID *uuid.UUID
	if v := q.Get("target_id"); v != "" {
		tid, err := uuid.Parse(v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求参数非法")
			return
		}
		targetID = &tid
	}
	if err := h.engine.Revoke(r.Context(), id.UserID, userID, scope, targetID, permission); err != nil {
		h.writeManageError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type projectPermissionsJSON struct {
	ProjectID   string   `json:"project_id"`
	Permissions []string `json:"permissions"`
}

type instancePermissionsJSON struct {
	InstanceID  string   `json:"instance_id"`
	ProjectID   string   `json:"project_id"`
	Permissions []string `json:"permissions"`
}

type permissionsResponse struct {
	PlatformAdmin bool                      `json:"platform_admin"`
	Projects      []projectPermissionsJSON  `json:"projects"`
	Instances     []instancePermissionsJSON `json:"instances"`
}

func (h *Handler) handleMyPermissions(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	summary, err := h.engine.EffectivePermissions(r.Context(), id.UserID)
	if err != nil {
		h.log.ErrorContext(r.Context(), "有效权限查询失败", "error", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}
	resp := permissionsResponse{
		PlatformAdmin: summary.PlatformAdmin,
		Projects:      make([]projectPermissionsJSON, 0, len(summary.Projects)),
		Instances:     make([]instancePermissionsJSON, 0, len(summary.Instances)),
	}
	for _, p := range summary.Projects {
		resp.Projects = append(resp.Projects, projectPermissionsJSON{
			ProjectID:   p.ProjectID.String(),
			Permissions: permissionStrings(p.Permissions),
		})
	}
	for _, i := range summary.Instances {
		resp.Instances = append(resp.Instances, instancePermissionsJSON{
			InstanceID:  i.InstanceID.String(),
			ProjectID:   i.ProjectID.String(),
			Permissions: permissionStrings(i.Permissions),
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

func permissionStrings(perms []store.Permission) []string {
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		out = append(out, string(p))
	}
	return out
}
