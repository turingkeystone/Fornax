package resources

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供存储与资源目录配置 HTTP 端点（F13）。认证 + CSRF 复用
// internal/auth；管理员配置端点叠加 RequirePermission(node_manage)（platform_admin）。
// F16-fix：GET /api/projects/{id}/pools 读取侧按 Project 授权开放（view/volume_manage，
// 判定在服务层），返回生效允许池详情供建卷选择；PUT 写入侧保持 admin。
//
//	GET  /api/nodes/{id}/pools                 节点存储池库存（admin）
//	POST /api/nodes/{id}/pools/{pool}/default-root  选定默认根盘池（admin）
//	GET  /api/nodes/{id}/gpus                  节点物理 GPU 库存（admin）
//	PATCH /api/gpus/{id}                       设置 GPU 平台侧独占（admin）
//	GET  /api/projects/{id}/pools              Project 获准池目录（view/volume_manage）
//	PUT  /api/projects/{id}/pools              配置 Project 获准池清单（admin）
type Handler struct {
	svc *Service
	log *slog.Logger
}

// NewHandler 构建 HTTP 处理器。
func NewHandler(svc *Service) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("resources: service 不能为空")
	}
	return &Handler{svc: svc, log: slog.Default()}, nil
}

// Register 在面板 mux 挂载路由。管理员配置端点叠加 node_manage 门控；
// Project 获准池读取侧（GET）按 Project 授权开放（view/volume_manage，F16-fix，
// 判定在服务层），写入侧（PUT）保持 node_manage（admin）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler, zh *authz.Handler) {
	admin := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(
			zh.RequirePermission(authz.ActionNodeManage, authz.PlatformTargetResolver)(next)))
	}
	session := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(next))
	}
	mux.Handle("GET /api/nodes/{id}/pools", admin(h.handleListPools))
	mux.Handle("POST /api/nodes/{id}/pools/{pool}/default-root", admin(h.handleSetDefaultRoot))
	mux.Handle("GET /api/nodes/{id}/gpus", admin(h.handleListGPUs))
	mux.Handle("PATCH /api/gpus/{id}", admin(h.handleSetGPUExclusive))
	mux.Handle("GET /api/projects/{id}/pools", session(h.handleListProjectPools))
	mux.Handle("PUT /api/projects/{id}/pools", admin(h.handleSetProjectPools))
}

// --- 解析助手 ---

func pathID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil || id == uuid.Nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "路径参数非法")
		return uuid.Nil, false
	}
	return id, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// --- JSON 表示 ---

type poolJSON struct {
	ID             string  `json:"id"`
	NodeID         string  `json:"node_id"`
	Name           string  `json:"name"`
	Driver         string  `json:"driver"`
	TotalBytes     *int64  `json:"total_bytes"`
	UsedBytes      *int64  `json:"used_bytes"`
	AvailableBytes *int64  `json:"available_bytes"`
	IsDefaultRoot  bool    `json:"is_default_root"`
	ObservedAt     *string `json:"observed_at"`
}

func toPoolJSON(p store.StoragePoolDetail) poolJSON {
	out := poolJSON{
		ID: p.ID.String(), NodeID: p.NodeID.String(), Name: p.Name, Driver: p.Driver,
		TotalBytes: p.TotalBytes, UsedBytes: p.UsedBytes, AvailableBytes: p.AvailableBytes,
		IsDefaultRoot: p.IsDefaultRoot,
	}
	if p.ObservedAt != nil {
		s := p.ObservedAt.UTC().Format(time.RFC3339)
		out.ObservedAt = &s
	}
	return out
}

type gpuJSON struct {
	ID            string          `json:"id"`
	NodeID        string          `json:"node_id"`
	DeviceID      string          `json:"device_id"`
	PCIAddress    *string         `json:"pci_address"`
	Exclusive     bool            `json:"exclusive"`
	ObservedState json.RawMessage `json:"observed_state"`
	ObservedAt    *string         `json:"observed_at"`
}

func toGPUJSON(g store.GPUDetail) gpuJSON {
	out := gpuJSON{
		ID: g.ID.String(), NodeID: g.NodeID.String(), DeviceID: g.DeviceID,
		PCIAddress: g.PCIAddress, Exclusive: g.Exclusive, ObservedState: g.ObservedState,
	}
	if g.ObservedAt != nil {
		s := g.ObservedAt.UTC().Format(time.RFC3339)
		out.ObservedAt = &s
	}
	return out
}

// --- 端点 ---

func (h *Handler) handleListPools(w http.ResponseWriter, r *http.Request) {
	nodeID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	pools, err := h.svc.ListPools(r.Context(), nodeID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]poolJSON, 0, len(pools))
	for _, p := range pools {
		out = append(out, toPoolJSON(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"pools": out})
}

func (h *Handler) handleSetDefaultRoot(w http.ResponseWriter, r *http.Request) {
	nodeID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	poolID, ok := pathID(w, r, "pool")
	if !ok {
		return
	}
	if err := h.svc.SetDefaultRoot(r.Context(), nodeID, poolID); err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID.String(), "default_root_pool_id": poolID.String()})
}

func (h *Handler) handleListGPUs(w http.ResponseWriter, r *http.Request) {
	nodeID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	gpus, err := h.svc.ListGPUs(r.Context(), nodeID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]gpuJSON, 0, len(gpus))
	for _, g := range gpus {
		out = append(out, toGPUJSON(g))
	}
	writeJSON(w, http.StatusOK, map[string]any{"gpus": out})
}

func (h *Handler) handleSetGPUExclusive(w http.ResponseWriter, r *http.Request) {
	gpuID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Exclusive *bool `json:"exclusive"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Exclusive == nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求体须含 exclusive 布尔字段")
		return
	}
	if err := h.svc.SetGPUExclusive(r.Context(), gpuID, *req.Exclusive); err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"gpu_id": gpuID.String(), "exclusive": *req.Exclusive})
}

func (h *Handler) handleListProjectPools(w http.ResponseWriter, r *http.Request) {
	projectID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	idc, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	view, err := h.svc.ListProjectPoolsForUser(r.Context(), idc.UserID, projectID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	pools := make([]poolJSON, 0, len(view.Pools))
	for _, p := range view.Pools {
		pools = append(pools, toPoolJSON(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pool_ids":   uuidStrings(view.PoolIDs),
		"pools":      pools,
		"configured": view.Configured,
	})
}

func (h *Handler) handleSetProjectPools(w http.ResponseWriter, r *http.Request) {
	projectID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		PoolIDs []string `json:"pool_ids"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求体非法")
		return
	}
	poolIDs := make([]uuid.UUID, 0, len(req.PoolIDs))
	for _, s := range req.PoolIDs {
		id, err := uuid.Parse(s)
		if err != nil || id == uuid.Nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "pool_id 非法: "+s)
			return
		}
		poolIDs = append(poolIDs, id)
	}
	if err := h.svc.SetProjectPools(r.Context(), projectID, poolIDs); err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pool_ids": uuidStrings(poolIDs)})
}

func uuidStrings(ids []uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}

// writeErr 把业务错误映射为 HTTP 状态与错误码（沿用 F05 §5 格式）。
func (h *Handler) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var e *jobs.Error
	status, code, msg, reason := http.StatusInternalServerError, "internal_error", "内部错误", ""
	var keys []string
	switch {
	case errors.Is(err, jobs.ErrInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_request", "请求参数非法"
	case errors.Is(err, jobs.ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "无此操作权限"
	case errors.Is(err, jobs.ErrNotFound):
		status, code, msg = http.StatusNotFound, "not_found", "目标不存在"
	case errors.Is(err, jobs.ErrPrecondition):
		status, code, msg = http.StatusConflict, "precondition_failed", "操作前置条件不满足"
	case errors.Is(err, jobs.ErrConflict):
		status, code, msg = http.StatusConflict, "resource_conflict", "资源冲突"
	default:
		h.log.ErrorContext(r.Context(), "资源配置操作失败", "error", err)
	}
	if errors.As(err, &e) {
		msg = e.Message
		reason = e.Reason
		keys = e.Keys
	}
	body := map[string]any{"code": code, "message": msg}
	if reason != "" {
		body["reason"] = reason
	}
	if len(keys) > 0 {
		body["conflict_keys"] = keys
	}
	writeJSON(w, status, map[string]any{"error": body})
}
