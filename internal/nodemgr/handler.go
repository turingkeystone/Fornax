package nodemgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供节点状态/漂移查询与处置的面板 HTTP 端点（规格 §6.1/§8）。
// 认证 + CSRF 复用 internal/auth；status 用 platform_admin（node_manage）门控，
// 漂移列表/处置在 DriftService 内按资源授权判定（目标来自路径，避免请求体双重读取）。
type Handler struct {
	st    *store.Store
	drift *DriftService
	log   *slog.Logger
}

// NewHandler 构建节点管理 HTTP 处理器。
func NewHandler(st *store.Store, drift *DriftService) (*Handler, error) {
	if st == nil || drift == nil {
		return nil, fmt.Errorf("nodemgr: Handler 需要 Store 与 DriftService")
	}
	return &Handler{st: st, drift: drift, log: slog.Default()}, nil
}

// Register 在面板 mux 挂载节点管理路由（认证 + CSRF 后）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler, zh *authz.Handler) {
	mux.Handle("GET /api/nodes/{id}/status", ah.RequireSession(ah.CSRFProtect(
		zh.RequirePermission(authz.ActionNodeManage, authz.PlatformTargetResolver)(http.HandlerFunc(h.handleStatus)))))
	mux.Handle("GET /api/nodes/{id}/drift", ah.RequireSession(ah.CSRFProtect(http.HandlerFunc(h.handleListDrift))))
	mux.Handle("POST /api/nodes/{id}/drift/{driftId}/resolve", ah.RequireSession(ah.CSRFProtect(http.HandlerFunc(h.handleResolveDrift))))
}

// --- 解析助手 ---

func parseUUID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, fmt.Errorf("非法 UUID")
	}
	return id, nil
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := parseUUID(r.PathValue(name))
	if err != nil {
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

// --- 节点状态 ---

type statusJSON struct {
	NodeID               string          `json:"node_id"`
	Name                 string          `json:"name"`
	State                string          `json:"state"`
	MgmtState            string          `json:"mgmt_state"`
	ConnectionStatus     string          `json:"connection_status"`
	SyncStatus           string          `json:"sync_status"`
	ReconcileStatus      string          `json:"reconcile_status"`
	ConnectionGeneration int64           `json:"connection_generation"`
	Capabilities         json.RawMessage `json:"capabilities"`
	HealthSummary        json.RawMessage `json:"health_summary"`
	LastSeenAt           *string         `json:"last_seen_at"`
	LastObservedAt       *string         `json:"last_observed_at"`
	UpdatedAt            string          `json:"updated_at"`
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	n, err := h.st.NodeDetailByID(r.Context(), id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	node := store.Node{
		ID: n.ID, Name: n.Name, State: n.State, ConnectionStatus: n.ConnectionStatus,
		SyncStatus: n.SyncStatus, Capabilities: n.Capabilities, ConnectionGeneration: n.ConnectionGeneration,
		HealthSummary: n.HealthSummary, LastSeenAt: n.LastSeenAt, ReconcileStatus: n.ReconcileStatus,
	}
	out := statusJSON{
		NodeID: n.ID.String(), Name: n.Name, State: n.State, MgmtState: MgmtState(node),
		ConnectionStatus: n.ConnectionStatus, SyncStatus: n.SyncStatus, ReconcileStatus: n.ReconcileStatus,
		ConnectionGeneration: n.ConnectionGeneration, Capabilities: n.Capabilities, HealthSummary: n.HealthSummary,
		UpdatedAt: n.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if n.LastSeenAt != nil {
		s := n.LastSeenAt.UTC().Format(time.RFC3339)
		out.LastSeenAt = &s
	}
	if n.LastObservedAt != nil {
		s := n.LastObservedAt.UTC().Format(time.RFC3339)
		out.LastObservedAt = &s
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": out})
}

// --- 漂移列表 ---

type driftJSON struct {
	ID           string `json:"id"`
	NodeID       string `json:"node_id"`
	ResourceKind string `json:"resource_kind"`
	ResourceID   string `json:"resource_id"`
	// ProjectID 为资源归属 Project（instance/volume；F16 复查 M4）：前端据此
	// 直接判定处置授权，不依赖分页卷列表反查。其他种类/资源缺失时省略。
	ProjectID       *string         `json:"project_id,omitempty"`
	DesiredSnapshot json.RawMessage `json:"desired_snapshot"`
	ActualSnapshot  json.RawMessage `json:"actual_snapshot"`
	DetectedAt      string          `json:"detected_at"`
	Status          string          `json:"status"`
	Resolution      *string         `json:"resolution"`
	ResolvedBy      *string         `json:"resolved_by"`
	ResolvedAt      *string         `json:"resolved_at"`
	ResolutionJobID *string         `json:"resolution_job_id"`
}

func toDriftJSON(d *store.DriftRecord) driftJSON {
	out := driftJSON{
		ID: d.ID.String(), NodeID: d.NodeID.String(), ResourceKind: d.ResourceKind,
		ResourceID: d.ResourceID.String(), DesiredSnapshot: d.DesiredSnapshot, ActualSnapshot: d.ActualSnapshot,
		DetectedAt: d.DetectedAt.UTC().Format(time.RFC3339), Status: d.Status, Resolution: d.Resolution,
	}
	if d.ResolvedBy != nil {
		s := d.ResolvedBy.String()
		out.ResolvedBy = &s
	}
	if d.ResolvedAt != nil {
		s := d.ResolvedAt.UTC().Format(time.RFC3339)
		out.ResolvedAt = &s
	}
	if d.ResolutionJobID != nil {
		s := d.ResolutionJobID.String()
		out.ResolutionJobID = &s
	}
	return out
}

func (h *Handler) handleListDrift(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	actor, _ := auth.IdentityFromContext(r.Context())
	status := r.URL.Query().Get("status")
	switch status {
	case "", "open":
		status = "open"
	case "resolved":
	case "all":
		status = ""
	default:
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "status 须为 open/resolved/all")
		return
	}
	records, err := h.drift.List(r.Context(), actor.UserID, id, status)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]driftJSON, 0, len(records))
	for i := range records {
		j := toDriftJSON(&records[i])
		j.ProjectID = h.driftResourceProject(r.Context(), records[i].ResourceKind, records[i].ResourceID)
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"drifts": out})
}

// driftResourceProject 读取漂移资源归属 Project（展示层处置门控用，M4）。
// 列表已按资源 view 授权过滤，归属字段暴露与资源详情端点一致；其他种类或
// 资源读取失败返回 nil（前端据此隐藏处置按钮，fail-closed，处置仍由后端鉴权）。
func (h *Handler) driftResourceProject(ctx context.Context, kind string, resourceID uuid.UUID) *string {
	var pid uuid.UUID
	switch kind {
	case "instance":
		r, err := h.st.InstanceRecordByID(ctx, resourceID)
		if err != nil {
			return nil
		}
		pid = r.ProjectID
	case "volume":
		r, err := h.st.VolumeRecordByID(ctx, resourceID)
		if err != nil {
			return nil
		}
		pid = r.ProjectID
	default:
		return nil
	}
	s := pid.String()
	return &s
}

// --- 漂移处置 ---

type resolveRequest struct {
	Resolution string `json:"resolution"`
}

func (h *Handler) handleResolveDrift(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	driftID, ok := pathID(w, r, "driftId")
	if !ok {
		return
	}
	actor, _ := auth.IdentityFromContext(r.Context())
	var req resolveRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求体非法")
		return
	}
	updated, jobID, err := h.drift.Resolve(r.Context(), actor.UserID, id, driftID, req.Resolution)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	var jobIDStr *string
	if jobID != nil {
		s := jobID.String()
		jobIDStr = &s
	}
	writeJSON(w, http.StatusOK, map[string]any{"drift": toDriftJSON(updated), "job_id": jobIDStr})
}

// writeError 把业务错误映射为 HTTP 状态与错误码（规格 §8）。
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	reason := jobs.Reason(err)
	var je *jobs.Error
	switch {
	case errors.Is(err, jobs.ErrInvalid):
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "请求参数非法", reason, nil)
	case errors.Is(err, jobs.ErrForbidden):
		writeErrorBody(w, http.StatusForbidden, "forbidden", "无此操作权限", reason, nil)
	case errors.Is(err, jobs.ErrNotFound):
		writeErrorBody(w, http.StatusNotFound, "not_found", "目标不存在", reason, nil)
	case errors.Is(err, jobs.ErrNodeUnavailable):
		writeErrorBody(w, http.StatusConflict, "node_unavailable", "节点不可用", reason, nil)
	case errors.Is(err, jobs.ErrPrecondition):
		writeErrorBody(w, http.StatusConflict, "precondition_failed", "前置条件不满足", reason, nil)
	case errors.Is(err, jobs.ErrConflict):
		var keys []string
		if errors.As(err, &je) {
			keys = je.Keys
		}
		writeErrorBody(w, http.StatusConflict, "resource_conflict", "资源冲突", reason, keys)
	case errors.Is(err, store.ErrInvalidTransition):
		writeErrorBody(w, http.StatusConflict, "invalid_transition", "漂移已处置", "drift_resolved", nil)
	case errors.Is(err, store.ErrNotFound):
		writeErrorBody(w, http.StatusNotFound, "not_found", "目标不存在", "not_found", nil)
	default:
		h.log.ErrorContext(r.Context(), "节点管理操作失败", "error", err)
		writeErrorBody(w, http.StatusInternalServerError, "internal_error", "内部错误", "", nil)
	}
}

func writeErrorBody(w http.ResponseWriter, status int, code, message, reason string, keys []string) {
	body := map[string]any{"code": code, "message": message}
	if reason != "" {
		body["reason"] = reason
	}
	if len(keys) > 0 {
		body["conflict_keys"] = keys
	}
	writeJSON(w, status, map[string]any{"error": body})
}
