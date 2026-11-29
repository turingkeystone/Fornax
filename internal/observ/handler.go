package observ

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供可观测性与管理操作审计的面板 HTTP 端点（设计 §10.1）：
//
//	GET    /api/nodes/{id}/metrics        节点指标（最近采样、上限 vs 实际，node_manage）
//	GET    /api/instances/{id}/metrics    实例用量摘要（实例 view 授权）
//	GET    /api/alerts                    告警列表（node_manage）
//	GET    /api/alerts/{id}               告警详情（node_manage）
//	POST   /api/alerts/{id}/ack           确认告警（node_manage）
//	POST   /api/alerts/{id}/resolve       处置告警（附备注，node_manage）
//	GET    /api/alert-thresholds          阈值列表（platform_config）
//	POST   /api/alert-thresholds          配置阈值（全局/节点级，platform_config）
//	DELETE /api/alert-thresholds/{id}     删除阈值（platform_config）
//	GET    /api/audit-events              审计查询（audit_view，过滤操作者/节点/目标/动作/时间）
//
// 认证 + CSRF 复用 internal/auth；管理员门控复用 authz.RequirePermission。
// 错误响应沿用全站格式 {"error":{"code","message","reason"?}}。
type Handler struct {
	st      *store.Store
	metrics *MetricsService
	alerts  *AlertService
	log     *slog.Logger
}

// NewHandler 构建 HTTP 处理器。
func NewHandler(st *store.Store, metrics *MetricsService, alerts *AlertService) (*Handler, error) {
	if st == nil || metrics == nil || alerts == nil {
		return nil, errors.New("observ: Handler 需要 Store、MetricsService 与 AlertService")
	}
	return &Handler{st: st, metrics: metrics, alerts: alerts, log: slog.Default()}, nil
}

// Register 在面板 mux 挂载路由（认证 + CSRF + 管理员门控）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler, zh *authz.Handler) {
	admin := func(action authz.Action, next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(
			zh.RequirePermission(action, authz.PlatformTargetResolver)(next)))
	}
	session := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(next))
	}
	mux.Handle("GET /api/nodes/{id}/metrics", admin(authz.ActionNodeManage, h.handleNodeMetrics))
	mux.Handle("GET /api/instances/{id}/metrics", session(h.handleInstanceMetrics))
	mux.Handle("GET /api/alerts", admin(authz.ActionNodeManage, h.handleListAlerts))
	mux.Handle("GET /api/alerts/{id}", admin(authz.ActionNodeManage, h.handleGetAlert))
	mux.Handle("POST /api/alerts/{id}/ack", admin(authz.ActionNodeManage, h.handleAckAlert))
	mux.Handle("POST /api/alerts/{id}/resolve", admin(authz.ActionNodeManage, h.handleResolveAlert))
	mux.Handle("GET /api/alert-thresholds", admin(authz.ActionPlatformConfig, h.handleListThresholds))
	mux.Handle("POST /api/alert-thresholds", admin(authz.ActionPlatformConfig, h.handleConfigureThreshold))
	mux.Handle("DELETE /api/alert-thresholds/{id}", admin(authz.ActionPlatformConfig, h.handleDeleteThreshold))
	mux.Handle("GET /api/audit-events", admin(authz.ActionAuditView, h.handleListAudit))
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

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求体非法")
		return false
	}
	return true
}

func queryUUID(q url.Values, key string) (*uuid.UUID, error) {
	v := q.Get(key)
	if v == "" {
		return nil, nil
	}
	id, err := uuid.Parse(v)
	if err != nil || id == uuid.Nil {
		return nil, errors.New("非法 UUID")
	}
	return &id, nil
}

func queryInt(q url.Values, key string, def int) (int, error) {
	v := q.Get(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// writeError 把业务/存储错误映射为 HTTP 状态（沿用全站格式）。
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	reason := jobs.Reason(err)
	switch {
	case errors.Is(err, jobs.ErrInvalid):
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "请求参数非法", reason)
	case errors.Is(err, jobs.ErrForbidden):
		writeErrorBody(w, http.StatusForbidden, "forbidden", "无此操作权限", reason)
	case errors.Is(err, jobs.ErrNotFound), errors.Is(err, store.ErrNotFound):
		writeErrorBody(w, http.StatusNotFound, "not_found", "目标不存在", reason)
	case errors.Is(err, store.ErrInvalidTransition):
		writeErrorBody(w, http.StatusConflict, "invalid_transition", "当前状态不允许该操作", reason)
	default:
		h.log.ErrorContext(r.Context(), "可观测性操作失败", "error", err)
		writeErrorBody(w, http.StatusInternalServerError, "internal_error", "内部错误", "")
	}
}

func writeErrorBody(w http.ResponseWriter, status int, code, message, reason string) {
	body := map[string]any{"code": code, "message": message}
	if reason != "" {
		body["reason"] = reason
	}
	writeJSON(w, status, map[string]any{"error": body})
}

// --- 指标 ---

func (h *Handler) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	view, err := h.metrics.NodeMetrics(r.Context(), id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metrics": view})
}

func (h *Handler) handleInstanceMetrics(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	actor, _ := auth.IdentityFromContext(r.Context())
	view, err := h.metrics.InstanceMetrics(r.Context(), actor.UserID, id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metrics": view})
}

// --- 告警 ---

type alertJSON struct {
	ID             string          `json:"id"`
	NodeID         string          `json:"node_id"`
	ThresholdID    *string         `json:"threshold_id"`
	MetricType     string          `json:"metric_type"`
	MetricField    string          `json:"metric_field"`
	ResourceID     *string         `json:"resource_id"`
	Status         string          `json:"status"`
	Comparator     string          `json:"comparator"`
	Value          float64         `json:"value"`
	ThresholdValue float64         `json:"threshold_value"`
	Message        string          `json:"message"`
	Details        json.RawMessage `json:"details"`
	FiredAt        string          `json:"fired_at"`
	ResolvedAt     *string         `json:"resolved_at"`
	AcknowledgedAt *string         `json:"acknowledged_at"`
	AcknowledgedBy *string         `json:"acknowledged_by"`
	ResolutionNote *string         `json:"resolution_note"`
}

func toAlertJSON(a *store.Alert) alertJSON {
	out := alertJSON{
		ID: a.ID.String(), NodeID: a.NodeID.String(), MetricType: a.MetricType, MetricField: a.MetricField,
		Status: a.Status, Comparator: a.Comparator, Value: a.Value, ThresholdValue: a.ThresholdValue,
		Message: a.Message, Details: a.Details, FiredAt: a.FiredAt.UTC().Format(time.RFC3339),
		ResolutionNote: a.ResolutionNote,
	}
	if a.ThresholdID != nil {
		s := a.ThresholdID.String()
		out.ThresholdID = &s
	}
	if a.ResourceID != nil {
		s := a.ResourceID.String()
		out.ResourceID = &s
	}
	if a.ResolvedAt != nil {
		s := a.ResolvedAt.UTC().Format(time.RFC3339)
		out.ResolvedAt = &s
	}
	if a.AcknowledgedAt != nil {
		s := a.AcknowledgedAt.UTC().Format(time.RFC3339)
		out.AcknowledgedAt = &s
	}
	if a.AcknowledgedBy != nil {
		s := a.AcknowledgedBy.String()
		out.AcknowledgedBy = &s
	}
	return out
}

func (h *Handler) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nodeID, err := queryUUID(q, "node_id")
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
		return
	}
	status := q.Get("status")
	switch status {
	case "", store.AlertFiring, store.AlertAcknowledged, store.AlertResolved:
	default:
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "status 须为 firing/acknowledged/resolved")
		return
	}
	limit, err := queryInt(q, "limit", 50)
	if err != nil || limit < 1 || limit > 200 {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "limit 须为 1–200")
		return
	}
	offset, err := queryInt(q, "offset", 0)
	if err != nil || offset < 0 {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "offset 须 ≥ 0")
		return
	}
	alerts, err := h.alerts.ListAlerts(r.Context(), store.AlertFilter{
		NodeID: nodeID, Status: status, MetricType: q.Get("metric_type"), Limit: limit, Offset: offset,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]alertJSON, 0, len(alerts))
	for i := range alerts {
		out = append(out, toAlertJSON(&alerts[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
}

func (h *Handler) handleGetAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	a, err := h.st.AlertByID(r.Context(), id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alert": toAlertJSON(a)})
}

func (h *Handler) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	actor, _ := auth.IdentityFromContext(r.Context())
	a, err := h.alerts.AckAlert(r.Context(), actor.UserID, id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alert": toAlertJSON(a)})
}

type resolveAlertRequest struct {
	Note string `json:"note"`
}

func (h *Handler) handleResolveAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req resolveAlertRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if len(req.Note) > 1024 {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "备注过长")
		return
	}
	actor, _ := auth.IdentityFromContext(r.Context())
	a, err := h.alerts.ResolveAlert(r.Context(), actor.UserID, id, req.Note)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alert": toAlertJSON(a)})
}

// --- 阈值配置 ---

type thresholdJSON struct {
	ID             string  `json:"id"`
	NodeID         *string `json:"node_id"`
	MetricType     string  `json:"metric_type"`
	MetricField    string  `json:"metric_field"`
	Comparator     string  `json:"comparator"`
	ThresholdValue float64 `json:"threshold_value"`
	Enabled        bool    `json:"enabled"`
	CreatedBy      *string `json:"created_by"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

func toThresholdJSON(t *store.AlertThreshold) thresholdJSON {
	out := thresholdJSON{
		ID: t.ID.String(), MetricType: t.MetricType, MetricField: t.MetricField,
		Comparator: t.Comparator, ThresholdValue: t.ThresholdValue, Enabled: t.Enabled,
		CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: t.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if t.NodeID != nil {
		s := t.NodeID.String()
		out.NodeID = &s
	}
	if t.CreatedBy != nil {
		s := t.CreatedBy.String()
		out.CreatedBy = &s
	}
	return out
}

func (h *Handler) handleListThresholds(w http.ResponseWriter, r *http.Request) {
	nodeID, err := queryUUID(r.URL.Query(), "node_id")
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
		return
	}
	thresholds, err := h.alerts.ListThresholds(r.Context(), nodeID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]thresholdJSON, 0, len(thresholds))
	for i := range thresholds {
		out = append(out, toThresholdJSON(&thresholds[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"thresholds": out})
}

type configureThresholdRequest struct {
	NodeID         string  `json:"node_id"`
	MetricType     string  `json:"metric_type"`
	MetricField    string  `json:"metric_field"`
	Comparator     string  `json:"comparator"`
	ThresholdValue float64 `json:"threshold_value"`
	Enabled        *bool   `json:"enabled"`
}

func (h *Handler) handleConfigureThreshold(w http.ResponseWriter, r *http.Request) {
	var req configureThresholdRequest
	if !decodeBody(w, r, &req) {
		return
	}
	var nodeID *uuid.UUID
	if req.NodeID != "" {
		id, err := uuid.Parse(req.NodeID)
		if err != nil || id == uuid.Nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
			return
		}
		nodeID = &id
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	actor, _ := auth.IdentityFromContext(r.Context())
	t, err := h.alerts.ConfigureThreshold(r.Context(), store.AlertThresholdParams{
		NodeID: nodeID, MetricType: req.MetricType, MetricField: req.MetricField,
		Comparator: req.Comparator, ThresholdValue: req.ThresholdValue, Enabled: enabled, CreatedBy: &actor.UserID,
	})
	if err != nil {
		h.writeConfigError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"threshold": toThresholdJSON(t)})
}

func (h *Handler) handleDeleteThreshold(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := h.alerts.DeleteThreshold(r.Context(), id); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeConfigError 把阈值配置错误映射为 400（参数非法）/404（节点不存在）/
// 500（内部错误，仅日志不回显原文）。校验失败以 errInvalidThreshold 哨兵识别，
// DB 等内部错误走 writeError 默认 500（复查 M1/M2：不得误映射 404 或兜底 400 泄露）。
func (h *Handler) writeConfigError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errInvalidThreshold):
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "阈值参数非法", "")
	case errors.Is(err, store.ErrNotFound):
		writeErrorBody(w, http.StatusNotFound, "not_found", "节点不存在", "node_not_found")
	default:
		h.writeError(w, r, err)
	}
}

// --- 审计查询 ---

type auditJSON struct {
	ID                  string          `json:"id"`
	ActorID             *string         `json:"actor_id"`
	NodeID              *string         `json:"node_id"`
	TargetKind          string          `json:"target_kind"`
	TargetID            *string         `json:"target_id"`
	Action              string          `json:"action"`
	AuthorizationResult *string         `json:"authorization_result"`
	JobID               *string         `json:"job_id"`
	JobResult           *string         `json:"job_result"`
	Details             json.RawMessage `json:"details"`
	CreatedAt           string          `json:"created_at"`
}

func toAuditJSON(a *store.AuditRecord) auditJSON {
	out := auditJSON{
		ID: a.ID.String(), TargetKind: a.TargetKind, Action: a.Action,
		AuthorizationResult: a.AuthorizationResult, JobResult: a.JobResult,
		Details: a.Details, CreatedAt: a.CreatedAt.UTC().Format(time.RFC3339),
	}
	if a.ActorID != nil {
		s := a.ActorID.String()
		out.ActorID = &s
	}
	if a.NodeID != nil {
		s := a.NodeID.String()
		out.NodeID = &s
	}
	if a.TargetID != nil {
		s := a.TargetID.String()
		out.TargetID = &s
	}
	if a.JobID != nil {
		s := a.JobID.String()
		out.JobID = &s
	}
	return out
}

func (h *Handler) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.AuditFilter
	var err error
	if f.ActorID, err = queryUUID(q, "actor_id"); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "actor_id 非法")
		return
	}
	if f.NodeID, err = queryUUID(q, "node_id"); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
		return
	}
	if f.TargetID, err = queryUUID(q, "target_id"); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "target_id 非法")
		return
	}
	f.TargetKind = q.Get("target_kind")
	f.Action = q.Get("action")
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "since 须为 RFC3339 时间")
			return
		}
		f.Since = &t
	}
	if v := q.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			auth.WriteError(w, http.StatusBadRequest, "invalid_request", "until 须为 RFC3339 时间")
			return
		}
		f.Until = &t
	}
	if f.Limit, err = queryInt(q, "limit", 50); err != nil || f.Limit < 1 || f.Limit > 200 {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "limit 须为 1–200")
		return
	}
	if f.Offset, err = queryInt(q, "offset", 0); err != nil || f.Offset < 0 {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "offset 须 ≥ 0")
		return
	}
	records, err := h.st.ListAuditEvents(r.Context(), f)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]auditJSON, 0, len(records))
	for i := range records {
		out = append(out, toAuditJSON(&records[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}
