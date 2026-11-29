package panel

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供面板资源读取 HTTP 端点（F16-fix）。认证 + CSRF 复用 internal/auth；
// 列表按授权可见性过滤（服务层），详情逐项授权（F04），用户目录仅 platform_admin。
//
//	GET  /api/projects           本人可见 Project 列表
//	POST /api/projects           管理员显式开通受管 Project（设计 §5.1，异步任务）
//	GET  /api/projects/{id}      Project 详情
//	GET  /api/instances          实例列表（含 GPU 分配/观测摘要/SSH 地址）
//	GET  /api/instances/{id}     实例详情
//	GET  /api/volumes            卷列表
//	GET  /api/volumes/{id}       卷详情（含关联实例与 Linux 账户）
//	GET  /api/users              用户最小目录（platform_admin）
type Handler struct {
	svc *Service
	log *slog.Logger
}

// NewHandler 构建 HTTP 处理器。
func NewHandler(svc *Service) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("panel: service 不能为空")
	}
	return &Handler{svc: svc, log: slog.Default()}, nil
}

// Register 在面板 mux 挂载路由（认证 + CSRF 后；用户目录叠加 grant_manage 门控）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler, zh *authz.Handler) {
	session := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(next))
	}
	admin := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(
			zh.RequirePermission(authz.ActionGrantManage, authz.PlatformTargetResolver)(next)))
	}
	mux.Handle("GET /api/projects", session(h.handleListProjects))
	mux.Handle("POST /api/projects", admin(h.handleProvisionProject))
	mux.Handle("GET /api/projects/{id}", session(h.handleGetProject))
	mux.Handle("GET /api/instances", session(h.handleListInstances))
	mux.Handle("GET /api/instances/{id}", session(h.handleGetInstance))
	mux.Handle("GET /api/volumes", session(h.handleListVolumes))
	mux.Handle("GET /api/volumes/{id}", session(h.handleGetVolume))
	mux.Handle("GET /api/users", admin(h.handleListUsers))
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

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "请求体非法")
		return false
	}
	return true
}

func queryUUID(w http.ResponseWriter, r *http.Request, name string) (*uuid.UUID, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, true
	}
	id, err := uuid.Parse(v)
	if err != nil || id == uuid.Nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", name+" 非法")
		return nil, false
	}
	return &id, true
}

func queryInt(w http.ResponseWriter, r *http.Request, name string, min, max int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || (max > 0 && n > max) {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", name+" 非法")
		return 0, false
	}
	return n, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func timeStr(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func timePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

func uuidPtr(id *uuid.UUID) *string {
	if id == nil {
		return nil
	}
	s := id.String()
	return &s
}

// --- JSON 表示（字段对齐 web/src/api/types.ts 期望契约）---

type projectJSON struct {
	ID            string `json:"id"`
	NodeID        string `json:"node_id"`
	UserID        string `json:"user_id"`
	IncusName     string `json:"incus_name"`
	InstanceLimit *int32 `json:"instance_limit"`
	CreatedAt     string `json:"created_at"`
}

func toProjectJSON(p store.ProjectRecord) projectJSON {
	return projectJSON{
		ID: p.ID.String(), NodeID: p.NodeID.String(), UserID: p.UserID.String(),
		IncusName: p.IncusName, InstanceLimit: p.InstanceLimit, CreatedAt: timeStr(p.CreatedAt),
	}
}

type instanceGPUJSON struct {
	GPUID      string  `json:"gpu_id"`
	DeviceID   string  `json:"device_id"`
	PCIAddress *string `json:"pci_address"`
	State      string  `json:"state"`
	AssignedAt string  `json:"assigned_at"`
}

type instanceJSON struct {
	ID             string            `json:"id"`
	ProjectID      string            `json:"project_id"`
	NodeID         string            `json:"node_id"`
	Name           string            `json:"name"`
	LifecycleState string            `json:"lifecycle_state"`
	DesiredConfig  json.RawMessage   `json:"desired_config"`
	ObservedState  json.RawMessage   `json:"observed_state"`
	ObservedAt     *string           `json:"observed_at"`
	ConfigVersion  int64             `json:"config_version"`
	SSHAddress     *string           `json:"ssh_address"`
	CreatedJobID   *string           `json:"created_job_id"`
	CreatedAt      string            `json:"created_at"`
	UpdatedAt      string            `json:"updated_at"`
	GPUs           []instanceGPUJSON `json:"gpus"`
}

func toInstanceJSON(v InstanceView) instanceJSON {
	r := v.Record
	gpus := make([]instanceGPUJSON, 0, len(v.GPUs))
	for _, g := range v.GPUs {
		gpus = append(gpus, instanceGPUJSON{
			GPUID: g.GPUID.String(), DeviceID: g.DeviceID, PCIAddress: g.PCIAddress,
			State: g.State, AssignedAt: timeStr(g.AssignedAt),
		})
	}
	return instanceJSON{
		ID: r.ID.String(), ProjectID: r.ProjectID.String(), NodeID: r.NodeID.String(), Name: r.Name,
		LifecycleState: r.LifecycleState, DesiredConfig: r.DesiredConfig, ObservedState: r.ObservedState,
		ObservedAt: timePtr(r.ObservedAt), ConfigVersion: r.ConfigVersion, SSHAddress: r.SSHAddress,
		CreatedJobID: uuidPtr(r.CreatedJobID), CreatedAt: timeStr(r.CreatedAt), UpdatedAt: timeStr(r.UpdatedAt),
		GPUs: gpus,
	}
}

type volumeJSON struct {
	ID                 string          `json:"id"`
	ProjectID          string          `json:"project_id"`
	NodeID             string          `json:"node_id"`
	PoolID             string          `json:"pool_id"`
	Name               string          `json:"name"`
	SizeBytes          int64           `json:"size_bytes"`
	State              string          `json:"state"`
	AttachedInstanceID *string         `json:"attached_instance_id"`
	LinuxAccount       *string         `json:"linux_account"`
	LinuxUID           *int32          `json:"linux_uid"`
	LinuxGID           *int32          `json:"linux_gid"`
	ConfigVersion      int64           `json:"config_version"`
	ObservedState      json.RawMessage `json:"observed_state"`
	ObservedAt         *string         `json:"observed_at"`
	CreatedAt          string          `json:"created_at"`
	UpdatedAt          string          `json:"updated_at"`
}

func toVolumeJSON(r store.VolumeRecord) volumeJSON {
	return volumeJSON{
		ID: r.ID.String(), ProjectID: r.ProjectID.String(), NodeID: r.NodeID.String(), PoolID: r.PoolID.String(),
		Name: r.Name, SizeBytes: r.SizeBytes, State: r.State, AttachedInstanceID: uuidPtr(r.AttachedInstanceID),
		LinuxAccount: r.LinuxAccount, LinuxUID: r.LinuxUID, LinuxGID: r.LinuxGID, ConfigVersion: r.ConfigVersion,
		ObservedState: r.ObservedState, ObservedAt: timePtr(r.ObservedAt),
		CreatedAt: timeStr(r.CreatedAt), UpdatedAt: timeStr(r.UpdatedAt),
	}
}

type userJSON struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// --- 端点 ---

func (h *Handler) handleListProjects(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	projects, err := h.svc.ListProjects(r.Context(), id.UserID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]projectJSON, 0, len(projects))
	for _, p := range projects {
		out = append(out, toProjectJSON(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out})
}

// projectProvisionRequest 为管理员开通受管 Project 请求体。
// instance_limit 可选（容器数量上限，正整数）；pool_ids 可选（存储池 UUID
// 清单，须属于目标节点；未提供时沿用既有获准清单）。Project 名由平台按
// 用户标识派生，不开放自定义命名/隔离配置。
type projectProvisionRequest struct {
	NodeID        string   `json:"node_id"`
	UserID        string   `json:"user_id"`
	InstanceLimit *int32   `json:"instance_limit"`
	PoolIDs       []string `json:"pool_ids"`
}

func (h *Handler) handleProvisionProject(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	var req projectProvisionRequest
	if !decodeBody(w, r, &req) {
		return
	}
	nodeID, err := uuid.Parse(req.NodeID)
	if err != nil || nodeID == uuid.Nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
		return
	}
	userID, err := uuid.Parse(req.UserID)
	if err != nil || userID == uuid.Nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "user_id 非法")
		return
	}
	res, err := h.svc.ProvisionProject(r.Context(), id.UserID, jobs.ProjectProvisionParams{
		NodeID: nodeID, UserID: userID, InstanceLimit: req.InstanceLimit,
		AllowedStoragePools: req.PoolIDs,
	}, r.Header.Get("Idempotency-Key"))
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if res.Job.TargetID == nil {
		h.log.ErrorContext(r.Context(), "开通任务缺少目标 Project", "job_id", res.Job.ID)
		auth.WriteError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}
	// 开通为异步任务：projects 行已在受理事务建立，返回行记录 + 任务 ID
	//（开通结果经任务回执推进，面板任务列表可查）。
	p, err := h.svc.GetProject(r.Context(), id.UserID, *res.Job.TargetID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	status := http.StatusAccepted
	if res.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"project": toProjectJSON(p), "job_id": res.Job.ID.String(), "replayed": res.Replayed,
	})
}

func (h *Handler) handleGetProject(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	projectID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	p, err := h.svc.GetProject(r.Context(), id.UserID, projectID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": toProjectJSON(p)})
}

func (h *Handler) handleListInstances(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	projectID, ok := queryUUID(w, r, "project_id")
	if !ok {
		return
	}
	nodeID, ok := queryUUID(w, r, "node_id")
	if !ok {
		return
	}
	limit, ok := queryInt(w, r, "limit", 1, 200)
	if !ok {
		return
	}
	offset, ok := queryInt(w, r, "offset", 0, 0)
	if !ok {
		return
	}
	views, err := h.svc.ListInstances(r.Context(), id.UserID, store.InstanceFilter{
		ProjectID: projectID, NodeID: nodeID, Limit: limit, Offset: offset,
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]instanceJSON, 0, len(views))
	for _, v := range views {
		out = append(out, toInstanceJSON(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"instances": out})
}

func (h *Handler) handleGetInstance(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	instanceID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	v, err := h.svc.GetInstance(r.Context(), id.UserID, instanceID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instance": toInstanceJSON(v)})
}

func (h *Handler) handleListVolumes(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	projectID, ok := queryUUID(w, r, "project_id")
	if !ok {
		return
	}
	nodeID, ok := queryUUID(w, r, "node_id")
	if !ok {
		return
	}
	state := r.URL.Query().Get("state")
	limit, ok := queryInt(w, r, "limit", 1, 200)
	if !ok {
		return
	}
	offset, ok := queryInt(w, r, "offset", 0, 0)
	if !ok {
		return
	}
	volumes, err := h.svc.ListVolumes(r.Context(), id.UserID, store.VolumeFilter{
		ProjectID: projectID, NodeID: nodeID, State: state, Limit: limit, Offset: offset,
	})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]volumeJSON, 0, len(volumes))
	for _, v := range volumes {
		out = append(out, toVolumeJSON(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"volumes": out})
}

func (h *Handler) handleGetVolume(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	volumeID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	v, err := h.svc.GetVolume(r.Context(), id.UserID, volumeID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"volume": toVolumeJSON(v)})
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.svc.ListUsers(r.Context())
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]userJSON, 0, len(users))
	for _, u := range users {
		out = append(out, userJSON{ID: u.ID.String(), Username: u.Username})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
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
	case errors.Is(err, jobs.ErrNodeUnavailable):
		status, code, msg = http.StatusConflict, "node_unavailable", "节点不可用"
	case errors.Is(err, jobs.ErrPrecondition):
		status, code, msg = http.StatusConflict, "precondition_failed", "操作前置条件不满足"
	case errors.Is(err, jobs.ErrConflict):
		status, code, msg = http.StatusConflict, "resource_conflict", "资源冲突"
	case errors.Is(err, jobs.ErrQuota):
		status, code, msg = http.StatusConflict, "quota_exceeded", "超出数量上限"
	default:
		h.log.ErrorContext(r.Context(), "面板资源操作失败", "error", err)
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
