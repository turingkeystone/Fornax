package jobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供任务提交与查询 HTTP 端点（路径/请求/响应/错误映射见
// docs/specs/F05-jobs.md §4/§5）。认证 + CSRF 复用 internal/auth 中间件；
// 逐项授权在受理服务内执行（authz.Engine，F04），避免请求体双重读取。
type Handler struct {
	svc *Service
	log *slog.Logger
}

// NewHandler 构建任务 HTTP 处理器。
func NewHandler(svc *Service) (*Handler, error) {
	if svc == nil {
		return nil, fmt.Errorf("jobs: service 不能为空")
	}
	return &Handler{svc: svc, log: slog.Default()}, nil
}

// Register 在 mux 上挂载任务路由（认证 + CSRF 后）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler) {
	guard := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(next))
	}
	mux.Handle("POST /api/instances", guard(h.handleCreateInstance))
	mux.Handle("DELETE /api/instances/{id}", guard(h.handleDeleteInstance))
	mux.Handle("POST /api/instances/{id}/actions", guard(h.handleInstanceAction))
	mux.Handle("PATCH /api/instances/{id}", guard(h.handleResizeInstance))
	mux.Handle("POST /api/volumes", guard(h.handleCreateVolume))
	mux.Handle("DELETE /api/volumes/{id}", guard(h.handleDeleteVolume))
	mux.Handle("PATCH /api/volumes/{id}", guard(h.handleResizeVolume))
	mux.Handle("POST /api/instances/{id}/gpus", guard(h.handleAttachGPU))
	mux.Handle("DELETE /api/instances/{id}/gpus/{gpuId}", guard(h.handleDetachGPU))
	mux.Handle("GET /api/jobs", guard(h.handleListJobs))
	mux.Handle("GET /api/jobs/{id}", guard(h.handleGetJob))
}

// --- 请求体 ---

type imageRequest struct {
	SourceID     string `json:"source_id"`
	Fingerprint  string `json:"fingerprint"`
	Architecture string `json:"architecture"`
}

type rootDiskRequest struct {
	PoolID    *string `json:"pool_id"`
	SizeBytes int64   `json:"size_bytes"`
}

type instanceCreateRequest struct {
	ProjectID        string           `json:"project_id"`
	Name             string           `json:"name"`
	Image            *imageRequest    `json:"image"`
	VolumeID         *string          `json:"volume_id"`
	CPULimit         *int64           `json:"cpu_limit"`
	MemoryLimitBytes *int64           `json:"memory_limit_bytes"`
	RootDisk         *rootDiskRequest `json:"root_disk"`
}

type instanceActionRequest struct {
	Action string `json:"action"`
}

type instanceResizeRequest struct {
	CPULimit          *int64 `json:"cpu_limit"`
	MemoryLimitBytes  *int64 `json:"memory_limit_bytes"`
	RootDiskSizeBytes *int64 `json:"root_disk_size_bytes"`
}

type volumeCreateRequest struct {
	ProjectID string `json:"project_id"`
	Name      string `json:"name"`
	PoolID    string `json:"pool_id"`
	SizeBytes int64  `json:"size_bytes"`
}

type volumeResizeRequest struct {
	SizeBytes int64 `json:"size_bytes"`
}

type gpuAttachRequest struct {
	GPUID string `json:"gpu_id"`
}

// --- 解析助手 ---

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "请求体非法", "", nil)
		return false
	}
	return true
}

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
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "路径参数非法", "", nil)
		return uuid.Nil, false
	}
	return id, true
}

func idempotencyKey(r *http.Request) string { return r.Header.Get("Idempotency-Key") }

// --- 提交端点 ---

func (h *Handler) handleCreateInstance(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	var req instanceCreateRequest
	if !decodeBody(w, r, &req) {
		return
	}
	projectID, err := parseUUID(req.ProjectID)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "project_id 非法", "", nil)
		return
	}
	if req.Image == nil || req.RootDisk == nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "image 与 root_disk 必填", "", nil)
		return
	}
	sourceID, err := parseUUID(req.Image.SourceID)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "image.source_id 非法", "", nil)
		return
	}
	p := InstanceCreateParams{
		ProjectID:        projectID,
		Name:             req.Name,
		Image:            ImageParams{SourceID: sourceID, Fingerprint: req.Image.Fingerprint, Architecture: req.Image.Architecture},
		CPULimit:         req.CPULimit,
		MemoryLimitBytes: req.MemoryLimitBytes,
		RootDisk:         RootDiskParams{SizeBytes: req.RootDisk.SizeBytes},
	}
	if req.VolumeID != nil {
		vid, err := parseUUID(*req.VolumeID)
		if err != nil {
			writeErrorBody(w, http.StatusBadRequest, "invalid_request", "volume_id 非法", "", nil)
			return
		}
		p.VolumeID = &vid
	}
	if req.RootDisk.PoolID != nil {
		pid, err := parseUUID(*req.RootDisk.PoolID)
		if err != nil {
			writeErrorBody(w, http.StatusBadRequest, "invalid_request", "root_disk.pool_id 非法", "", nil)
			return
		}
		p.RootDisk.PoolID = &pid
	}
	res, err := h.svc.AcceptInstanceCreate(r.Context(), id.UserID, p, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleDeleteInstance(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	instID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	res, err := h.svc.AcceptInstanceDelete(r.Context(), id.UserID, instID, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleInstanceAction(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	instID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req instanceActionRequest
	if !decodeBody(w, r, &req) {
		return
	}
	var res *AcceptResult
	var err error
	if req.Action == "rebuild" {
		res, err = h.svc.AcceptInstanceRebuild(r.Context(), id.UserID, instID, idempotencyKey(r))
	} else {
		res, err = h.svc.AcceptInstancePower(r.Context(), id.UserID, instID, req.Action, idempotencyKey(r))
	}
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleResizeInstance(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	instID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req instanceResizeRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := h.svc.AcceptInstanceResize(r.Context(), id.UserID, instID, InstanceResizeParams{
		CPULimit: req.CPULimit, MemoryLimitBytes: req.MemoryLimitBytes, RootDiskSizeBytes: req.RootDiskSizeBytes,
	}, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleCreateVolume(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	var req volumeCreateRequest
	if !decodeBody(w, r, &req) {
		return
	}
	projectID, err := parseUUID(req.ProjectID)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "project_id 非法", "", nil)
		return
	}
	poolID, err := parseUUID(req.PoolID)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "pool_id 非法", "", nil)
		return
	}
	res, err := h.svc.AcceptVolumeCreate(r.Context(), id.UserID, VolumeCreateParams{
		ProjectID: projectID, Name: req.Name, PoolID: poolID, SizeBytes: req.SizeBytes,
	}, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleDeleteVolume(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	volID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	res, err := h.svc.AcceptVolumeDelete(r.Context(), id.UserID, volID, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleResizeVolume(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	volID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req volumeResizeRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := h.svc.AcceptVolumeResize(r.Context(), id.UserID, volID, VolumeResizeParams{SizeBytes: req.SizeBytes}, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleAttachGPU(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	instID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req gpuAttachRequest
	if !decodeBody(w, r, &req) {
		return
	}
	gpuID, err := parseUUID(req.GPUID)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "gpu_id 非法", "", nil)
		return
	}
	res, err := h.svc.AcceptGPUAttach(r.Context(), id.UserID, instID, gpuID, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

func (h *Handler) handleDetachGPU(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	instID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	gpuID, ok := pathID(w, r, "gpuId")
	if !ok {
		return
	}
	res, err := h.svc.AcceptGPUDetach(r.Context(), id.UserID, instID, gpuID, idempotencyKey(r))
	h.writeAcceptResult(w, r, res, err)
}

// --- 查询端点 ---

func (h *Handler) handleListJobs(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	q := r.URL.Query()
	var f store.JobFilter
	if v := q.Get("status"); v != "" {
		st := store.JobStatus(v)
		switch st {
		case store.JobQueued, store.JobClaimed, store.JobDispatched, store.JobRunning,
			store.JobSucceeded, store.JobFailed, store.JobCancelled, store.JobPendingVerification:
			f.Status = &st
		default:
			writeErrorBody(w, http.StatusBadRequest, "invalid_request", "status 非法", "", nil)
			return
		}
	}
	for _, item := range []struct {
		param string
		dst   **uuid.UUID
	}{
		{"node_id", &f.NodeID}, {"target_id", &f.TargetID}, {"actor_id", &f.ActorID},
	} {
		if v := q.Get(item.param); v != "" {
			uid, err := parseUUID(v)
			if err != nil {
				writeErrorBody(w, http.StatusBadRequest, "invalid_request", item.param+" 非法", "", nil)
				return
			}
			*item.dst = &uid
		}
	}
	if v := q.Get("target_kind"); v != "" {
		switch v {
		case "instance", "volume", "project", "node":
			f.TargetKind = v
		default:
			writeErrorBody(w, http.StatusBadRequest, "invalid_request", "target_kind 非法", "", nil)
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 200 {
			writeErrorBody(w, http.StatusBadRequest, "invalid_request", "limit 非法", "", nil)
			return
		}
		f.Limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeErrorBody(w, http.StatusBadRequest, "invalid_request", "offset 非法", "", nil)
			return
		}
		f.Offset = n
	}
	jobs, err := h.svc.ListJobsForUser(r.Context(), id.UserID, f)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]jobJSON, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, toJobJSON(j))
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

func (h *Handler) handleGetJob(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	jobID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	detail, err := h.svc.GetJobDetailForUser(r.Context(), id.UserID, jobID)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	locks := make([]lockJSON, 0, len(detail.Locks))
	for _, l := range detail.Locks {
		locks = append(locks, toLockJSON(l))
	}
	receipts := make([]receiptJSON, 0, len(detail.Receipts))
	for _, rc := range detail.Receipts {
		receipts = append(receipts, toReceiptJSON(rc))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job": toJobJSON(detail.Job), "locks": locks, "receipts": receipts,
	})
}

// --- 响应表示 ---

type jobJSON struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	NodeID         *string         `json:"node_id"`
	TargetKind     string          `json:"target_kind"`
	TargetID       *string         `json:"target_id"`
	ActorID        *string         `json:"actor_id"`
	Status         string          `json:"status"`
	Params         json.RawMessage `json:"params"`
	DesiredChanges json.RawMessage `json:"desired_changes"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          *string         `json:"error"`
	Attempts       int             `json:"attempts"`
	CreatedAt      string          `json:"created_at"`
	UpdatedAt      string          `json:"updated_at"`
	StartedAt      *string         `json:"started_at"`
	FinishedAt     *string         `json:"finished_at"`
}

func toJobJSON(j *store.Job) jobJSON {
	out := jobJSON{
		ID:             j.ID.String(),
		Kind:           j.Kind,
		TargetKind:     j.TargetKind,
		Status:         string(j.Status),
		Params:         j.Params,
		DesiredChanges: j.DesiredChanges,
		Result:         j.Result,
		Error:          j.Error,
		Attempts:       j.Attempts,
		CreatedAt:      j.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:      j.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if j.NodeID != nil {
		s := j.NodeID.String()
		out.NodeID = &s
	}
	if j.TargetID != nil {
		s := j.TargetID.String()
		out.TargetID = &s
	}
	if j.ActorID != nil {
		s := j.ActorID.String()
		out.ActorID = &s
	}
	if j.StartedAt != nil {
		s := j.StartedAt.UTC().Format(time.RFC3339)
		out.StartedAt = &s
	}
	if j.FinishedAt != nil {
		s := j.FinishedAt.UTC().Format(time.RFC3339)
		out.FinishedAt = &s
	}
	return out
}

type lockJSON struct {
	ResourceKey string  `json:"resource_key"`
	AcquiredAt  string  `json:"acquired_at"`
	ReleasedAt  *string `json:"released_at"`
}

func toLockJSON(l store.JobLock) lockJSON {
	out := lockJSON{ResourceKey: l.ResourceKey, AcquiredAt: l.AcquiredAt.UTC().Format(time.RFC3339)}
	if l.ReleasedAt != nil {
		s := l.ReleasedAt.UTC().Format(time.RFC3339)
		out.ReleasedAt = &s
	}
	return out
}

type receiptJSON struct {
	ConnectionGeneration int64           `json:"connection_generation"`
	Payload              json.RawMessage `json:"payload"`
	ReceivedAt           string          `json:"received_at"`
	PersistedAt          string          `json:"persisted_at"`
}

func toReceiptJSON(rc store.Receipt) receiptJSON {
	return receiptJSON{
		ConnectionGeneration: rc.ConnectionGeneration,
		Payload:              rc.Payload,
		ReceivedAt:           rc.ReceivedAt.UTC().Format(time.RFC3339),
		PersistedAt:          rc.PersistedAt.UTC().Format(time.RFC3339),
	}
}

func (h *Handler) writeAcceptResult(w http.ResponseWriter, r *http.Request, res *AcceptResult, err error) {
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	status := http.StatusAccepted
	if res.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"job": toJobJSON(res.Job), "replayed": res.Replayed})
}

// writeErr 把业务错误映射为 HTTP 状态与错误码（规格 §5）。
// 错误响应沿用 F03 格式 {"error":{"code","message"}}，附加 reason/conflict_keys。
func (h *Handler) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	status, code, msg, reason := http.StatusInternalServerError, "internal_error", "内部错误", ""
	var keys []string
	switch {
	case errors.Is(err, ErrInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_request", "请求参数非法"
	case errors.Is(err, ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "无此操作权限"
	case errors.Is(err, ErrNotFound):
		status, code, msg = http.StatusNotFound, "not_found", "目标不存在"
	case errors.Is(err, ErrNodeUnavailable):
		status, code, msg = http.StatusConflict, "node_unavailable", "节点不可用"
	case errors.Is(err, ErrPrecondition):
		status, code, msg = http.StatusConflict, "precondition_failed", "操作前置条件不满足"
	case errors.Is(err, ErrConflict):
		status, code, msg = http.StatusConflict, "resource_conflict", "资源冲突"
	case errors.Is(err, ErrQuota):
		status, code, msg = http.StatusConflict, "quota_exceeded", "超出数量上限"
	default:
		h.log.ErrorContext(r.Context(), "任务请求失败", "error", err)
	}
	if errors.As(err, &e) {
		msg = e.Message
		reason = e.Reason
		keys = e.Keys
	}
	writeErrorBody(w, status, code, msg, reason, keys)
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
