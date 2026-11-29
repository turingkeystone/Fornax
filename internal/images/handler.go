package images

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/jobs"
)

// Handler 提供镜像来源与目录读取 HTTP 端点（F16-fix，认证 + CSRF 复用 internal/auth）：
//
//	GET /api/image-sources                 受信任来源列表
//	GET /api/images?source_id=&arch=       来源内 LXC 镜像目录（服务端代理 simplestreams）
type Handler struct {
	svc *Service
	log *slog.Logger
}

// NewHandler 构建 HTTP 处理器。
func NewHandler(svc *Service) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("images: service 不能为空")
	}
	return &Handler{svc: svc, log: slog.Default()}, nil
}

// Register 在面板 mux 挂载路由（认证 + CSRF 后）。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler) {
	session := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(next))
	}
	mux.Handle("GET /api/image-sources", session(h.handleListSources))
	mux.Handle("GET /api/images", session(h.handleCatalog))
}

type imageSourceJSON struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	RemoteURL string `json:"remote_url"`
	Protocol  string `json:"protocol"`
	Enabled   bool   `json:"enabled"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Handler) handleListSources(w http.ResponseWriter, r *http.Request) {
	sources, err := h.svc.ListSources(r.Context())
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := make([]imageSourceJSON, 0, len(sources))
	for _, s := range sources {
		out = append(out, imageSourceJSON{
			ID: s.ID.String(), Name: s.Name, RemoteURL: s.RemoteURL, Protocol: s.Protocol, Enabled: s.Enabled,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": out})
}

func (h *Handler) handleCatalog(w http.ResponseWriter, r *http.Request) {
	sourceID, err := uuid.Parse(r.URL.Query().Get("source_id"))
	if err != nil || sourceID == uuid.Nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "source_id 非法")
		return
	}
	arch := r.URL.Query().Get("arch")
	entries, err := h.svc.Catalog(r.Context(), sourceID, arch)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	if entries == nil {
		entries = []Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"images": entries})
}

// writeErr 把业务错误映射为 HTTP 状态与错误码（沿用 F05 §5 格式）。
func (h *Handler) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var e *jobs.Error
	status, code, msg, reason := http.StatusInternalServerError, "internal_error", "内部错误", ""
	switch {
	case errors.Is(err, jobs.ErrInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_request", "请求参数非法"
	case errors.Is(err, jobs.ErrNotFound):
		status, code, msg = http.StatusNotFound, "not_found", "目标不存在"
	case errors.Is(err, jobs.ErrPrecondition):
		status, code, msg = http.StatusConflict, "precondition_failed", "操作前置条件不满足"
	case errors.Is(err, ErrUnsupportedProtocol):
		status, code, msg, reason = http.StatusConflict, "precondition_failed", "不支持的来源协议", "protocol_unsupported"
	case errors.Is(err, ErrUpstream):
		status, code, msg, reason = http.StatusBadGateway, "image_source_unavailable", "镜像源拉取失败", "image_source_unavailable"
	default:
		h.log.ErrorContext(r.Context(), "镜像目录读取失败", "error", err)
	}
	if errors.As(err, &e) {
		msg = e.Message
		reason = e.Reason
	}
	body := map[string]any{"code": code, "message": msg}
	if reason != "" {
		body["reason"] = reason
	}
	writeJSON(w, status, map[string]any{"error": body})
}
