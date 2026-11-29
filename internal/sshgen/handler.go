package sshgen

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供 F15 HTTP 端点（认证 + CSRF 复用 internal/auth）：
//
//	GET    /api/instances/{id}/ssh        实例 SSH 就绪与连接信息（按授权可见）
//	GET    /api/nodes/{id}/ssh-status     节点期望/已应用/最后有效版本（管理员）
//	GET    /api/me/ssh-keys               本人公钥列表
//	POST   /api/me/ssh-keys               登记本人公钥（即时触发快照更新）
//	DELETE /api/me/ssh-keys/{id}          撤销本人公钥（即时触发快照更新）
//	PUT    /api/nodes/{id}/ssh-endpoint   登记节点 Warpgate SSH 入口（管理员）
type Handler struct {
	svc *Service
	az  *authz.Engine
	log *slog.Logger
}

// NewHandler 构建 HTTP 处理器；授权引擎用于连接信息的按授权可见判定。
func NewHandler(svc *Service, az *authz.Engine) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("sshgen: service 不能为空")
	}
	if az == nil {
		return nil, errors.New("sshgen: 授权引擎不能为空")
	}
	return &Handler{svc: svc, az: az, log: slog.Default()}, nil
}

// Register 在面板 mux 挂载路由。
func (h *Handler) Register(mux *http.ServeMux, ah *auth.Handler, zh *authz.Handler) {
	session := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(next))
	}
	admin := func(next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(
			zh.RequirePermission(authz.ActionNodeManage, authz.PlatformTargetResolver)(next)))
	}
	// 实例 SSH 就绪端点：view 或 ssh 任一授权可见（ssh 持有者须能取得
	// 连接信息；查看授权不隐含连接信息），判定在处理器内执行。
	mux.Handle("GET /api/instances/{id}/ssh", session(h.handleInstanceSSH))
	mux.Handle("GET /api/nodes/{id}/ssh-status", admin(h.handleNodeSSHStatus))
	mux.Handle("GET /api/me/ssh-keys", session(h.handleListKeys))
	mux.Handle("POST /api/me/ssh-keys", session(h.handleAddKey))
	mux.Handle("DELETE /api/me/ssh-keys/{id}", session(h.handleRevokeKey))
	mux.Handle("PUT /api/nodes/{id}/ssh-endpoint", admin(h.handleSetEndpoint))
}

// --- JSON 表示 ---

type instanceSSHJSON struct {
	InstanceID     string          `json:"instance_id"`
	NodeID         string          `json:"node_id"`
	LifecycleState string          `json:"lifecycle_state"`
	Ready          bool            `json:"ready"`
	Reasons        []string        `json:"reasons"`
	DesiredVersion int64           `json:"desired_version"`
	AppliedVersion *int64          `json:"applied_version"`
	Connection     *ConnectionInfo `json:"connection"`
}

type nodeSSHStatusJSON struct {
	NodeID           string `json:"node_id"`
	DesiredVersion   int64  `json:"desired_version"`
	AppliedVersion   *int64 `json:"applied_version"`
	LastValidVersion *int64 `json:"last_valid_version"`
}

type keyJSON struct {
	ID                string  `json:"id"`
	PublicKey         string  `json:"public_key"`
	FingerprintSHA256 string  `json:"fingerprint_sha256"`
	Comment           string  `json:"comment"`
	Status            string  `json:"status"`
	CreatedAt         string  `json:"created_at"`
	RevokedAt         *string `json:"revoked_at"`
}

func toKeyJSON(k store.UserSSHKey) keyJSON {
	out := keyJSON{
		ID:                k.ID.String(),
		PublicKey:         k.PublicKey,
		FingerprintSHA256: k.FingerprintSHA256,
		Comment:           k.Comment,
		Status:            k.Status,
		CreatedAt:         k.CreatedAt.UTC().Format(time.RFC3339),
	}
	if k.RevokedAt != nil {
		s := k.RevokedAt.UTC().Format(time.RFC3339)
		out.RevokedAt = &s
	}
	return out
}

// --- 端点 ---

// handleInstanceSSH 返回实例 SSH 就绪状态；连接信息仅对持有该实例 ssh
// 授权（含 platform_admin）的调用方展示（按授权可见，设计 §2.2）。
func (h *Handler) handleInstanceSSH(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	idc, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	// 可见性：实例 view 或 ssh 任一授权（含 platform_admin / Project view）。
	decView, err := h.az.Authorize(r.Context(), idc.UserID, authz.ActionInstanceView, authz.InstanceTarget(id))
	if err != nil {
		h.log.ErrorContext(r.Context(), "授权判定失败", "error", err)
		writeErrorBody(w, http.StatusInternalServerError, "internal_error", "内部错误", "")
		return
	}
	decSSH, err := h.az.Authorize(r.Context(), idc.UserID, authz.ActionInstanceSSH, authz.InstanceTarget(id))
	if err != nil {
		h.log.ErrorContext(r.Context(), "SSH 授权判定失败", "error", err)
		writeErrorBody(w, http.StatusInternalServerError, "internal_error", "内部错误", "")
		return
	}
	if !decView.Allowed && !decSSH.Allowed {
		switch decView.Reason {
		case authz.DenyTargetNotFound:
			writeErrorBody(w, http.StatusNotFound, "not_found", "目标不存在", "target_not_found")
		case authz.DenyScopeMismatch:
			writeErrorBody(w, http.StatusBadRequest, "invalid_target", "目标与操作不匹配", "")
		default:
			writeErrorBody(w, http.StatusForbidden, "forbidden", "无此操作权限", "no_grant")
		}
		return
	}
	info, err := h.svc.InstanceSSHStatus(r.Context(), id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := instanceSSHJSON{
		InstanceID:     info.InstanceID.String(),
		NodeID:         info.NodeID.String(),
		LifecycleState: info.LifecycleState,
		Ready:          info.Ready,
		Reasons:        info.Reasons,
		DesiredVersion: info.DesiredVersion,
		AppliedVersion: info.AppliedVersion,
	}
	// 连接信息仅对 ssh 授权持有者展示（查看授权不隐含 SSH 接入能力，F04 E4）。
	if decSSH.Allowed && info.Connection != nil {
		out.Connection = info.Connection
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleNodeSSHStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	st, err := h.svc.NodeSSHStatus(r.Context(), id)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, nodeSSHStatusJSON{
		NodeID:           st.NodeID.String(),
		DesiredVersion:   st.DesiredVersion,
		AppliedVersion:   st.AppliedVersion,
		LastValidVersion: st.LastValidVersion,
	})
}

func (h *Handler) handleListKeys(w http.ResponseWriter, r *http.Request) {
	idc, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	keys, err := h.svc.ListKeys(r.Context(), idc.UserID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := make([]keyJSON, 0, len(keys))
	for _, k := range keys {
		out = append(out, toKeyJSON(k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": out})
}

type addKeyRequest struct {
	PublicKey string `json:"public_key"`
	Comment   string `json:"comment"`
}

func (h *Handler) handleAddKey(w http.ResponseWriter, r *http.Request) {
	idc, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	var req addKeyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	key, err := h.svc.AddKey(r.Context(), idc.UserID, req.PublicKey, req.Comment)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": toKeyJSON(*key)})
}

func (h *Handler) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	idc, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	keyID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := h.svc.RevokeKey(r.Context(), idc.UserID, keyID); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

type endpointRequest struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (h *Handler) handleSetEndpoint(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req endpointRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Host == "" || len(req.Host) > 253 || net.ParseIP(req.Host) == nil && !validHostname(req.Host) {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "host 须为合法 IP 或主机名", "invalid_host")
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "port 须在 1–65535", "invalid_port")
		return
	}
	if err := h.svc.st.SetNodeSSHEndpoint(r.Context(), id, req.Host, req.Port); err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": id.String(), "host": req.Host, "port": req.Port,
	})
}

// validHostname 校验主机名（RFC 1123 标签：字母数字/连字符，点分隔）。
func validHostname(host string) bool {
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			case c == '-' && i != 0 && i != len(label)-1:
			default:
				return false
			}
		}
	}
	return true
}

// --- 解析与错误助手 ---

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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrorBody(w http.ResponseWriter, status int, code, message, reason string) {
	body := map[string]any{"error": map[string]string{"code": code, "message": message}}
	if reason != "" {
		body["error"].(map[string]string)["reason"] = reason
	}
	writeJSON(w, status, body)
}

// writeError 把服务/存储错误映射为 HTTP 响应（沿用 F03/F05 格式）。
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErrorBody(w, http.StatusNotFound, "not_found", "目标不存在", "target_not_found")
	case errors.Is(err, ErrInvalidKey):
		writeErrorBody(w, http.StatusBadRequest, "invalid_request", "公钥非法", "invalid_public_key")
	case errors.Is(err, store.ErrResourceConflict):
		keys := store.ConflictKeys(err)
		body := map[string]any{"error": map[string]any{
			"code": "resource_conflict", "message": "公钥材料已登记", "reason": "key_exists"}}
		if len(keys) > 0 {
			body["conflict_keys"] = keys
		}
		writeJSON(w, http.StatusConflict, body)
	default:
		h.log.ErrorContext(r.Context(), "SSH 接口内部错误", "error", err)
		writeErrorBody(w, http.StatusInternalServerError, "internal_error", "内部错误", "")
	}
}
