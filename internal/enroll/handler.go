package enroll

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供注册/恢复（enrollment 入口）、续期（管理 mTLS 入口）与
// 管理员节点 API 的 HTTP 端点（路径/请求/响应/错误映射见 docs/specs/F07-enrollment.md）。
// enrollment/管理入口不经面板会话与 CSRF（Agent 以 JWT/mTLS 身份接入）；
// 管理员 API 复用 internal/auth 会话 + CSRF 与 authz 逐项授权（platform_admin）。
type Handler struct {
	svc   *Service
	gate  *Gate
	log   *slog.Logger
	audit store.AuditRecorder
}

// SetAuditRecorder 注入 F18 审计写入钩子（管理员节点操作落审计）；nil 关闭审计。
func (h *Handler) SetAuditRecorder(r store.AuditRecorder) { h.audit = r }

func (h *Handler) recordAudit(ctx context.Context, ev store.AuditEvent) {
	if h.audit != nil {
		h.audit.RecordAudit(ctx, ev)
	}
}

// recordNodeAudit 记录管理员节点操作审计（操作者取会话身份，目标为节点）。
func (h *Handler) recordNodeAudit(ctx context.Context, nodeID uuid.UUID, action string, details map[string]any) {
	id, _ := auth.IdentityFromContext(ctx)
	var actor *uuid.UUID
	if id.UserID != uuid.Nil {
		actor = &id.UserID
	}
	b, _ := json.Marshal(details)
	h.recordAudit(ctx, store.AuditEvent{
		ActorID: actor, NodeID: &nodeID, TargetKind: "node", TargetID: &nodeID,
		Action: action, AuthorizationResult: store.AuditAuthAllowed, Details: b,
	})
}

// NewHandler 构建 HTTP 处理器。
func NewHandler(svc *Service, gate *Gate) (*Handler, error) {
	if svc == nil || gate == nil {
		return nil, fmt.Errorf("enroll: Handler 需要 Service 与 Gate")
	}
	return &Handler{svc: svc, gate: gate, log: slog.Default()}, nil
}

// RegisterEnrollment 在 enrollment 入口 mux 挂载注册/恢复路由（仅服务端 TLS）。
func (h *Handler) RegisterEnrollment(mux *http.ServeMux) {
	mux.HandleFunc("POST /node/v1/register", h.handleRegister)
	mux.HandleFunc("POST /node/v1/recover", h.handleRecover)
}

// RegisterManagement 在管理 mTLS 入口 mux 挂载续期与节点 SSH 材料登记路由
// （门控每请求复核身份）。gRPC 管理服务（node.v1.NodeManagement）由 F08
// internal/nodehub 在同一 mux 挂载（见 cmd/controller），本函数不再注册 gRPC 占位。
func (h *Handler) RegisterManagement(mux *http.ServeMux) {
	mux.Handle("POST /node/v1/renew", h.gate.RequireNodeIdentity(http.HandlerFunc(h.handleRenew)))
	mux.Handle("POST /node/v1/ssh-material", h.gate.RequireNodeIdentity(http.HandlerFunc(h.handleSSHMaterial)))
}

// RegisterAdmin 在面板 mux 挂载管理员节点路由（会话 + CSRF + platform_admin）。
func (h *Handler) RegisterAdmin(mux *http.ServeMux, ah *auth.Handler, zh *authz.Handler) {
	admin := func(action authz.Action, next http.HandlerFunc) http.Handler {
		return ah.RequireSession(ah.CSRFProtect(
			zh.RequirePermission(action, authz.PlatformTargetResolver)(next)))
	}
	mux.Handle("POST /api/nodes", admin(authz.ActionNodeRegister, h.handleCreateNode))
	mux.Handle("GET /api/nodes", admin(authz.ActionNodeManage, h.handleListNodes))
	mux.Handle("GET /api/nodes/{id}", admin(authz.ActionNodeManage, h.handleGetNode))
	mux.Handle("PATCH /api/nodes/{id}", admin(authz.ActionNodeManage, h.handlePatchNode))
	mux.Handle("POST /api/nodes/{id}/jwt-key/rotate", admin(authz.ActionNodeManage, h.handleRotateKey))
	mux.Handle("GET /api/nodes/{id}/certs", admin(authz.ActionNodeManage, h.handleListCerts))
	mux.Handle("POST /api/nodes/{id}/certs/{serial}/revoke", admin(authz.ActionNodeManage, h.handleRevokeCert))
	mux.Handle("POST /api/nodes/{id}/recovery-approvals", admin(authz.ActionNodeManage, h.handleApproveRecovery))
}

// --- 请求体与解析助手 ---

type enrollRequest struct {
	NodeID string `json:"node_id"`
	CSRPEM string `json:"csr_pem"`
	JWT    string `json:"jwt"`
}

type renewRequest struct {
	CSRPEM string `json:"csr_pem"`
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

// --- enrollment 入口：注册 / 恢复 ---

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	h.handleEnroll(w, r, store.JWTRegister)
}

func (h *Handler) handleRecover(w http.ResponseWriter, r *http.Request) {
	h.handleEnroll(w, r, store.JWTRecover)
}

func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request, purpose store.JWTPurpose) {
	var req enrollRequest
	if !decodeBody(w, r, &req) {
		return
	}
	nodeID, err := parseUUID(req.NodeID)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
		return
	}
	if req.CSRPEM == "" || req.JWT == "" {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "csr_pem 与 jwt 必填")
		return
	}
	enrollReq := Request{NodeID: nodeID, CSRPEM: []byte(req.CSRPEM), Token: req.JWT}
	var res *Result
	if purpose == store.JWTRecover {
		res, err = h.svc.Recover(r.Context(), enrollReq)
	} else {
		res, err = h.svc.Register(r.Context(), enrollReq)
	}
	if err != nil {
		h.writeEnrollError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"client_cert_pem": res.ClientCertPEM,
		"ca_cert_pem":     res.CACertPEM,
	})
}

// writeEnrollError 把注册/恢复核验错误映射为 HTTP 状态与错误码（规格 §5）。
func (h *Handler) writeEnrollError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg := http.StatusInternalServerError, "internal_error", "内部错误"
	switch {
	// ErrJWTKeyUnavailable 先于 store.ErrNotFound 判定：凭据状态错误以 %w
	// 保留内层链（无 active 密钥时内层即 store.ErrNotFound），不得误判 404。
	case errors.Is(err, ErrJWTKeyUnavailable):
		status, code, msg = http.StatusConflict, "jwt_key_unavailable", "节点无可用 JWT Key"
	case errors.Is(err, store.ErrNotFound):
		status, code, msg = http.StatusNotFound, "node_not_found", "节点不存在"
	case errors.Is(err, pki.ErrNodeDisabled):
		status, code, msg = http.StatusForbidden, "node_disabled", "节点已禁用"
	case errors.Is(err, pki.ErrJWTExpired):
		status, code, msg = http.StatusUnauthorized, "token_expired", "令牌已过期"
	case errors.Is(err, pki.ErrJWTSignature):
		status, code, msg = http.StatusUnauthorized, "token_signature_invalid", "令牌签名无效"
	case errors.Is(err, pki.ErrJWTPurpose):
		status, code, msg = http.StatusUnauthorized, "token_purpose_mismatch", "令牌用途不符"
	case errors.Is(err, ErrTokenNodeMismatch):
		status, code, msg = http.StatusUnauthorized, "token_node_mismatch", "令牌节点标识与请求不符"
	case errors.Is(err, pki.ErrJWTMalformed):
		status, code, msg = http.StatusBadRequest, "token_malformed", "令牌非法或声明缺失"
	case errors.Is(err, pki.ErrJWTReplayed):
		status, code, msg = http.StatusConflict, "token_replayed", "令牌已被消费"
	case errors.Is(err, ErrCSRMalformed):
		status, code, msg = http.StatusBadRequest, "csr_malformed", "CSR PEM 非法"
	case errors.Is(err, pki.ErrCSRSignature):
		status, code, msg = http.StatusBadRequest, "csr_signature_invalid", "CSR 签名核验失败"
	case errors.Is(err, pki.ErrCSRAlgorithm):
		status, code, msg = http.StatusBadRequest, "csr_algorithm_invalid", "CSR 须使用 ECDSA P-256"
	case errors.Is(err, pki.ErrCSRIdentity):
		status, code, msg = http.StatusBadRequest, "csr_identity_mismatch", "CSR 身份绑定与节点不符"
	case errors.Is(err, ErrCSRBinding):
		status, code, msg = http.StatusBadRequest, "csr_digest_mismatch", "CSR 摘要与令牌绑定不符"
	case errors.Is(err, ErrApprovalRequired):
		status, code, msg = http.StatusForbidden, "recovery_approval_required", "恢复需管理员批准"
	default:
		h.log.ErrorContext(r.Context(), "注册/恢复失败", "error", err)
	}
	auth.WriteError(w, status, code, msg)
}

// --- 管理 mTLS 入口：续期 ---

func (h *Handler) handleRenew(w http.ResponseWriter, r *http.Request) {
	nodeID, ok := NodeIDFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "client_cert_required", "管理入口要求客户端证书")
		return
	}
	var req renewRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.CSRPEM == "" {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "csr_pem 必填")
		return
	}
	res, err := h.svc.Renew(r.Context(), nodeID, []byte(req.CSRPEM))
	if err != nil {
		h.writeRenewError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"client_cert_pem": res.ClientCertPEM,
		"ca_cert_pem":     res.CACertPEM,
	})
}

func (h *Handler) writeRenewError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg := http.StatusInternalServerError, "internal_error", "内部错误"
	switch {
	case errors.Is(err, ErrCSRMalformed):
		status, code, msg = http.StatusBadRequest, "csr_malformed", "CSR PEM 非法"
	case errors.Is(err, pki.ErrCSRSignature):
		status, code, msg = http.StatusBadRequest, "csr_signature_invalid", "CSR 签名核验失败"
	case errors.Is(err, pki.ErrCSRAlgorithm):
		status, code, msg = http.StatusBadRequest, "csr_algorithm_invalid", "CSR 须使用 ECDSA P-256"
	case errors.Is(err, pki.ErrCSRIdentity):
		status, code, msg = http.StatusBadRequest, "csr_identity_mismatch", "CSR 身份绑定与节点不符"
	case errors.Is(err, store.ErrNotFound):
		status, code, msg = http.StatusNotFound, "node_not_found", "节点不存在"
	default:
		h.log.ErrorContext(r.Context(), "续期失败", "error", err)
	}
	auth.WriteError(w, status, code, msg)
}

// --- 管理 mTLS 入口：节点 SSH Client 公钥登记（F20）---

type sshMaterialRequest struct {
	NodeID          string `json:"node_id"`
	ClientPublicKey string `json:"client_public_key"`
}

// handleSSHMaterial 登记节点 SSH Client 公钥（设计 §9.1，F20）。身份由门控
// 注入（当前客户端证书节点）；请求 node_id 须与之一致（fail-closed，防越权
// 登记他节点公钥）。公钥核验/规整/指纹计算在 Service.RegisterSSHMaterial。
func (h *Handler) handleSSHMaterial(w http.ResponseWriter, r *http.Request) {
	nodeID, ok := NodeIDFromContext(r.Context())
	if !ok {
		auth.WriteError(w, http.StatusUnauthorized, "client_cert_required", "管理入口要求客户端证书")
		return
	}
	var req sshMaterialRequest
	if !decodeBody(w, r, &req) {
		return
	}
	reqNode, err := parseUUID(req.NodeID)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "node_id 非法")
		return
	}
	if reqNode != nodeID {
		auth.WriteError(w, http.StatusForbidden, "node_mismatch", "请求节点与客户端证书身份不符")
		return
	}
	if req.ClientPublicKey == "" {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "client_public_key 必填")
		return
	}
	fingerprint, err := h.svc.RegisterSSHMaterial(r.Context(), nodeID, req.ClientPublicKey)
	if err != nil {
		h.writeSSHMaterialError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":                nodeID.String(),
		"client_key_fingerprint": fingerprint,
	})
}

func (h *Handler) writeSSHMaterialError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg := http.StatusInternalServerError, "internal_error", "内部错误"
	switch {
	case errors.Is(err, ErrSSHKeyInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_request", "节点 SSH 公钥非法"
	case errors.Is(err, store.ErrNotFound):
		status, code, msg = http.StatusNotFound, "node_not_found", "节点不存在"
	default:
		h.log.ErrorContext(r.Context(), "节点 SSH 材料登记失败", "error", err)
	}
	auth.WriteError(w, status, code, msg)
}

// --- 管理员 API ---

type nodeCreateRequest struct {
	Name string `json:"name"`
}

type nodePatchRequest struct {
	State string `json:"state"`
}

type certRevokeRequest struct {
	Reason string `json:"reason"`
}

func (h *Handler) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req nodeCreateRequest
	if !decodeBody(w, r, &req) {
		return
	}
	node, key, err := h.svc.CreateNode(r.Context(), req.Name)
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	h.recordNodeAudit(r.Context(), node.ID, store.AuditNodeRegister, map[string]any{"name": node.Name})
	// 一次性配置包（设计 §3.2 步骤 1）：JWT Key 明文仅此次与轮换时返回。
	writeJSON(w, http.StatusCreated, map[string]any{
		"node": toNodeJSON(node),
		"config": map[string]any{
			"node_id":         node.ID.String(),
			"controller_addr": h.svc.ControllerAddr(),
			"ca_cert_pem":     h.svc.CACertPEM(),
			"jwt_key_b64":     base64.StdEncoding.EncodeToString(key),
		},
	})
}

func (h *Handler) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := h.svc.ListNodes(r.Context())
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	out := make([]nodeJSON, 0, len(nodes))
	for i := range nodes {
		out = append(out, toNodeJSON(&nodes[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (h *Handler) handleGetNode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	node, err := h.svc.NodeDetail(r.Context(), id)
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": toNodeJSON(node)})
}

func (h *Handler) handlePatchNode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req nodePatchRequest
	if !decodeBody(w, r, &req) {
		return
	}
	node, err := h.svc.SetNodeState(r.Context(), id, req.State)
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	action := store.AuditNodeEnable
	if req.State == "disabled" {
		action = store.AuditNodeDisable
	}
	h.recordNodeAudit(r.Context(), id, action, map[string]any{"state": req.State})
	writeJSON(w, http.StatusOK, map[string]any{"node": toNodeJSON(node)})
}

func (h *Handler) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	key, rec, err := h.svc.RotateJWTKey(r.Context(), id)
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	h.recordNodeAudit(r.Context(), id, store.AuditJWTKeyRotate, map[string]any{"key_version": rec.KeyVersion})
	writeJSON(w, http.StatusOK, map[string]any{
		"jwt_key_b64": base64.StdEncoding.EncodeToString(key),
		"key_version": rec.KeyVersion,
	})
}

func (h *Handler) handleListCerts(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	certs, err := h.svc.NodeCertificates(r.Context(), id)
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	out := make([]certJSON, 0, len(certs))
	for _, c := range certs {
		out = append(out, toCertJSON(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

func (h *Handler) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	serial := r.PathValue("serial")
	if serial == "" {
		auth.WriteError(w, http.StatusBadRequest, "invalid_request", "serial 必填")
		return
	}
	var req certRevokeRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if err := h.svc.RevokeCertificate(r.Context(), id, serial, req.Reason); err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	h.recordNodeAudit(r.Context(), id, store.AuditCertRevoke, map[string]any{"serial_number": serial, "reason": req.Reason})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleApproveRecovery(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	adminID, _ := auth.IdentityFromContext(r.Context())
	approval, err := h.svc.ApproveRecovery(r.Context(), id, adminID.UserID)
	if err != nil {
		h.writeAdminError(w, r, err)
		return
	}
	h.recordNodeAudit(r.Context(), id, store.AuditRecoveryApprove, map[string]any{"approval_id": approval.ID.String()})
	writeJSON(w, http.StatusCreated, map[string]any{"approval": map[string]any{
		"id":          approval.ID.String(),
		"node_id":     approval.NodeID.String(),
		"approved_by": approval.ApprovedBy.String(),
		"created_at":  approval.CreatedAt.UTC().Format(time.RFC3339),
	}})
}

func (h *Handler) writeAdminError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg := http.StatusInternalServerError, "internal_error", "内部错误"
	switch {
	case errors.Is(err, ErrInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_request", "请求参数非法"
	case errors.Is(err, store.ErrNotFound):
		status, code, msg = http.StatusNotFound, "not_found", "目标不存在"
	case errors.Is(err, store.ErrResourceConflict):
		status, code, msg = http.StatusConflict, "resource_conflict", "资源冲突"
	case errors.Is(err, store.ErrInvalidTransition):
		status, code, msg = http.StatusConflict, "invalid_transition", "证书当前状态不允许该操作"
	default:
		h.log.ErrorContext(r.Context(), "节点管理操作失败", "error", err)
	}
	auth.WriteError(w, status, code, msg)
}

// --- JSON 表示 ---

type nodeJSON struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	State                string          `json:"state"`
	ConnectionStatus     string          `json:"connection_status"`
	SyncStatus           string          `json:"sync_status"`
	Capabilities         json.RawMessage `json:"capabilities"`
	ConnectionGeneration int64           `json:"connection_generation"`
	LastSeenAt           *string         `json:"last_seen_at"`
	LastObservedAt       *string         `json:"last_observed_at"`
	CreatedAt            string          `json:"created_at"`
	UpdatedAt            string          `json:"updated_at"`
}

func toNodeJSON(n *store.NodeDetail) nodeJSON {
	out := nodeJSON{
		ID:                   n.ID.String(),
		Name:                 n.Name,
		State:                n.State,
		ConnectionStatus:     n.ConnectionStatus,
		SyncStatus:           n.SyncStatus,
		Capabilities:         n.Capabilities,
		ConnectionGeneration: n.ConnectionGeneration,
		CreatedAt:            n.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:            n.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if n.LastSeenAt != nil {
		s := n.LastSeenAt.UTC().Format(time.RFC3339)
		out.LastSeenAt = &s
	}
	if n.LastObservedAt != nil {
		s := n.LastObservedAt.UTC().Format(time.RFC3339)
		out.LastObservedAt = &s
	}
	return out
}

type certJSON struct {
	SerialNumber      string  `json:"serial_number"`
	FingerprintSHA256 string  `json:"fingerprint_sha256"`
	Kind              string  `json:"kind"`
	Subject           string  `json:"subject"`
	Status            string  `json:"status"`
	NotBefore         string  `json:"not_before"`
	NotAfter          string  `json:"not_after"`
	IssuedAt          string  `json:"issued_at"`
	RevocationReason  *string `json:"revocation_reason"`
	RevokedAt         *string `json:"revoked_at"`
}

func toCertJSON(c *store.Certificate) certJSON {
	out := certJSON{
		SerialNumber:      c.SerialNumber,
		FingerprintSHA256: c.FingerprintSHA256,
		Kind:              string(c.Kind),
		Subject:           c.Subject,
		Status:            string(c.Status),
		NotBefore:         c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          c.NotAfter.UTC().Format(time.RFC3339),
		IssuedAt:          c.IssuedAt.UTC().Format(time.RFC3339),
		RevocationReason:  c.RevocationReason,
	}
	if c.RevokedAt != nil {
		s := c.RevokedAt.UTC().Format(time.RFC3339)
		out.RevokedAt = &s
	}
	return out
}
