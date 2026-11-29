package enroll

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// Service 实现注册/续期/恢复核验链与管理员节点操作（设计 §3.2）。
// 管理员操作的 platform_admin 授权由 HTTP 层中间件执行（authz.RequirePermission，
// F04）；本层方法接收操作者标识用于批准记录归属。
type Service struct {
	st             *store.Store
	ca             *pki.CA
	creds          *pki.CredentialService
	controllerAddr string
	events         *Notifier
	log            *slog.Logger
	audit          store.AuditRecorder
}

// SetAuditRecorder 注入 F18 审计写入钩子（注册/续期/恢复节点侧事件）；nil 关闭审计。
func (s *Service) SetAuditRecorder(r store.AuditRecorder) { s.audit = r }

func (s *Service) recordAudit(ctx context.Context, ev store.AuditEvent) {
	if s.audit != nil {
		s.audit.RecordAudit(ctx, ev)
	}
}

// NewService 构造注册/续期/恢复服务。controllerAddr 为向 Agent 通告的
// Controller 管理入口地址（配置包内容）；events 为空时新建通知器。
func NewService(st *store.Store, ca *pki.CA, creds *pki.CredentialService, controllerAddr string, events *Notifier) (*Service, error) {
	if st == nil || ca == nil || creds == nil {
		return nil, fmt.Errorf("enroll: Service 需要 store、CA 与凭据服务")
	}
	if controllerAddr == "" {
		return nil, fmt.Errorf("enroll: Controller 通告地址不能为空")
	}
	if events == nil {
		events = NewNotifier()
	}
	return &Service{st: st, ca: ca, creds: creds, controllerAddr: controllerAddr, events: events, log: slog.Default()}, nil
}

// Events 返回状态变化事件通知器（供 F08/F09 订阅关断连接）。
func (s *Service) Events() *Notifier { return s.events }

// ControllerAddr 返回向 Agent 通告的管理入口地址。
func (s *Service) ControllerAddr() string { return s.controllerAddr }

// CACertPEM 返回分发给节点的 CA 公共证书 PEM。
func (s *Service) CACertPEM() string { return s.ca.CertificatePEM }

// Request 为注册/恢复请求（enrollment 入口）。
type Request struct {
	NodeID uuid.UUID
	CSRPEM []byte
	Token  string
}

// Result 为注册/恢复/续期签发结果。
type Result struct {
	ClientCertPEM string
	CACertPEM     string
	Record        *store.Certificate
}

// Register 注册节点客户端凭据（purpose=register）。核验链见 enroll 内部实现。
func (s *Service) Register(ctx context.Context, req Request) (*Result, error) {
	return s.enroll(ctx, req, store.JWTRegister)
}

// Recover 恢复节点客户端凭据（purpose=recover）：证书过期自动恢复无需批准；
// 旧证书仍有效时须管理员批准记录，签发时撤销旧证书（设计 §3.2）。
func (s *Service) Recover(ctx context.Context, req Request) (*Result, error) {
	return s.enroll(ctx, req, store.JWTRecover)
}

// enroll 注册/恢复共用核验链（设计 §3.2，顺序见 docs/specs/F07-enrollment.md）：
//  1. 节点存在且启用；
//  2. 节点 JWT Key 有效（active 且可解密）；
//  3. HS256 核验（purpose、120 秒、签名、声明），令牌 node_id 与请求一致；
//  4. 单事务：jti 原子消费 → CSR 签名/P-256/身份核验 + 摘要绑定 →
//     （恢复）旧证书判定/批准消费/撤销 → 签发登记 → 提交。
//     事务回滚则 jti 消费与登记均不落库（原子性，F06 ConsumeJWTTx 约定）。
func (s *Service) enroll(ctx context.Context, req Request, purpose store.JWTPurpose) (*Result, error) {
	// 1. 节点存在且启用。
	node, err := s.st.NodeByID(ctx, req.NodeID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: 节点 %s", store.ErrNotFound, req.NodeID)
	}
	if err != nil {
		return nil, err
	}
	if node.State != "enabled" {
		return nil, pki.ErrNodeDisabled
	}

	// 2. JWT Key 有效。基础设施故障（DB/上下文）原样返回 → 500 + 日志
	//（规格 §4.1）；仅凭据状态错误（无 active 密钥/版本不符/解密失败/长度非法）
	// 归入 ErrJWTKeyUnavailable → 409。%w 保留内层错误链。
	key, err := s.creds.ActiveNodeJWTKey(ctx, req.NodeID)
	if err != nil {
		if errors.Is(err, pki.ErrInfrastructure) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrJWTKeyUnavailable, err)
	}

	// 3. 令牌核验（HS256、purpose、120 秒；F06）。
	claims, err := pki.VerifyNodeToken(key, req.Token, purpose, time.Time{})
	if err != nil {
		return nil, err
	}
	if claims.NodeID != req.NodeID.String() {
		return nil, ErrTokenNodeMismatch
	}

	// 4. 单事务：消费 → CSR 核验 → （恢复处理）→ 签发登记。
	tx, err := s.st.Pool().Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("enroll: 开启签发事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	first, err := store.ConsumeJWTTx(ctx, tx, claims.ID, req.NodeID, purpose, claims.ExpiresAt.Time)
	if err != nil {
		return nil, err
	}
	if !first {
		return nil, pki.ErrJWTReplayed
	}

	csr, err := pki.ParseCSRPEM(req.CSRPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCSRMalformed, err)
	}
	if err := pki.VerifyGatewayCSR(csr, req.NodeID); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(csr.Raw)
	if claims.CSRSHA256 != hex.EncodeToString(digest[:]) {
		return nil, ErrCSRBinding
	}

	var revokedSerials []string
	if purpose == store.JWTRecover {
		revokedSerials, err = s.recoverOldCerts(ctx, tx, req.NodeID, claims.ID)
		if err != nil {
			return nil, err
		}
	}

	rec, err := s.ca.IssueGatewayCertificateTx(ctx, s.st, tx, req.NodeID, csr)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("enroll: 提交签发事务: %w", err)
	}

	// 提交后广播旧证书撤销事件（F08/F09 关断使用旧证书的连接）。
	for _, serial := range revokedSerials {
		s.events.Notify(Event{Kind: EventCertRevoked, NodeID: req.NodeID, SerialNumber: serial})
	}
	// F18：注册/恢复节点侧运维事件审计（操作者空，凭据核验而非用户授权）。
	action := store.AuditNodeEnroll
	if purpose == store.JWTRecover {
		action = store.AuditNodeRecover
	}
	s.recordAudit(ctx, store.AuditEvent{
		NodeID: &req.NodeID, TargetKind: "node", TargetID: &req.NodeID,
		Action: action, AuthorizationResult: store.AuditAuthNotApplicable,
		Details: enrollAuditDetails(rec.SerialNumber, len(revokedSerials)),
	})
	return &Result{ClientCertPEM: rec.PEM, CACertPEM: s.ca.CertificatePEM, Record: rec}, nil
}

func enrollAuditDetails(serial string, revokedCount int) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"serial_number": serial, "revoked_old_certs": revokedCount})
	return b
}

// recoverOldCerts 恢复时旧证书处理（事务内）：
//   - 存在实际有效期内的 active 旧证书：须消费一条管理员批准（无则 ErrApprovalRequired），
//     并撤销节点全部 active 客户端证书（设计 §3.2：批准恢复撤销旧证书）；
//   - 无有效旧证书（全部过期或无登记）：自动恢复，无需批准、不撤销
//     （过期证书核验按实际有效期拒绝，簿记清理属后续运维功能）。
//
// 返回被撤销的序列号（提交后广播事件用）。
func (s *Service) recoverOldCerts(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID, jti string) ([]string, error) {
	certs, err := store.ActiveGatewayCertificatesTx(ctx, tx, nodeID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	hasValid := false
	for _, c := range certs {
		if !now.Before(c.NotBefore) && now.Before(c.NotAfter) {
			hasValid = true
			break
		}
	}
	if !hasValid {
		return nil, nil
	}
	if _, err := store.ConsumeRecoveryApprovalTx(ctx, tx, nodeID, jti); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrApprovalRequired
		}
		return nil, err
	}
	return store.RevokeNodeCertificatesTx(ctx, tx, nodeID, "节点恢复：撤销旧证书")
}

// Renew 正常续期（管理 mTLS 入口）：当前身份有效性（未撤销、节点启用）由
// 门控中间件每请求复核（Gate.RequireNodeIdentity）；本方法核验新 CSR 并签发登记。
// 重叠期旧证书保持 active 自然到期（设计 §3.2；Agent 侧原子切换在 F10）。
func (s *Service) Renew(ctx context.Context, nodeID uuid.UUID, csrPEM []byte) (*Result, error) {
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCSRMalformed, err)
	}
	if err := pki.VerifyGatewayCSR(csr, nodeID); err != nil {
		return nil, err
	}
	rec, err := s.ca.IssueGatewayCertificate(ctx, s.st, nodeID, csr)
	if err != nil {
		return nil, err
	}
	// F18：证书续期节点侧运维事件审计。
	s.recordAudit(ctx, store.AuditEvent{
		NodeID: &nodeID, TargetKind: "node", TargetID: &nodeID,
		Action: store.AuditNodeRenew, AuthorizationResult: store.AuditAuthNotApplicable,
		Details: enrollAuditDetails(rec.SerialNumber, 0),
	})
	return &Result{ClientCertPEM: rec.PEM, CACertPEM: s.ca.CertificatePEM, Record: rec}, nil
}

// --- 管理员操作（platform_admin 授权在 HTTP 中间件，F04） ---

// CreateNode 登记节点并生成 JWT Key（单事务原子），返回节点记录与明文密钥
// （仅此次返回，供一次性配置包）。名称重复返回 store.ErrResourceConflict。
func (s *Service) CreateNode(ctx context.Context, name string) (*store.NodeDetail, []byte, error) {
	if !validNodeName(name) {
		return nil, nil, fmt.Errorf("%w: 节点名须为 1–128 个可见 ASCII 字符", ErrInvalid)
	}
	tx, err := s.st.Pool().Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("enroll: 开启节点登记事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	node, err := store.InsertNodeTx(ctx, tx, name)
	if err != nil {
		return nil, nil, err
	}
	key, _, err := s.creds.CreateNodeJWTKeyTx(ctx, tx, node.ID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, fmt.Errorf("enroll: 提交节点登记事务: %w", err)
	}
	return node, key, nil
}

// ListNodes 列出全部节点（管理员视图）。
func (s *Service) ListNodes(ctx context.Context) ([]store.NodeDetail, error) {
	return s.st.ListNodes(ctx)
}

// NodeDetail 读取节点管理记录；不存在返回 store.ErrNotFound。
func (s *Service) NodeDetail(ctx context.Context, id uuid.UUID) (*store.NodeDetail, error) {
	return s.st.NodeDetailByID(ctx, id)
}

// SetNodeState 启用/禁用节点。禁用广播 EventNodeDisabled（F08/F09 关断连接）。
func (s *Service) SetNodeState(ctx context.Context, id uuid.UUID, state string) (*store.NodeDetail, error) {
	if state != "enabled" && state != "disabled" {
		return nil, fmt.Errorf("%w: state 须为 enabled/disabled", ErrInvalid)
	}
	node, err := s.st.SetNodeState(ctx, id, state)
	if err != nil {
		return nil, err
	}
	if state == "disabled" {
		s.events.Notify(Event{Kind: EventNodeDisabled, NodeID: id})
	}
	return node, nil
}

// RotateJWTKey 轮换节点 JWT Key：旧 active 置 superseded（F06 语义，核验一律拒绝），
// 返回新明文密钥（仅此次返回）。节点不存在返回 store.ErrNotFound。
func (s *Service) RotateJWTKey(ctx context.Context, nodeID uuid.UUID) ([]byte, *store.NodeJWTKey, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return nil, nil, err
	}
	return s.creds.RotateNodeJWTKey(ctx, nodeID)
}

// NodeCertificates 列出节点证书登记（管理员视图）。节点不存在返回 store.ErrNotFound。
func (s *Service) NodeCertificates(ctx context.Context, nodeID uuid.UUID) ([]*store.Certificate, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return nil, err
	}
	return s.st.CertificatesByNode(ctx, nodeID)
}

// RevokeCertificate 撤销节点某张证书（须归属该节点）。非 active 返回
// store.ErrInvalidTransition；不存在/不归属返回 store.ErrNotFound。
// 撤销广播 EventCertRevoked（F08/F09 关断连接）。
func (s *Service) RevokeCertificate(ctx context.Context, nodeID uuid.UUID, serial, reason string) error {
	rec, err := s.st.CertificateBySerial(ctx, serial)
	if err != nil {
		return err
	}
	if rec.NodeID == nil || *rec.NodeID != nodeID {
		return fmt.Errorf("%w: 证书不属于节点 %s", store.ErrNotFound, nodeID)
	}
	if err := s.st.RevokeCertificate(ctx, serial, reason); err != nil {
		return err
	}
	s.events.Notify(Event{Kind: EventCertRevoked, NodeID: nodeID, SerialNumber: serial})
	return nil
}

// ApproveRecovery 登记一次性恢复批准（旧证书仍有效时的恢复前置，设计 §3.2）。
// 节点不存在返回 store.ErrNotFound；批准由恢复请求在签发事务内消费。
func (s *Service) ApproveRecovery(ctx context.Context, nodeID, adminID uuid.UUID) (*store.RecoveryApproval, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return nil, err
	}
	if adminID == uuid.Nil {
		return nil, fmt.Errorf("%w: 批准操作者标识缺失", ErrInvalid)
	}
	return s.st.CreateRecoveryApproval(ctx, nodeID, adminID)
}

// validNodeName 节点名：1–128 个可见 ASCII 字符（0x21–0x7E，无空白/控制字符）。
// 节点名为显示标识（平台以稳定 UUID 定位，设计 §1），不套用 Incus 命名规则。
func validNodeName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, c := range name {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
