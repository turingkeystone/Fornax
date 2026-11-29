package enroll

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// Gate 为管理 mTLS 入口的连接门控（设计 §3.2：建立及维持管理连接时核验
// 证书链、用途、有效期、节点登记和撤销状态）。
//
// TLS 配置口径（GOROOT go1.27.4 核对，见 docs/specs/F07-enrollment.md）：
//   - ClientAuth=RequireAnyClientCert：要求客户端证书，但标准库不做内置链核验
//     （common.go:363；handshake_server.go:970 仅 >=VerifyClientCertIfGiven 才核验），
//     链/用途/有效期/登记/撤销/禁用全部由 VerifyPeerCertificate 门控核验；
//   - ClientCAs=CA 信任池：向客户端通告可接受 CA，并供门控链核验；
//   - SessionTicketsDisabled=true：VerifyPeerCertificate 不在恢复连接上调用
//     （common.go:675 WARNING），禁用会话票证确保每次握手都执行门控；
//   - 每请求经 RequireNodeIdentity 复核当前身份（握手后状态可能变化：
//     撤销/禁用/过期），并注入节点标识上下文。
type Gate struct {
	ca     *pki.CA
	st     *store.Store
	events *Notifier
	log    *slog.Logger
}

// NewGate 构造连接门控。events 为空时新建通知器。
func NewGate(ca *pki.CA, st *store.Store, events *Notifier) (*Gate, error) {
	if ca == nil || st == nil {
		return nil, fmt.Errorf("enroll: Gate 需要 CA 与 store")
	}
	if events == nil {
		events = NewNotifier()
	}
	return &Gate{ca: ca, st: st, events: events, log: slog.Default()}, nil
}

// gateCheckTimeout 限制单次门控核验的数据库读取耗时。
const gateCheckTimeout = 5 * time.Second

// TLSConfig 返回管理 mTLS 入口的 TLS 配置（服务端证书经 serverCerts 热续期）。
func (g *Gate) TLSConfig(serverCerts *pki.ServerCertManager) *tls.Config {
	cfg := serverCerts.TLSConfig()
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.ClientCAs = g.ca.CertPool()
	cfg.VerifyPeerCertificate = g.verifyPeerCertificate
	cfg.SessionTicketsDisabled = true
	return cfg
}

// verifyPeerCertificate 握手门控：解析客户端叶子证书并执行完整核验。
// RequireAnyClientCert 下 verifiedChains 恒为 nil（标准库不做内置核验），
// 链核验由 CheckConnection 内的 x509.Verify 完成。
func (g *Gate) verifyPeerCertificate(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		g.log.Warn("握手门控缺少客户端证书")
		return errors.New("enroll: 缺少客户端证书")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		g.log.Warn("握手门控客户端证书无法解析", "error", err)
		return fmt.Errorf("enroll: 客户端证书无法解析: %w", err)
	}
	_, err = g.CheckConnection(context.Background(), leaf, time.Now())
	return err
}

// CheckConnection 核验管理连接身份（建立与维持）：节点身份编码 + 链 + 用途 +
// 有效期 + 登记 + 撤销 + 节点启用（pki.VerifyGatewayCertificate，F06）。
// 失败属状态变化（禁用/撤销/过期）时广播事件钩子（F08/F09 关断连接）。
// now 参数便于测试注入；运行期传 time.Now()。
func (g *Gate) CheckConnection(ctx context.Context, leaf *x509.Certificate, now time.Time) (store.Node, error) {
	ctx, cancel := context.WithTimeout(ctx, gateCheckTimeout)
	defer cancel()
	node, err := g.ca.VerifyGatewayCertificate(ctx, g.st, leaf, now)
	if err != nil {
		// 基础设施故障与证书状态错误分别记日志（握手/每请求/维持判定共用
		// 本函数，统一在此记录；内部细节仅入日志，响应固定文案）。
		if errors.Is(err, pki.ErrInfrastructure) {
			g.log.ErrorContext(ctx, "门控核验基础设施故障", "error", err)
		} else {
			g.log.WarnContext(ctx, "管理连接核验失败", "error", err)
		}
		g.notifyStateError(leaf, err)
		return store.Node{}, err
	}
	return node, nil
}

// notifyStateError 把可归类的状态变化错误广播为事件（节点身份可解析时）。
func (g *Gate) notifyStateError(leaf *x509.Certificate, err error) {
	kind, ok := ClassifyStateError(err)
	if !ok {
		return
	}
	nodeID, idErr := pki.ParseGatewayIdentity(leaf)
	if idErr != nil {
		return
	}
	g.events.Notify(Event{Kind: kind, NodeID: nodeID, SerialNumber: leaf.SerialNumber.String()})
}

type nodeIDKey struct{}

// NodeIDFromContext 取出门控注入的节点稳定标识；未注入时 ok=false。
func NodeIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(nodeIDKey{}).(uuid.UUID)
	return id, ok
}

// RequireNodeIdentity 是管理入口每请求身份复核中间件：从 r.TLS 取客户端叶子
// 证书，复核当前状态（未撤销、节点启用、有效期），注入节点标识上下文。
// 握手门控已核验建立时状态；本中间件覆盖握手后的状态变化（含会话复用连接）。
func (g *Gate) RequireNodeIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			auth.WriteError(w, http.StatusUnauthorized, "client_cert_required", "管理入口要求客户端证书")
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		node, err := g.CheckConnection(r.Context(), leaf, time.Now())
		if err != nil {
			status, code := gateErrorResponse(err)
			msg := "管理身份核验失败"
			if status == http.StatusInternalServerError {
				msg = "内部错误"
			}
			auth.WriteError(w, status, code, msg)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), nodeIDKey{}, node.ID)))
	})
}

// gateErrorResponse 把门控核验错误映射为 HTTP 状态与错误码
// （规格见 docs/specs/F07-enrollment.md）。基础设施错误（DB/上下文故障，
// pki.ErrInfrastructure 标记）映射 500 internal_error，与 §4.1 口径对齐；
// 其余链/核验失败保持 401 cert_invalid（§4.2）。
func gateErrorResponse(err error) (int, string) {
	switch {
	case errors.Is(err, pki.ErrInfrastructure):
		return http.StatusInternalServerError, "internal_error"
	case errors.Is(err, pki.ErrNodeDisabled):
		return http.StatusForbidden, "node_disabled"
	case errors.Is(err, pki.ErrCertRevoked):
		return http.StatusUnauthorized, "cert_revoked"
	case errors.Is(err, pki.ErrCertNotRegistered):
		return http.StatusUnauthorized, "cert_not_registered"
	case errors.Is(err, pki.ErrCertInactive):
		return http.StatusUnauthorized, "cert_inactive"
	case errors.Is(err, pki.ErrIdentityMismatch):
		return http.StatusUnauthorized, "identity_mismatch"
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return http.StatusUnauthorized, "cert_expired"
	}
	return http.StatusUnauthorized, "cert_invalid"
}
