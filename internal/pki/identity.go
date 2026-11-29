package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

// Gateway 客户端证书身份编码（与 F07/F08 的核验约定，见 docs/specs/F06-pki.md）：
//   - Subject CN = 节点稳定标识（nodes.id，UUID 字符串）；
//   - URI SAN = urn:fornax:node:<UUID>（恰一个）；
//   - CSR 使用同一编码，签发前核验其与登记节点一致。
//
// 核验以 URI SAN 为权威来源，CN 必须与之一致。Controller 服务端证书不使用
// 该编码，而以 DNS SAN 绑定服务端身份（见 IssueServerCertificate）。

const (
	gatewayURIScheme = "urn"
	gatewayURIOpaque = "fornax:node:"
)

// GatewayNodeURI 返回节点稳定标识对应的 URI SAN（urn:fornax:node:<UUID>）。
func GatewayNodeURI(nodeID uuid.UUID) *url.URL {
	return &url.URL{Scheme: gatewayURIScheme, Opaque: gatewayURIOpaque + nodeID.String()}
}

// ParseGatewayIdentity 从证书 URI SAN 提取节点稳定标识：
// 须恰有一个 urn:fornax:node: 前缀的 URI，且 CN 与之一致。
func ParseGatewayIdentity(cert *x509.Certificate) (uuid.UUID, error) {
	var found *url.URL
	for _, u := range cert.URIs {
		if u.Scheme == gatewayURIScheme && strings.HasPrefix(u.Opaque, gatewayURIOpaque) {
			if found != nil {
				return uuid.Nil, fmt.Errorf("%w: 存在多个节点 URI SAN", ErrIdentityMismatch)
			}
			found = u
		}
	}
	if found == nil {
		return uuid.Nil, fmt.Errorf("%w: 缺少节点 URI SAN", ErrIdentityMismatch)
	}
	nodeID, err := uuid.Parse(strings.TrimPrefix(found.Opaque, gatewayURIOpaque))
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: 节点 URI SAN 非法: %v", ErrIdentityMismatch, err)
	}
	if cert.Subject.CommonName != nodeID.String() {
		return uuid.Nil, fmt.Errorf("%w: CN 与 URI SAN 不一致", ErrIdentityMismatch)
	}
	return nodeID, nil
}

// NewGatewayCSR 以节点身份编码生成 CSR（供 Agent/F07/F10 与测试使用）：
// CN + URI SAN 绑定节点稳定标识，签名算法 ECDSAWithSHA256。
// 生产路径使用 ECDSA P-256 密钥；其他算法生成的 CSR 会在 VerifyGatewayCSR 拒绝。
func NewGatewayCSR(nodeID uuid.UUID, key crypto.Signer) (*x509.CertificateRequest, error) {
	if key == nil {
		return nil, fmt.Errorf("pki: CSR 密钥不能为空")
	}
	template := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: nodeID.String()},
		URIs:               []*url.URL{GatewayNodeURI(nodeID)},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, fmt.Errorf("pki: 生成 CSR: %w", err)
	}
	return x509.ParseCertificateRequest(der)
}

// NewGatewayCSRPEM 生成 CSR 并编码为 PEM（注册请求提交格式）。
func NewGatewayCSRPEM(nodeID uuid.UUID, key crypto.Signer) ([]byte, error) {
	csr, err := NewGatewayCSR(nodeID, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}), nil
}

// ParseCSRPEM 解析 PEM 编码的 CSR。
func ParseCSRPEM(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("pki: 非法 CSR PEM")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// VerifyGatewayCSR 核验 CSR（设计 §3.2：签名、算法、身份绑定）：
//  1. CheckSignature 核验自签名（证明持有私钥）；
//  2. 公钥须为 ECDSA P-256，签名算法须为 ECDSAWithSHA256；
//  3. CN 与 URI SAN 须绑定指定节点稳定标识。
//
// CSR SHA-256 摘要与 JWT 的绑定（csr_sha256 声明）由 F07 在请求层核验。
func VerifyGatewayCSR(csr *x509.CertificateRequest, nodeID uuid.UUID) error {
	if csr == nil {
		return fmt.Errorf("%w: CSR 为空", ErrCSRSignature)
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("%w: %v", ErrCSRSignature, err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || csr.PublicKeyAlgorithm != x509.ECDSA || pub.Curve != elliptic.P256() ||
		csr.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return ErrCSRAlgorithm
	}
	if csr.Subject.CommonName != nodeID.String() {
		return fmt.Errorf("%w: CN 不符", ErrCSRIdentity)
	}
	want := GatewayNodeURI(nodeID).String()
	if len(csr.URIs) != 1 || csr.URIs[0].String() != want {
		return fmt.Errorf("%w: URI SAN 不符", ErrCSRIdentity)
	}
	return nil
}
