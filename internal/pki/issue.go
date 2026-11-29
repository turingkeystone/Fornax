package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/store"
)

// ServerCertificate 为签发出的 Controller 服务端证书及其内存私钥。
// 私钥只存在于 Controller 进程内存（不入库）：重启后由启动路径重新签发，
// 旧登记置为 superseded；备份恢复以 CA + 主密钥 + 数据库为基线（§10.2）。
type ServerCertificate struct {
	Certificate *x509.Certificate
	PrivateKey  *ecdsa.PrivateKey
	PEM         string
	Record      *store.Certificate
	TLS         tls.Certificate
}

// IssueServerCertificate 签发 Controller 服务端证书（设计 §3.1）：
// 独立 ECDSA P-256 密钥对、90 天有效期、EKU serverAuth；SAN 来自配置，
// IP 字面量签入 IP SAN（IPAddresses）、域名签入 DNS SAN（DNSNames），
// 客户端按任一通告地址（IP 或域名）接入均可通过服务端证书核验。
// 登记为原子替换：既有 active 服务端证书置 superseded + 新证书登记同一事务。
func (ca *CA) IssueServerCertificate(ctx context.Context, st *store.Store, names []string) (*ServerCertificate, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("pki: 服务端证书 SAN 不能为空")
	}
	var dnsNames []string
	var ipAddresses []net.IP
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, name)
		}
	}
	if len(dnsNames) == 0 && len(ipAddresses) == 0 {
		return nil, fmt.Errorf("pki: 服务端证书 SAN 不能为空")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: 生成服务端密钥: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: names[0]},
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
		NotBefore:   now,
		NotAfter:    now.Add(ServerCertValidity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, &key.PublicKey, ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("pki: 签发服务端证书: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: 解析服务端证书: %w", err)
	}
	rec, err := st.ReplaceControllerServerCertificate(ctx, store.InsertCertificateParams{
		Kind:              store.CertificateControllerServer,
		SerialNumber:      cert.SerialNumber.String(),
		FingerprintSHA256: FingerprintSHA256(der),
		Subject:           cert.Subject.CommonName,
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		PEM:               encodeCertPEM(der),
	})
	if err != nil {
		return nil, err
	}
	return &ServerCertificate{
		Certificate: cert,
		PrivateKey:  key,
		PEM:         encodeCertPEM(der),
		Record:      rec,
		TLS: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        cert,
		},
	}, nil
}

// IssueGatewayCertificate 核验 CSR 并签发 Gateway 客户端证书（设计 §3.1/§3.2）：
// 7 天有效期、EKU clientAuth、CN/URI SAN 绑定 Controller 登记的节点稳定标识。
// 独立事务；F07 需要与 jti 消费同事务时使用 IssueGatewayCertificateTx。
// 正常续期同样经此函数登记新证书：重叠期旧证书保持 active 自然到期（F07 语义）。
func (ca *CA) IssueGatewayCertificate(ctx context.Context, st *store.Store, nodeID uuid.UUID, csr *x509.CertificateRequest) (*store.Certificate, error) {
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("pki: 开启签发事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rec, err := ca.IssueGatewayCertificateTx(ctx, st, tx, nodeID, csr)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pki: 提交签发事务: %w", err)
	}
	return rec, nil
}

// IssueGatewayCertificateTx 在调用方事务内核验 CSR、签发并登记客户端证书。
// 事务回滚则登记不落库（原子性）；供 F07 把 jti 消费与签发登记合并为单事务。
func (ca *CA) IssueGatewayCertificateTx(ctx context.Context, st *store.Store, tx pgx.Tx, nodeID uuid.UUID, csr *x509.CertificateRequest) (*store.Certificate, error) {
	if err := VerifyGatewayCSR(csr, nodeID); err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: nodeID.String()},
		URIs:        []*url.URL{GatewayNodeURI(nodeID)},
		NotBefore:   now,
		NotAfter:    now.Add(GatewayCertValidity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, csr.PublicKey, ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("pki: 签发客户端证书: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("pki: 解析客户端证书: %w", err)
	}
	return st.InsertCertificateTx(ctx, tx, store.InsertCertificateParams{
		Kind:              store.CertificateGatewayClient,
		SerialNumber:      cert.SerialNumber.String(),
		FingerprintSHA256: FingerprintSHA256(der),
		Subject:           cert.Subject.CommonName,
		NodeID:            &nodeID,
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		PEM:               encodeCertPEM(der),
	})
}
