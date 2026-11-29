package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

func TestIssueServerCertificate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	dnsNames := []string{"controller.example.test", "ctrl.internal.example.test"}

	issued, err := ca.IssueServerCertificate(ctx, st, dnsNames)
	if err != nil {
		t.Fatalf("IssueServerCertificate: %v", err)
	}
	cert := issued.Certificate
	if cert.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatal("服务端证书应使用 ECDSA")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatal("服务端证书应使用 P-256")
	}
	if !pub.Equal(&issued.PrivateKey.PublicKey) {
		t.Fatal("证书公钥应与私钥匹配")
	}
	if d := cert.NotAfter.Sub(cert.NotBefore); d != ServerCertValidity {
		t.Fatalf("服务端证书有效期应为 90 天，得到 %v", d)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("EKU 应为 serverAuth，得到 %v", cert.ExtKeyUsage)
	}
	if len(cert.DNSNames) != len(dnsNames) {
		t.Fatalf("DNS SAN 数量不符: %v", cert.DNSNames)
	}
	for i, name := range dnsNames {
		if cert.DNSNames[i] != name {
			t.Fatalf("DNS SAN 不符: %v", cert.DNSNames)
		}
	}
	if err := cert.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf("应由 CA 直签: %v", err)
	}

	// 登记原子性：serial/fingerprint/有效期/PEM 与证书一致。
	rec := issued.Record
	if rec.Kind != store.CertificateControllerServer || rec.Status != store.CertActive {
		t.Fatalf("登记不符: %+v", rec)
	}
	if rec.SerialNumber != cert.SerialNumber.String() ||
		rec.FingerprintSHA256 != FingerprintSHA256(cert.Raw) ||
		rec.PEM != issued.PEM {
		t.Fatal("登记内容与证书不一致")
	}
	if !rec.NotBefore.Equal(cert.NotBefore) || !rec.NotAfter.Equal(cert.NotAfter) {
		t.Fatal("登记有效期与证书不一致")
	}

	// 再次签发：旧 active 置 superseded，新证书 active（原子替换）。
	second, err := ca.IssueServerCertificate(ctx, st, dnsNames)
	if err != nil {
		t.Fatal(err)
	}
	old, err := st.CertificateBySerial(ctx, rec.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != store.CertSuperseded {
		t.Fatalf("旧服务端证书应 superseded，得到 %s", old.Status)
	}
	active, err := st.ActiveCertificateByKind(ctx, store.CertificateControllerServer)
	if err != nil {
		t.Fatal(err)
	}
	if active.SerialNumber != second.Record.SerialNumber {
		t.Fatal("active 应为新签发证书")
	}
}

func TestIssueServerCertificateEmptySAN(t *testing.T) {
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	if _, err := ca.IssueServerCertificate(context.Background(), st, nil); err == nil {
		t.Fatal("空 SAN 应拒绝")
	}
}

// TestIssueServerCertificateIPSAN 钉住 IP 字面量签入 IP SAN（IPAddresses）：
// 客户端按 IP 连接时 x509 按 IP SAN 核验（根因修复：不得误入 DNS SAN）。
func TestIssueServerCertificateIPSAN(t *testing.T) {
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	names := []string{"10.0.0.5", "2001:db8::1"}
	issued, err := ca.IssueServerCertificate(context.Background(), st, names)
	if err != nil {
		t.Fatalf("IssueServerCertificate: %v", err)
	}
	cert := issued.Certificate
	if len(cert.DNSNames) != 0 {
		t.Fatalf("IP 字面量不得进入 DNS SAN: %v", cert.DNSNames)
	}
	if len(cert.IPAddresses) != len(names) {
		t.Fatalf("IP SAN 数量不符: %v", cert.IPAddresses)
	}
	for i, name := range names {
		want := net.ParseIP(name)
		if !cert.IPAddresses[i].Equal(want) {
			t.Fatalf("IP SAN 不符: 期望 %s，得到 %v", name, cert.IPAddresses[i])
		}
		// 客户端按 IP 核验主机名应通过（原有 ServerName 校验行为）。
		if err := cert.VerifyHostname(name); err != nil {
			t.Fatalf("按 IP %s 核验应通过: %v", name, err)
		}
	}
	if cert.Subject.CommonName != names[0] {
		t.Fatalf("CN 应取首个名字: %q", cert.Subject.CommonName)
	}
}

// TestIssueServerCertificateMixedSAN 钉住 IP/域名混合清单分类：
// IP 字面量进 IP SAN、域名进 DNS SAN，各自保序。
func TestIssueServerCertificateMixedSAN(t *testing.T) {
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	names := []string{"controller.example.test", "10.0.0.5", "ctrl.internal.example.test", "2001:db8::1"}
	issued, err := ca.IssueServerCertificate(context.Background(), st, names)
	if err != nil {
		t.Fatalf("IssueServerCertificate: %v", err)
	}
	cert := issued.Certificate
	wantDNS := []string{"controller.example.test", "ctrl.internal.example.test"}
	if len(cert.DNSNames) != len(wantDNS) {
		t.Fatalf("DNS SAN 数量不符: %v", cert.DNSNames)
	}
	for i, name := range wantDNS {
		if cert.DNSNames[i] != name {
			t.Fatalf("DNS SAN 不符: %v", cert.DNSNames)
		}
	}
	wantIPs := []string{"10.0.0.5", "2001:db8::1"}
	if len(cert.IPAddresses) != len(wantIPs) {
		t.Fatalf("IP SAN 数量不符: %v", cert.IPAddresses)
	}
	for i, name := range wantIPs {
		if !cert.IPAddresses[i].Equal(net.ParseIP(name)) {
			t.Fatalf("IP SAN 不符: %v", cert.IPAddresses)
		}
	}
	// 任一通告地址（IP 或域名）接入均可通过原有主机名核验。
	for _, name := range names {
		if err := cert.VerifyHostname(name); err != nil {
			t.Fatalf("按 %s 核验应通过: %v", name, err)
		}
	}
	if cert.Subject.CommonName != names[0] {
		t.Fatalf("CN 应取首个名字: %q", cert.Subject.CommonName)
	}
}

// issueGatewayFixture 生成节点密钥与 CSR 并签发客户端证书。
func issueGatewayFixture(t *testing.T, st *store.Store, ca *CA, nodeID uuid.UUID) (*ecdsa.PrivateKey, *store.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewGatewayCSR(nodeID, key)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ca.IssueGatewayCertificate(context.Background(), st, nodeID, csr)
	if err != nil {
		t.Fatalf("IssueGatewayCertificate: %v", err)
	}
	return key, rec
}

func TestIssueGatewayCertificate(t *testing.T) {
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	key, rec := issueGatewayFixture(t, st, ca, nodeID)

	cert, err := parseCertPEM(rec.PEM)
	if err != nil {
		t.Fatal(err)
	}
	if d := cert.NotAfter.Sub(cert.NotBefore); d != GatewayCertValidity {
		t.Fatalf("客户端证书有效期应为 7 天，得到 %v", d)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("EKU 应为 clientAuth，得到 %v", cert.ExtKeyUsage)
	}
	if cert.Subject.CommonName != nodeID.String() {
		t.Fatalf("CN 应绑定节点标识，得到 %q", cert.Subject.CommonName)
	}
	got, err := ParseGatewayIdentity(cert)
	if err != nil {
		t.Fatalf("ParseGatewayIdentity: %v", err)
	}
	if got != nodeID {
		t.Fatal("URI SAN 应绑定节点标识")
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("证书应绑定 CSR 公钥")
	}
	if err := cert.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf("应由 CA 直签: %v", err)
	}
	if rec.Kind != store.CertificateGatewayClient || rec.NodeID == nil || *rec.NodeID != nodeID {
		t.Fatalf("登记应绑定节点: %+v", rec)
	}
	if rec.SerialNumber != cert.SerialNumber.String() || rec.FingerprintSHA256 != FingerprintSHA256(cert.Raw) {
		t.Fatal("登记内容与证书不一致")
	}
}

func TestVerifyGatewayCSRRejects(t *testing.T) {
	st := newTestStore(t)
	nodeID := mustNode(t, st)
	otherNode := mustNode(t, st)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("坏签名", func(t *testing.T) {
		csr, err := NewGatewayCSR(nodeID, key)
		if err != nil {
			t.Fatal(err)
		}
		// 翻转 DER 末尾签名位（BIT STRING 内容），结构仍可解析。
		corrupted := bytes.Clone(csr.Raw)
		corrupted[len(corrupted)-1] ^= 0xFF
		bad, err := x509.ParseCertificateRequest(corrupted)
		if err != nil {
			t.Fatalf("构造坏签名 CSR: %v", err)
		}
		if err := VerifyGatewayCSR(bad, nodeID); !errors.Is(err, ErrCSRSignature) {
			t.Fatalf("坏签名应拒绝，得到 %v", err)
		}
	})

	t.Run("RSA 算法", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		// RSA 密钥须用 RSA 签名算法构造 CSR（NewGatewayCSR 固定 ECDSAWithSHA256）。
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:            pkix.Name{CommonName: nodeID.String()},
			URIs:               []*url.URL{GatewayNodeURI(nodeID)},
			SignatureAlgorithm: x509.SHA256WithRSA,
		}, rsaKey)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyGatewayCSR(csr, nodeID); !errors.Is(err, ErrCSRAlgorithm) {
			t.Fatalf("RSA CSR 应拒绝，得到 %v", err)
		}
	})

	t.Run("P-384 曲线", func(t *testing.T) {
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := NewGatewayCSR(nodeID, p384)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyGatewayCSR(csr, nodeID); !errors.Is(err, ErrCSRAlgorithm) {
			t.Fatalf("P-384 CSR 应拒绝，得到 %v", err)
		}
	})

	t.Run("身份不符", func(t *testing.T) {
		csr, err := NewGatewayCSR(otherNode, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyGatewayCSR(csr, nodeID); !errors.Is(err, ErrCSRIdentity) {
			t.Fatalf("身份不符应拒绝，得到 %v", err)
		}
	})

	t.Run("缺少 URI SAN", func(t *testing.T) {
		csr, err := NewGatewayCSR(nodeID, key)
		if err != nil {
			t.Fatal(err)
		}
		csr.URIs = nil
		if err := VerifyGatewayCSR(csr, nodeID); !errors.Is(err, ErrCSRIdentity) {
			t.Fatalf("缺少 URI SAN 应拒绝，得到 %v", err)
		}
	})
}

func TestIssueGatewayRejectsBadCSRNoRegistration(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	otherNode := mustNode(t, st)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewGatewayCSR(otherNode, key)
	if err != nil {
		t.Fatal(err)
	}
	before := countRows(t, st, "certificates")
	if _, err := ca.IssueGatewayCertificate(ctx, st, nodeID, csr); !errors.Is(err, ErrCSRIdentity) {
		t.Fatalf("身份不符应拒绝，得到 %v", err)
	}
	if after := countRows(t, st, "certificates"); after != before {
		t.Fatal("拒绝签发不应留下登记（原子性）")
	}
}

func TestIssueGatewayTxRollbackAtomic(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewGatewayCSR(nodeID, key)
	if err != nil {
		t.Fatal(err)
	}

	// 同一事务：jti 消费 + 签发登记，随后回滚 → 两者均不落库。
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.ConsumeJWTTx(ctx, tx, uuid.NewString(), nodeID, store.JWTRegister, time.Now().Add(TokenTTL))
	if err != nil || !first {
		t.Fatalf("ConsumeJWTTx: %v %v", first, err)
	}
	if _, err := ca.IssueGatewayCertificateTx(ctx, st, tx, nodeID, csr); err != nil {
		t.Fatalf("IssueGatewayCertificateTx: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, st, "jwt_consumptions"); n != 0 {
		t.Fatal("回滚后 jti 消费不应落库")
	}
	if n := countRows(t, st, "certificates"); n != 1 { // 仅 CA 登记
		t.Fatalf("回滚后不应留下客户端证书登记，得到 %d", n)
	}
}

func TestCSRPPEMRoundtrip(t *testing.T) {
	nodeID := uuid.New()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := NewGatewayCSRPEM(nodeID, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSRPEM(pemBytes)
	if err != nil {
		t.Fatalf("ParseCSRPEM: %v", err)
	}
	if err := VerifyGatewayCSR(csr, nodeID); err != nil {
		t.Fatalf("PEM 往返后核验: %v", err)
	}
	if _, err := ParseCSRPEM([]byte("not-pem")); err == nil {
		t.Fatal("非法 PEM 应拒绝")
	}
}
