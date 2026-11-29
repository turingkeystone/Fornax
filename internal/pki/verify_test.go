package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// gatewayLeaf 签发客户端证书并解析出 x509 叶子证书。
func gatewayLeaf(t *testing.T, st *store.Store, ca *CA, nodeID uuid.UUID) *x509.Certificate {
	t.Helper()
	_, rec := issueGatewayFixture(t, st, ca, nodeID)
	leaf, err := parseCertPEM(rec.PEM)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestVerifyGatewayCertificateOK(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	leaf := gatewayLeaf(t, st, ca, nodeID)

	node, err := ca.VerifyGatewayCertificate(ctx, st, leaf, time.Now())
	if err != nil {
		t.Fatalf("VerifyGatewayCertificate: %v", err)
	}
	if node.ID != nodeID || node.State != "enabled" {
		t.Fatalf("应返回登记节点: %+v", node)
	}
}

func TestVerifyGatewayCertificateRevoked(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	leaf := gatewayLeaf(t, st, ca, nodeID)

	if err := st.RevokeCertificate(ctx, leaf.SerialNumber.String(), "管理员撤销"); err != nil {
		t.Fatal(err)
	}
	_, err := ca.VerifyGatewayCertificate(ctx, st, leaf, time.Now())
	if !errors.Is(err, ErrCertRevoked) {
		t.Fatalf("撤销后应拒绝，得到 %v", err)
	}
	// 重复撤销：非 active 拒绝。
	if err := st.RevokeCertificate(ctx, leaf.SerialNumber.String(), "again"); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("重复撤销应拒绝，得到 %v", err)
	}
	// 不存在的序列号。
	if err := st.RevokeCertificate(ctx, "123456789", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未知序列号应 ErrNotFound，得到 %v", err)
	}
}

func TestVerifyGatewayCertificateExpired(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	leaf := gatewayLeaf(t, st, ca, nodeID)

	_, err := ca.VerifyGatewayCertificate(ctx, st, leaf, leaf.NotAfter.Add(time.Second))
	if err == nil {
		t.Fatal("过期证书应拒绝")
	}
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
		t.Fatalf("应为过期错误，得到 %v", err)
	}
	// 尚未生效同样拒绝。
	if _, err := ca.VerifyGatewayCertificate(ctx, st, leaf, leaf.NotBefore.Add(-time.Hour)); err == nil {
		t.Fatal("未生效证书应拒绝")
	}
}

func TestVerifyGatewayCertificatePurposeMismatch(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	gateway := gatewayLeaf(t, st, ca, nodeID)
	server, err := ca.IssueServerCertificate(ctx, st, []string{"controller.example.test"})
	if err != nil {
		t.Fatal(err)
	}

	// 客户端证书用于服务端核验（EKU serverAuth）→ 拒绝。
	if err := ca.VerifyServerCertificate(ctx, st, gateway, "controller.example.test", time.Now()); err == nil {
		t.Fatal("clientAuth 证书不得用于服务端用途")
	}
	// 服务端证书用于客户端核验 → 身份编码不符拒绝。
	if _, err := ca.VerifyGatewayCertificate(ctx, st, server.Certificate, time.Now()); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("服务端证书不得用于客户端用途，得到 %v", err)
	}
}

func TestVerifyGatewayCertificateUnregistered(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)

	// 由同一 CA 签名但未登记的证书 → 拒绝。
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: nodeID.String()},
		URIs:        []*url.URL{GatewayNodeURI(nodeID)},
		NotBefore:   now,
		NotAfter:    now.Add(GatewayCertValidity),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, &key.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.VerifyGatewayCertificate(ctx, st, leaf, now); !errors.Is(err, ErrCertNotRegistered) {
		t.Fatalf("未登记证书应拒绝，得到 %v", err)
	}
}

func TestVerifyGatewayCertificateNodeState(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	leaf := gatewayLeaf(t, st, ca, nodeID)

	// 节点禁用 → 拒绝。
	setNodeState(t, st, nodeID, "disabled")
	if _, err := ca.VerifyGatewayCertificate(ctx, st, leaf, time.Now()); !errors.Is(err, ErrNodeDisabled) {
		t.Fatalf("禁用节点应拒绝，得到 %v", err)
	}
	setNodeState(t, st, nodeID, "enabled")

	// 节点登记删除受证书登记约束保护：gateway_client 登记要求 node_id 非空
	//（ck_certificates_gateway_node），FK SET NULL 与 CHECK 冲突 → 删除被拒绝。
	// 因此已登记客户端证书的节点不会被静默移除；节点缺失分支为纵深防御。
	if _, err := st.Pool().Exec(ctx, "DELETE FROM nodes WHERE id = $1", nodeID); err == nil {
		t.Fatal("持有客户端证书登记的节点删除应被约束拒绝")
	}
}

func TestVerifyGatewayCertificateSuperseded(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	leaf := gatewayLeaf(t, st, ca, nodeID)

	if _, err := st.Pool().Exec(ctx,
		"UPDATE certificates SET status = 'superseded' WHERE serial_number = $1",
		leaf.SerialNumber.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.VerifyGatewayCertificate(ctx, st, leaf, time.Now()); !errors.Is(err, ErrCertInactive) {
		t.Fatalf("superseded 登记应拒绝，得到 %v", err)
	}
}

func TestParseGatewayIdentityRejects(t *testing.T) {
	nodeID := uuid.New()
	base := &x509.Certificate{
		Subject: pkix.Name{CommonName: nodeID.String()},
		URIs:    []*url.URL{GatewayNodeURI(nodeID)},
	}
	if _, err := ParseGatewayIdentity(base); err != nil {
		t.Fatalf("合法身份应通过: %v", err)
	}
	noURI := &x509.Certificate{Subject: base.Subject}
	if _, err := ParseGatewayIdentity(noURI); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("缺少 URI 应拒绝，得到 %v", err)
	}
	dup := &x509.Certificate{Subject: base.Subject, URIs: []*url.URL{GatewayNodeURI(nodeID), GatewayNodeURI(nodeID)}}
	if _, err := ParseGatewayIdentity(dup); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("重复 URI 应拒绝，得到 %v", err)
	}
	badCN := &x509.Certificate{Subject: pkix.Name{CommonName: uuid.NewString()}, URIs: base.URIs}
	if _, err := ParseGatewayIdentity(badCN); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("CN 不一致应拒绝，得到 %v", err)
	}
}
