package pki

import (
	"context"
	"errors"
	"testing"

	"github.com/turingkeystone/fornax/internal/store"
)

// F22 CA 信任根轮换（设计 §3.1/§10.2）：新 CA 生成口径与首装一致，替换后
// Bootstrap 重载收敛到新 CA；旧 CA 登记 superseded 留档，旧信任根签发的
// active 客户端证书撤销、服务端证书 superseded；主密钥版本不变。

func TestRotateCA(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	old := newTestCA(t, st, enc)

	// 旧信任根下的凭据登记：服务端证书 + 两节点客户端证书。
	if _, err := old.IssueServerCertificate(ctx, st, []string{"controller.example.test"}); err != nil {
		t.Fatalf("签发服务端证书: %v", err)
	}
	nodeA, nodeB := mustNode(t, st), mustNode(t, st)
	csrA, err := NewGatewayCSR(nodeA, newGatewayKey(t))
	if err != nil {
		t.Fatalf("生成 CSR: %v", err)
	}
	gwA, err := old.IssueGatewayCertificate(ctx, st, nodeA, csrA)
	if err != nil {
		t.Fatalf("签发客户端证书: %v", err)
	}
	csrB, err := NewGatewayCSR(nodeB, newGatewayKey(t))
	if err != nil {
		t.Fatalf("生成 CSR: %v", err)
	}
	if _, err := old.IssueGatewayCertificate(ctx, st, nodeB, csrB); err != nil {
		t.Fatalf("签发客户端证书: %v", err)
	}

	rotated, err := RotateCA(ctx, st, enc)
	if err != nil {
		t.Fatalf("RotateCA: %v", err)
	}
	if rotated.Record.SerialNumber == old.Record.SerialNumber {
		t.Fatal("新 CA 序列号应与旧 CA 不同")
	}
	if rotated.Record.FingerprintSHA256 == old.Record.FingerprintSHA256 {
		t.Fatal("新 CA 指纹应与旧 CA 不同")
	}
	if !rotated.Certificate.IsCA || !rotated.Certificate.BasicConstraintsValid {
		t.Fatal("新 CA 须含 CA 基本约束")
	}
	if rotated.Certificate.Subject.CommonName != "server-control-ca" {
		t.Fatalf("新 CA CN 不符: %q", rotated.Certificate.Subject.CommonName)
	}
	if err := rotated.Certificate.CheckSignatureFrom(rotated.Certificate); err != nil {
		t.Fatalf("新 CA 应自签: %v", err)
	}

	// Bootstrap 重载收敛到新 CA（材料与登记一致性核验通过）。
	reloaded, err := Bootstrap(ctx, st, enc)
	if err != nil {
		t.Fatalf("轮换后 Bootstrap 重载: %v", err)
	}
	if reloaded.Record.SerialNumber != rotated.Record.SerialNumber {
		t.Fatal("重载应得到新 CA")
	}

	// 旧 CA 登记 superseded 留档；新 CA active。
	oldRec, err := st.CertificateBySerial(ctx, old.Record.SerialNumber)
	if err != nil {
		t.Fatalf("读取旧 CA 登记: %v", err)
	}
	if oldRec.Status != store.CertSuperseded {
		t.Fatalf("旧 CA 登记应为 superseded，得到 %s", oldRec.Status)
	}
	active, err := st.ActiveCertificateByKind(ctx, store.CertificateCA)
	if err != nil || active.SerialNumber != rotated.Record.SerialNumber {
		t.Fatalf("active CA 应为新 CA: %v", err)
	}

	// 旧信任根签发的客户端证书全部撤销（含原因）；服务端证书 superseded。
	gwRec, err := st.CertificateBySerial(ctx, gwA.SerialNumber)
	if err != nil {
		t.Fatalf("读取客户端证书登记: %v", err)
	}
	if gwRec.Status != store.CertRevoked || gwRec.RevokedAt == nil || gwRec.RevocationReason == nil {
		t.Fatalf("旧客户端证书应撤销并留原因: %+v", gwRec)
	}
	if _, err := st.ActiveCertificateByKind(ctx, store.CertificateControllerServer); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("旧服务端证书应 superseded（无 active），得到 %v", err)
	}

	// 主密钥版本不变；新 CA 可继续签发（功能连贯）。
	mat, err := st.LoadCAMaterial(ctx)
	if err != nil {
		t.Fatalf("读取 CA 材料: %v", err)
	}
	if mat.EncryptionKeyVersion != enc.KeyVersion() {
		t.Fatalf("密钥版本不应变化: %q", mat.EncryptionKeyVersion)
	}
	csrA2, err := NewGatewayCSR(nodeA, newGatewayKey(t))
	if err != nil {
		t.Fatalf("生成 CSR: %v", err)
	}
	if _, err := rotated.IssueGatewayCertificate(ctx, st, nodeA, csrA2); err != nil {
		t.Fatalf("新 CA 签发客户端证书: %v", err)
	}
}

func TestRotateCAEmptyStore(t *testing.T) {
	st := newTestStore(t)
	if _, err := RotateCA(context.Background(), st, newEncryptor(t)); err == nil {
		t.Fatal("无既有 CA 材料时轮换应失败（首装走 Bootstrap）")
	}
}

func TestRotateCARecoveryRequired(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	newTestCA(t, st, enc)

	// 篡改密文 → Bootstrap 核验失败 → 轮换拒绝，不在损坏状态上叠加。
	if _, err := st.Pool().Exec(ctx,
		`UPDATE ca_material SET encrypted_private_key = '\x010203'::bytea WHERE id`); err != nil {
		t.Fatalf("篡改材料: %v", err)
	}
	_, err := RotateCA(ctx, st, enc)
	if !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("损坏材料应返回 ErrRecoveryRequired，得到 %v", err)
	}
}

func TestRotateCANilArgs(t *testing.T) {
	if _, err := RotateCA(context.Background(), nil, newEncryptor(t)); err == nil {
		t.Fatal("nil store 应失败")
	}
	st := newTestStore(t)
	if _, err := RotateCA(context.Background(), st, nil); err == nil {
		t.Fatal("nil 加密器应失败")
	}
}
