package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// F22 CA 信任根替换（ReplaceCAMaterial）：单事务原子性、单行约束保持、
// 旧 CA superseded 留档、旧信任根客户端证书撤销、服务端证书 superseded。

// mustRotateTestNode 创建启用节点（gateway_client 登记须 node_id，
// ck_certificates_gateway_node）。
func mustRotateTestNode(t *testing.T, st *Store) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := st.Pool().Exec(context.Background(),
		`INSERT INTO nodes (id, name, state) VALUES ($1, $2, 'enabled')`,
		id, "node-"+uuid.NewString()[:8]); err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	return id
}

func rotateTestCertParams(kind CertificateKind, serial string, nodeID *uuid.UUID) InsertCertificateParams {
	now := time.Now()
	return InsertCertificateParams{
		Kind:              kind,
		SerialNumber:      serial,
		FingerprintSHA256: "fp-" + serial,
		Subject:           "test-" + serial,
		NodeID:            nodeID,
		NotBefore:         now,
		NotAfter:          now.AddDate(1, 0, 0),
		PEM:               "pem-" + serial,
	}
}

func TestReplaceCAMaterial(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	if err := st.SaveCAMaterial(ctx, "old-ca-pem", []byte("old-sealed"), "1",
		rotateTestCertParams(CertificateCA, "100", nil)); err != nil {
		t.Fatalf("首装: %v", err)
	}
	if _, err := st.InsertCertificate(ctx, rotateTestCertParams(CertificateControllerServer, "200", nil)); err != nil {
		t.Fatalf("登记服务端证书: %v", err)
	}
	nodeID := mustRotateTestNode(t, st)
	if _, err := st.InsertCertificate(ctx, rotateTestCertParams(CertificateGatewayClient, "300", &nodeID)); err != nil {
		t.Fatalf("登记客户端证书: %v", err)
	}

	rec, err := st.ReplaceCAMaterial(ctx, "new-ca-pem", []byte("new-sealed"), "1",
		rotateTestCertParams(CertificateCA, "101", nil), "信任根轮换测试")
	if err != nil {
		t.Fatalf("ReplaceCAMaterial: %v", err)
	}
	if rec.SerialNumber != "101" || rec.Status != CertActive {
		t.Fatalf("新 CA 登记不符: %+v", rec)
	}

	mat, err := st.LoadCAMaterial(ctx)
	if err != nil {
		t.Fatalf("读取材料: %v", err)
	}
	if mat.CertificatePEM != "new-ca-pem" || string(mat.EncryptedPrivateKey) != "new-sealed" {
		t.Fatal("材料应更新为新值")
	}
	// updated_at 显式置 now()（表无触发器），不早于 created_at。
	if mat.UpdatedAt.Before(mat.CreatedAt) {
		t.Fatal("updated_at 不应早于 created_at")
	}
	var n int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM ca_material`).Scan(&n); err != nil {
		t.Fatalf("统计 ca_material: %v", err)
	}
	if n != 1 {
		t.Fatalf("ca_material 应保持单行，得到 %d", n)
	}

	oldCA, err := st.CertificateBySerial(ctx, "100")
	if err != nil || oldCA.Status != CertSuperseded {
		t.Fatalf("旧 CA 应 superseded: %v %+v", err, oldCA)
	}
	srv, err := st.CertificateBySerial(ctx, "200")
	if err != nil || srv.Status != CertSuperseded {
		t.Fatalf("旧服务端证书应 superseded: %v %+v", err, srv)
	}
	gw, err := st.CertificateBySerial(ctx, "300")
	if err != nil || gw.Status != CertRevoked || gw.RevokedAt == nil ||
		gw.RevocationReason == nil || *gw.RevocationReason != "信任根轮换测试" {
		t.Fatalf("旧客户端证书应撤销并留原因: %v %+v", err, gw)
	}
}

func TestReplaceCAMaterialNotFound(t *testing.T) {
	st := newTestStore(t)
	_, err := st.ReplaceCAMaterial(context.Background(), "pem", []byte("sealed"), "1",
		rotateTestCertParams(CertificateCA, "1", nil), "r")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("无材料应返回 ErrNotFound，得到 %v", err)
	}
}

func TestReplaceCAMaterialWrongKind(t *testing.T) {
	st := newTestStore(t)
	_, err := st.ReplaceCAMaterial(context.Background(), "pem", []byte("sealed"), "1",
		rotateTestCertParams(CertificateControllerServer, "1", nil), "r")
	if err == nil {
		t.Fatal("非 ca 类别应拒绝")
	}
}

func TestReplaceCAMaterialAtomicRollback(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if err := st.SaveCAMaterial(ctx, "old-ca-pem", []byte("old-sealed"), "1",
		rotateTestCertParams(CertificateCA, "100", nil)); err != nil {
		t.Fatalf("首装: %v", err)
	}
	nodeID := mustRotateTestNode(t, st)
	if _, err := st.InsertCertificate(ctx, rotateTestCertParams(CertificateGatewayClient, "300", &nodeID)); err != nil {
		t.Fatalf("登记客户端证书: %v", err)
	}
	// 新 CA serial 与既有登记冲突 → 事务中途失败 → 整体回滚。
	if _, err := st.InsertCertificate(ctx, rotateTestCertParams(CertificateCA, "999", nil)); err != nil {
		t.Fatalf("登记冲突证书: %v", err)
	}
	_, err := st.ReplaceCAMaterial(ctx, "new-ca-pem", []byte("new-sealed"), "1",
		rotateTestCertParams(CertificateCA, "999", nil), "r")
	if err == nil {
		t.Fatal("serial 冲突应失败")
	}
	mat, err := st.LoadCAMaterial(ctx)
	if err != nil || mat.CertificatePEM != "old-ca-pem" {
		t.Fatalf("回滚后材料应保持旧值: %v %+v", err, mat)
	}
	oldCA, err := st.CertificateBySerial(ctx, "100")
	if err != nil || oldCA.Status != CertActive {
		t.Fatalf("回滚后旧 CA 应保持 active: %v %+v", err, oldCA)
	}
	gw, err := st.CertificateBySerial(ctx, "300")
	if err != nil || gw.Status != CertActive {
		t.Fatalf("回滚后客户端证书应保持 active: %v %+v", err, gw)
	}
}

func TestReplaceCAMaterialEmptyReason(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if err := st.SaveCAMaterial(ctx, "old", []byte("s"), "1",
		rotateTestCertParams(CertificateCA, "100", nil)); err != nil {
		t.Fatalf("首装: %v", err)
	}
	nodeID := mustRotateTestNode(t, st)
	if _, err := st.InsertCertificate(ctx, rotateTestCertParams(CertificateGatewayClient, "300", &nodeID)); err != nil {
		t.Fatalf("登记客户端证书: %v", err)
	}
	if _, err := st.ReplaceCAMaterial(ctx, "new", []byte("s2"), "1",
		rotateTestCertParams(CertificateCA, "101", nil), ""); err != nil {
		t.Fatalf("ReplaceCAMaterial: %v", err)
	}
	gw, err := st.CertificateBySerial(ctx, "300")
	if err != nil || gw.Status != CertRevoked || gw.RevocationReason != nil {
		t.Fatalf("空原因应置 NULL: %v %+v", err, gw)
	}
}
