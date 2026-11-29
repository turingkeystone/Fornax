package store

import (
	"context"
	"errors"
	"testing"
)

// TestSaveCAMaterialCertConflictRollback 首装原子性（F06 规格 §6/§10）：
// 材料写入后证书登记冲突（serial 已被占用）→ 事务中途失败整体回滚，
// 材料不得落库，避免"有材料无登记"的半提交状态。
func TestSaveCAMaterialCertConflictRollback(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	// 预登记一张同 serial 的 CA 证书（指纹不同，隔离出 serial 冲突）。
	if _, err := st.InsertCertificate(ctx, rotateTestCertParams(CertificateCA, "700", nil)); err != nil {
		t.Fatalf("预登记冲突证书: %v", err)
	}
	p := rotateTestCertParams(CertificateCA, "700", nil)
	p.FingerprintSHA256 = "fp-other"
	if err := st.SaveCAMaterial(ctx, "ca-pem", []byte("sealed"), "1", p); err == nil {
		t.Fatal("证书登记 serial 冲突应失败")
	}
	// 材料 INSERT 先于证书登记执行，回滚后必须不存在。
	if _, err := st.LoadCAMaterial(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("回滚后材料不得落库，得到 %v", err)
	}
	var n int
	if err := st.Pool().QueryRow(ctx, "SELECT count(*) FROM certificates").Scan(&n); err != nil {
		t.Fatalf("统计证书登记: %v", err)
	}
	if n != 1 {
		t.Fatalf("登记应只保留预登记行，得到 %d", n)
	}
}
