package pki

import (
	"context"
	"crypto/x509"
	"fmt"

	"github.com/turingkeystone/fornax/internal/store"
)

// CA 信任根轮换（设计 §3.1「由管理员安排信任根轮换」/§10.2，任务 F22）。
//
// 语义：生成新 P-256 自签 CA（10 年，与首装同一身份编码），经主密钥加密后
// 原子替换 ca_material 与 CA 登记（store.ReplaceCAMaterial 单事务）；旧 CA
// 登记置 superseded 留档，全部 active Gateway 客户端证书撤销（旧信任根签发
// 的证书链不再被 Controller 信任，节点须重新注册/恢复取得新证书），Controller
// 服务端证书置 superseded（下次启动重新签发，F06 §4）。
//
// 前置：既有 CA 必须可加载（Bootstrap 全部一致性核验通过）——材料缺失/不一致
// 时返回 ErrRecoveryRequired，先走备份恢复（docs/deployment/ca-rotation.md），
// 不在损坏状态上叠加轮换。主密钥不变（密文密钥版本不变）；主密钥轮换属另一
// 操作（须全量重加密，见 F22 规格缺口说明）。
//
// 本函数只替换信任根与登记，不重启监听、不分发新 CA 公共证书：运行中的
// Controller 须重启后加载新 CA（runbook 步骤），节点带外更新 ca.crt 并重新
// 注册（Agent 不会自动更新本地 CA，F07/F10 口径）。
func RotateCA(ctx context.Context, st *store.Store, enc *Encryptor) (*CA, error) {
	if st == nil || enc == nil {
		return nil, fmt.Errorf("pki: RotateCA 需要 store 与加密器")
	}
	if _, err := st.LoadCAMaterial(ctx); err != nil {
		return nil, fmt.Errorf("pki: 轮换须有既有 CA 材料（首装走 Bootstrap）: %w", err)
	}
	if _, err := Bootstrap(ctx, st, enc); err != nil {
		return nil, fmt.Errorf("pki: 轮换前既有 CA 须可加载: %w", err)
	}
	cert, certPEM, key, err := generateCA()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("pki: 序列化新 CA 私钥: %w", err)
	}
	sealed, err := enc.Seal(keyDER)
	if err != nil {
		return nil, err
	}
	rec, err := st.ReplaceCAMaterial(ctx, certPEM, sealed, enc.KeyVersion(), store.InsertCertificateParams{
		Kind:              store.CertificateCA,
		SerialNumber:      cert.SerialNumber.String(),
		FingerprintSHA256: FingerprintSHA256(cert.Raw),
		Subject:           cert.Subject.CommonName,
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		PEM:               certPEM,
	}, "CA 信任根轮换：旧信任根签发的客户端证书撤销")
	if err != nil {
		return nil, fmt.Errorf("pki: 替换 CA 信任根: %w", err)
	}
	return &CA{Certificate: cert, PrivateKey: key, CertificatePEM: certPEM, Record: rec}, nil
}
