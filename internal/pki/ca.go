package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// CA 为单层私有 CA（设计 §3.1）：首装生成并持久保存证书与私钥，
// 后续启动加载已登记信任材料并做一致性核验；缺失或不一致进入恢复流程。
type CA struct {
	Certificate    *x509.Certificate
	PrivateKey     *ecdsa.PrivateKey
	CertificatePEM string
	// Record 为 certificates 表中的 CA 登记行。
	Record *store.Certificate
}

// Bootstrap 引导私有 CA：
//   - 首装（ca_material 与 CA 登记均不存在）：生成 ECDSA P-256 自签 CA（10 年），
//     私钥 PKCS#8 序列化后经主密钥加密，与证书 PEM 同事务持久化并登记。
//   - 重载：读取材料 → 解密私钥 → 证书/私钥匹配核验 → 与证书登记一致性核验。
//   - 材料缺失（但已有登记）或不一致：返回 ErrRecoveryRequired，绝不静默重建。
//
// 并发首装由 ca_material 单行主键兜底：冲突方改走加载路径。
func Bootstrap(ctx context.Context, st *store.Store, enc *Encryptor) (*CA, error) {
	if st == nil || enc == nil {
		return nil, fmt.Errorf("pki: Bootstrap 需要 store 与加密器")
	}
	mat, err := st.LoadCAMaterial(ctx)
	if errors.Is(err, store.ErrNotFound) {
		rec, rerr := st.ActiveCertificateByKind(ctx, store.CertificateCA)
		if rerr == nil {
			// 并发首装观察窗口：上面的材料读取可能发生在对方首装事务提交前，
			// 而本次登记读取在提交后（READ COMMITTED 下两条语句各取快照）。
			// 材料与登记同事务落库，登记可见即材料必已提交，重读一次材料
			// 排除误判；仍缺失才是真实的材料丢失，进入恢复流程。
			mat, merr := st.LoadCAMaterial(ctx)
			if merr == nil {
				return loadCAFromMaterial(ctx, st, enc, mat)
			}
			if !errors.Is(merr, store.ErrNotFound) {
				return nil, fmt.Errorf("pki: 读取 CA 材料: %w", merr)
			}
			return nil, fmt.Errorf("%w: CA 证书已登记（serial %s）但材料缺失", ErrRecoveryRequired, rec.SerialNumber)
		}
		if !errors.Is(rerr, store.ErrNotFound) {
			return nil, fmt.Errorf("pki: 查询 CA 登记: %w", rerr)
		}
		ca, gerr := bootstrapNew(ctx, st, enc)
		if errors.Is(gerr, store.ErrCAMaterialExists) {
			return loadCA(ctx, st, enc)
		}
		return ca, gerr
	}
	if err != nil {
		return nil, fmt.Errorf("pki: 读取 CA 材料: %w", err)
	}
	return loadCAFromMaterial(ctx, st, enc, mat)
}

// generateCA 生成新的 P-256 自签 CA（10 年，设计 §3.1 身份编码），
// 返回解析后的证书、PEM 与私钥。首装（bootstrapNew）与信任根轮换
// （RotateCA，F22）共用同一生成口径。
func generateCA() (*x509.Certificate, string, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", nil, fmt.Errorf("pki: 生成 CA 密钥: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "server-control-ca"},
		NotBefore:             now,
		NotAfter:              now.AddDate(CAValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	// SerialNumber 留空：crypto/x509 按 RFC 5280 §4.1.2.2 生成随机正序列号
	//（GOROOT x509.go CreateCertificate 注释）。
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, "", nil, fmt.Errorf("pki: 生成 CA 证书: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", nil, fmt.Errorf("pki: 解析 CA 证书: %w", err)
	}
	return cert, encodeCertPEM(der), key, nil
}

// bootstrapNew 首装生成 CA 并原子持久化（材料 + 证书登记同一事务）。
func bootstrapNew(ctx context.Context, st *store.Store, enc *Encryptor) (*CA, error) {
	cert, certPEM, key, err := generateCA()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("pki: 序列化 CA 私钥: %w", err)
	}
	sealed, err := enc.Seal(keyDER)
	if err != nil {
		return nil, err
	}
	if err := st.SaveCAMaterial(ctx, certPEM, sealed, enc.KeyVersion(), store.InsertCertificateParams{
		Kind:              store.CertificateCA,
		SerialNumber:      cert.SerialNumber.String(),
		FingerprintSHA256: FingerprintSHA256(cert.Raw),
		Subject:           cert.Subject.CommonName,
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		PEM:               certPEM,
	}); err != nil {
		return nil, err
	}
	rec, err := st.CertificateBySerial(ctx, cert.SerialNumber.String())
	if err != nil {
		return nil, fmt.Errorf("pki: 读取 CA 登记: %w", err)
	}
	return &CA{Certificate: cert, PrivateKey: key, CertificatePEM: certPEM, Record: rec}, nil
}

// loadCA 重载路径：读取材料后做一致性核验。
func loadCA(ctx context.Context, st *store.Store, enc *Encryptor) (*CA, error) {
	mat, err := st.LoadCAMaterial(ctx)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: CA 材料缺失", ErrRecoveryRequired)
		}
		return nil, fmt.Errorf("pki: 读取 CA 材料: %w", err)
	}
	return loadCAFromMaterial(ctx, st, enc, mat)
}

func loadCAFromMaterial(ctx context.Context, st *store.Store, enc *Encryptor, mat *store.CAMaterial) (*CA, error) {
	cert, err := parseCertPEM(mat.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("%w: CA 证书 PEM 无法解析: %v", ErrRecoveryRequired, err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return nil, fmt.Errorf("%w: CA 证书缺少 CA 基本约束", ErrRecoveryRequired)
	}
	if mat.EncryptionKeyVersion != enc.KeyVersion() {
		return nil, fmt.Errorf("%w: CA 私钥密钥版本 %q 与当前主密钥版本 %q 不符",
			ErrRecoveryRequired, mat.EncryptionKeyVersion, enc.KeyVersion())
	}
	keyDER, err := enc.Open(mat.EncryptedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: CA 私钥解密失败: %v", ErrRecoveryRequired, err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("%w: CA 私钥无法解析: %v", ErrRecoveryRequired, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: CA 私钥不是 ECDSA 密钥", ErrRecoveryRequired)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, fmt.Errorf("%w: CA 私钥与证书公钥不匹配", ErrRecoveryRequired)
	}

	rec, err := st.ActiveCertificateByKind(ctx, store.CertificateCA)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: CA 证书未登记", ErrRecoveryRequired)
	}
	if err != nil {
		return nil, fmt.Errorf("pki: 查询 CA 登记: %w", err)
	}
	if rec.SerialNumber != cert.SerialNumber.String() ||
		rec.FingerprintSHA256 != FingerprintSHA256(cert.Raw) ||
		rec.PEM != mat.CertificatePEM {
		return nil, fmt.Errorf("%w: CA 材料与证书登记不一致（serial %s）", ErrRecoveryRequired, rec.SerialNumber)
	}
	return &CA{Certificate: cert, PrivateKey: key, CertificatePEM: mat.CertificatePEM, Record: rec}, nil
}

// CertPool 返回只含本 CA 的信任池（单层 CA，无中间证书；供链核验与 TLS 配置）。
func (ca *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate)
	return pool
}

// FingerprintSHA256 返回证书 DER 的 SHA-256 指纹（hex 小写），
// 与 certificates.fingerprint_sha256 登记口径一致。
func FingerprintSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func encodeCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func parseCertPEM(pemText string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("pki: 非法证书 PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
