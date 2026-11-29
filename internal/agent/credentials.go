package agent

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// CredentialStore 为节点客户端凭据（证书 + 私钥）的持久化接口。
// 私钥文件权限 0600（设计 §3.2：Agent 持久化客户端证书与本地私钥）。
// Swap 原子切换凭据（续期，设计 §3.2），失败保留旧凭据（回滚）。
type CredentialStore interface {
	// Load 读取客户端凭据。两文件皆缺失（无凭据）返回 (nil, nil)；
	// 损坏或部分缺失（凭据丢失）返回错误。
	Load() (*tls.Certificate, error)
	// Swap 原子持久化新凭据（证书 PEM + 私钥 PEM）。失败保留旧凭据。
	Swap(certPEM, keyPEM []byte) error
}

// fileCredentialStore 为文件系统凭据库：client.crt（证书）+ client.key
// （私钥，0600）。写入经临时文件 + rename 原子替换；Swap 失败回滚旧凭据。
type fileCredentialStore struct {
	dir string
	// writeAtomic 为原子写入实现（测试注入失败路径；缺省 writeFileAtomic）。
	writeAtomic func(path string, data []byte, perm os.FileMode) error
}

// write 经原子写入实现落盘（测试可注入）。
func (c *fileCredentialStore) write(path string, data []byte, perm os.FileMode) error {
	if c.writeAtomic != nil {
		return c.writeAtomic(path, data, perm)
	}
	return writeFileAtomic(path, data, perm)
}

func newFileCredentialStore(dir string) *fileCredentialStore {
	return &fileCredentialStore{dir: dir}
}

func (c *fileCredentialStore) certPath() string { return filepath.Join(c.dir, "client.crt") }
func (c *fileCredentialStore) keyPath() string  { return filepath.Join(c.dir, "client.key") }

// Load 读取证书与私钥并核验匹配。两文件皆缺失视为无凭据 (nil, nil)（注册）；
// 恰一缺失属凭据丢失，返回错误驱动恢复（设计 §3.2：旧证书仍有效时恢复须
// 管理员批准并撤销旧证书，不得按首次注册绕过门控，复查 B1）。
func (c *fileCredentialStore) Load() (*tls.Certificate, error) {
	certPEM, certErr := os.ReadFile(c.certPath())
	keyPEM, keyErr := os.ReadFile(c.keyPath())
	certMissing := os.IsNotExist(certErr)
	keyMissing := os.IsNotExist(keyErr)
	if certMissing && keyMissing {
		return nil, nil
	}
	if certMissing || keyMissing {
		return nil, fmt.Errorf("agent: 客户端凭据部分缺失（证书存在=%v 私钥存在=%v），按凭据丢失处理", !certMissing, !keyMissing)
	}
	if certErr != nil {
		return nil, fmt.Errorf("agent: 读取客户端证书: %w", certErr)
	}
	if keyErr != nil {
		return nil, fmt.Errorf("agent: 读取客户端私钥: %w", keyErr)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("agent: 解析客户端凭据: %w", err)
	}
	if err := verifyKeyPairMatch(&cert); err != nil {
		return nil, err
	}
	return &cert, nil
}

// Swap 原子切换凭据：先核验新证书/私钥匹配，再写私钥（0600）与证书；
// 任一步失败回滚到旧凭据（续期原子切换，切换失败保留旧凭据）。
func (c *fileCredentialStore) Swap(certPEM, keyPEM []byte) error {
	newCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("agent: 新凭据非法: %w", err)
	}
	if err := verifyKeyPairMatch(&newCert); err != nil {
		return err
	}
	oldCert, oldKey, hadOld, err := c.readRaw()
	if err != nil {
		return err
	}
	// 先写私钥（0600），再写证书；证书写入失败则回滚私钥。
	if err := c.write(c.keyPath(), keyPEM, 0o600); err != nil {
		return fmt.Errorf("agent: 写入客户端私钥: %w", err)
	}
	if err := c.write(c.certPath(), certPEM, 0o644); err != nil {
		// 回滚只恢复实际存在过的文件（复查 M3）：原缺失的文件不得以空数据
		// 写出（把「缺失」改写成「损坏」）；本次新写而原不存在的私钥移除。
		// 回滚自身失败记入返回错误（不得静默留下失配对）。
		var rollbackErr error
		if hadOld {
			if oldKey != nil {
				if rerr := c.write(c.keyPath(), oldKey, 0o600); rerr != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("回滚私钥: %w", rerr))
				}
			} else if rerr := os.Remove(c.keyPath()); rerr != nil && !os.IsNotExist(rerr) {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("移除新写私钥: %w", rerr))
			}
			if oldCert != nil {
				if rerr := c.write(c.certPath(), oldCert, 0o644); rerr != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("回滚证书: %w", rerr))
				}
			}
		} else if rerr := os.Remove(c.keyPath()); rerr != nil && !os.IsNotExist(rerr) {
			rollbackErr = errors.Join(rollbackErr, fmt.Errorf("移除新写私钥: %w", rerr))
		}
		if rollbackErr != nil {
			return fmt.Errorf("agent: 写入客户端证书: %w（回滚失败，凭据可能失配: %v）", err, rollbackErr)
		}
		return fmt.Errorf("agent: 写入客户端证书: %w", err)
	}
	return nil
}

// readRaw 读取原始 PEM（回滚用）；两文件皆缺失返回 hadOld=false。
// 单文件缺失时对应数据为 nil（回滚只恢复实际存在过的文件，复查 M3）。
func (c *fileCredentialStore) readRaw() (certPEM, keyPEM []byte, hadOld bool, err error) {
	certPEM, certErr := os.ReadFile(c.certPath())
	keyPEM, keyErr := os.ReadFile(c.keyPath())
	if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		return nil, nil, false, nil
	}
	if certErr != nil && !os.IsNotExist(certErr) {
		return nil, nil, false, fmt.Errorf("agent: 读取旧证书: %w", certErr)
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return nil, nil, false, fmt.Errorf("agent: 读取旧私钥: %w", keyErr)
	}
	return certPEM, keyPEM, true, nil
}

// verifyKeyPairMatch 核验证书公钥与私钥匹配（防止证书/私钥不一致），
// 并确保 Leaf 已解析。以 PKIX 公钥字节比较，适配 ECDSA/RSA 等密钥类型。
func verifyKeyPairMatch(cert *tls.Certificate) error {
	if cert.Leaf == nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("agent: 解析客户端证书: %w", err)
		}
		cert.Leaf = leaf
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("agent: 私钥不支持公钥提取")
	}
	keyPub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return fmt.Errorf("agent: 序列化私钥公钥: %w", err)
	}
	certPub, err := x509.MarshalPKIXPublicKey(cert.Leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("agent: 序列化证书公钥: %w", err)
	}
	if !bytes.Equal(keyPub, certPub) {
		return fmt.Errorf("agent: 客户端证书与私钥不匹配")
	}
	return nil
}

// writeFileAtomic 经同目录临时文件 + rename 原子写入，perm 为文件权限。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// clockSkewTolerance 为证书未生效判定的时钟偏移容差（复查 M2）：签发侧以
// Controller 时钟设 NotBefore=now，Agent 时钟落后少量时新签发证书不应判
// 「未生效」。仅放宽 NotBefore 侧；NotAfter 侧严格（过期即过期，fail-closed）。
const clockSkewTolerance = 5 * time.Minute

// certExpired 判定证书是否已过期（now ≥ NotAfter，严格）或未生效
// （now 早于 NotBefore 超出时钟偏移容差）。
func certExpired(cert *tls.Certificate, now time.Time) bool {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return true
		}
	}
	return !now.Before(leaf.NotAfter) || now.Before(leaf.NotBefore.Add(-clockSkewTolerance))
}

// encodeKeyPEM 将 ECDSA 私钥编码为 PKCS#8 PEM。
func encodeKeyPEM(key any) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("agent: 序列化私钥: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
