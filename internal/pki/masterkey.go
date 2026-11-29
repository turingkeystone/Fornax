package pki

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// 凭据加密方案（设计 §3.1：JWT Key 加密存储，主密钥与数据库分别保管）：
// AES-256-GCM，随机 12 字节 nonce，16 字节认证标签（篡改可检测）。
// 密文布局：[1 字节格式版本][12 字节 nonce][GCM 密文+标签]；
// AAD 绑定格式版本与主密钥版本，密文不能跨版本/跨格式重放。
// 主密钥版本登记在库内 encryption_key_version 列（当前版本 "1"，
// 信任根/主密钥轮换由管理员安排，F22 完善）。

const (
	sealFormatVersion byte = 1
	masterKeyVersion       = "1"
	gcmNonceSize           = 12 // crypto/cipher.NewGCM 标准 nonce 长度（GOROOT gcm.go）
	gcmTagSize             = 16
)

// ParseMasterKey 解析配置注入的主密钥（FNX_CREDENTIAL_MASTER_KEY）：
// 64 字符 hex 或 base64（标准编码，含/不含填充），解码后必须恰为 32 字节。
// 空值返回 ErrMasterKeyMissing；非法返回 ErrMasterKeyInvalid。
// 错误信息只含配置项名，绝不回显取值。
func ParseMasterKey(value string) ([]byte, error) {
	if value == "" {
		return nil, ErrMasterKeyMissing
	}
	var key []byte
	if len(value) == hex.EncodedLen(MasterKeySize) && isHex(value) {
		key, _ = hex.DecodeString(value)
	} else {
		var err error
		key, err = base64.StdEncoding.DecodeString(value)
		if err != nil {
			key, err = base64.RawStdEncoding.DecodeString(value)
			if err != nil {
				return nil, ErrMasterKeyInvalid
			}
		}
	}
	if len(key) != MasterKeySize {
		return nil, ErrMasterKeyInvalid
	}
	return key, nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// Encryptor 持有凭据加密主密钥，提供 AES-256-GCM 加解密。
// 主密钥只存在于进程内存（配置注入），绝不入库、不入日志。
type Encryptor struct {
	key []byte
}

// NewEncryptor 以 32 字节主密钥构造加密器。
func NewEncryptor(masterKey []byte) (*Encryptor, error) {
	if len(masterKey) != MasterKeySize {
		return nil, ErrMasterKeyInvalid
	}
	return &Encryptor{key: masterKey}, nil
}

// KeyVersion 返回当前主密钥版本标签（登记于 encryption_key_version 列）。
func (e *Encryptor) KeyVersion() string { return masterKeyVersion }

func (e *Encryptor) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, fmt.Errorf("pki: 构造 AES: %w", err)
	}
	return cipher.NewGCM(block)
}

func (e *Encryptor) aad() []byte {
	return append([]byte{sealFormatVersion}, []byte(masterKeyVersion)...)
}

// Seal 加密明文（CA 私钥 / 节点 JWT Key），返回含格式版本与随机 nonce 的密文。
func (e *Encryptor) Seal(plaintext []byte) ([]byte, error) {
	aead, err := e.aead()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("pki: 生成 nonce: %w", err)
	}
	out := make([]byte, 0, 1+gcmNonceSize+len(plaintext)+gcmTagSize)
	out = append(out, sealFormatVersion)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, e.aad())
	return out, nil
}

// Open 解密并校验密文；格式版本不符、长度不足或认证失败（篡改/错误主密钥）
// 均返回错误。错误信息不含密文与明文。
func (e *Encryptor) Open(blob []byte) ([]byte, error) {
	if len(blob) < 1+gcmNonceSize+gcmTagSize {
		return nil, fmt.Errorf("pki: 密文长度不足")
	}
	if blob[0] != sealFormatVersion {
		return nil, fmt.Errorf("pki: 密文格式版本不支持: %d", blob[0])
	}
	aead, err := e.aead()
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, blob[1:1+gcmNonceSize], blob[1+gcmNonceSize:], e.aad())
	if err != nil {
		return nil, fmt.Errorf("pki: 密文认证失败（篡改或主密钥不符）: %w", err)
	}
	return plaintext, nil
}
