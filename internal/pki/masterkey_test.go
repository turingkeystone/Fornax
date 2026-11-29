package pki

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestParseMasterKeyEncodings(t *testing.T) {
	key := randomMasterKey(t)
	for _, value := range []string{
		base64.StdEncoding.EncodeToString(key),
		base64.RawStdEncoding.EncodeToString(key),
		hex.EncodeToString(key),
		strings.ToUpper(hex.EncodeToString(key)),
	} {
		got, err := ParseMasterKey(value)
		if err != nil {
			t.Fatalf("ParseMasterKey: %v", err)
		}
		if !bytes.Equal(got, key) {
			t.Fatal("解析结果与原密钥不一致")
		}
	}
}

func TestParseMasterKeyMissing(t *testing.T) {
	if _, err := ParseMasterKey(""); !errors.Is(err, ErrMasterKeyMissing) {
		t.Fatalf("空值应返回 ErrMasterKeyMissing，得到 %v", err)
	}
}

func TestParseMasterKeyInvalid(t *testing.T) {
	short := make([]byte, 16)
	long := make([]byte, 64)
	if _, err := rand.Read(short); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(long); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		"not-a-key",
		base64.StdEncoding.EncodeToString(short), // 解码后不足 32 字节
		base64.StdEncoding.EncodeToString(long),  // 解码后超过 32 字节
		hex.EncodeToString(short),
		strings.Repeat("g", 64), // 64 字符但非 hex
	} {
		_, err := ParseMasterKey(value)
		if !errors.Is(err, ErrMasterKeyInvalid) {
			t.Fatalf("非法取值应返回 ErrMasterKeyInvalid，得到 %v", err)
		}
		if strings.Contains(err.Error(), value) {
			t.Fatal("错误信息不得回显主密钥取值")
		}
	}
}

func TestNewEncryptorKeySize(t *testing.T) {
	if _, err := NewEncryptor(make([]byte, 16)); !errors.Is(err, ErrMasterKeyInvalid) {
		t.Fatalf("非 32 字节应拒绝，得到 %v", err)
	}
	if _, err := NewEncryptor(randomMasterKey(t)); err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
}

func TestSealOpenRoundtrip(t *testing.T) {
	enc := newEncryptor(t)
	plaintext := make([]byte, 64)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}
	blob, err := enc.Seal(plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if blob[0] != sealFormatVersion {
		t.Fatalf("密文应含格式版本，得到 %d", blob[0])
	}
	if len(blob) != 1+gcmNonceSize+len(plaintext)+gcmTagSize {
		t.Fatalf("密文长度不符: %d", len(blob))
	}
	got, err := enc.Open(blob)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("解密结果与明文不一致")
	}

	// 随机 nonce：同一明文两次加密密文不同。
	blob2, err := enc.Seal(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(blob, blob2) {
		t.Fatal("两次加密应使用不同随机 nonce")
	}
}

func TestOpenTamperDetection(t *testing.T) {
	enc := newEncryptor(t)
	plaintext := []byte("test-credential-material")
	blob, err := enc.Seal(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	// 逐区域翻转一个字节：格式版本、nonce、密文、认证标签均应拒绝。
	for _, idx := range []int{0, 1, 1 + gcmNonceSize, len(blob) - 1} {
		tampered := bytes.Clone(blob)
		tampered[idx] ^= 0xFF
		if _, err := enc.Open(tampered); err == nil {
			t.Fatalf("篡改字节 %d 应被检测", idx)
		}
	}
	if _, err := enc.Open(blob[:len(blob)-1]); err == nil {
		t.Fatal("截断密文应被拒绝")
	}
	if _, err := enc.Open([]byte{sealFormatVersion}); err == nil {
		t.Fatal("长度不足应被拒绝")
	}
	unsupported := bytes.Clone(blob)
	unsupported[0] = 99
	if _, err := enc.Open(unsupported); err == nil {
		t.Fatal("未知格式版本应被拒绝")
	}
}

func TestOpenWrongMasterKey(t *testing.T) {
	enc := newEncryptor(t)
	blob, err := enc.Seal([]byte("test-credential-material"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewEncryptor(randomMasterKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(blob); err == nil {
		t.Fatal("错误主密钥应解密失败")
	}
}
