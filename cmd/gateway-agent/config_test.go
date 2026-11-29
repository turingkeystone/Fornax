package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func genCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func minimalArgs() []string {
	return []string{
		"-node-id", uuid.NewString(),
		"-controller-addr", "127.0.0.1:9443",
		"-ca-cert", "/tmp/ca.pem",
		"-state-dir", "/tmp/state",
	}
}

func TestLoadConfigMinimal(t *testing.T) {
	cfg, err := loadConfig(minimalArgs(), func(string) string { return "" })
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.ServerName != "localhost" {
		t.Fatalf("ServerName 缺省应为 localhost，得到 %q", cfg.ServerName)
	}
	if cfg.ControllerAddr != "127.0.0.1:9443" {
		t.Fatalf("ControllerAddr 不符: %q", cfg.ControllerAddr)
	}
}

func TestLoadConfigMissingRequired(t *testing.T) {
	if _, err := loadConfig([]string{"-controller-addr", "127.0.0.1:9443"}, func(string) string { return "" }); err == nil {
		t.Fatal("缺少 node-id/ca-cert/state-dir 应报错")
	}
}

func TestLoadConfigEnvFallback(t *testing.T) {
	nodeID := uuid.NewString()
	env := map[string]string{
		"FNX_GW_NODE_ID":         nodeID,
		"FNX_GW_CONTROLLER_ADDR": "127.0.0.1:9443",
		"FNX_GW_CA_CERT":         "/tmp/ca.pem",
		"FNX_GW_STATE_DIR":       "/tmp/state",
		"FNX_GW_TLS_SERVER_NAME": "controller.internal",
	}
	cfg, err := loadConfig(nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.NodeID.String() != nodeID || cfg.ServerName != "controller.internal" {
		t.Fatalf("环境变量回退不符: %+v", cfg)
	}
}

func TestLoadConfigFlagOverridesEnv(t *testing.T) {
	env := map[string]string{"FNX_GW_CONTROLLER_ADDR": "env:9443"}
	args := minimalArgs() // -controller-addr 127.0.0.1:9443
	cfg, err := loadConfig(args, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ControllerAddr != "127.0.0.1:9443" {
		t.Fatalf("flag 应优先于环境变量，得到 %q", cfg.ControllerAddr)
	}
}

func TestLoadConfigSSHKeyDir(t *testing.T) {
	// 缺省空（F10 既有行为，不置备节点 SSH Client Key）。
	cfg, err := loadConfig(minimalArgs(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSHKeyDir != "" {
		t.Fatalf("SSHKeyDir 缺省应为空，得到 %q", cfg.SSHKeyDir)
	}
	// 环境变量回退。
	env := map[string]string{"FNX_GW_SSH_KEY_DIR": "/warpgate-keys"}
	cfg, err = loadConfig(minimalArgs(), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSHKeyDir != "/warpgate-keys" {
		t.Fatalf("环境变量回退不符: %q", cfg.SSHKeyDir)
	}
	// flag 优先于环境变量。
	args := append(minimalArgs(), "-ssh-key-dir", "/keys")
	cfg, err = loadConfig(args, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSHKeyDir != "/keys" {
		t.Fatalf("flag 应优先，得到 %q", cfg.SSHKeyDir)
	}
	// 映射到 agent.Config。
	if ac := cfg.agentConfig(genCAPEM(t)); ac.SSHKeyDir != "/keys" {
		t.Fatalf("agentConfig.SSHKeyDir 映射不符: %q", ac.SSHKeyDir)
	}
}

func TestLoadConfigInvalidJWTKey(t *testing.T) {
	args := append(minimalArgs(), "-jwt-key", "not-base64!!")
	if _, err := loadConfig(args, func(string) string { return "" }); err == nil {
		t.Fatal("非法 JWT Key 应报错")
	}
	args = append(minimalArgs(), "-jwt-key", base64.StdEncoding.EncodeToString(make([]byte, 16)))
	if _, err := loadConfig(args, func(string) string { return "" }); err == nil {
		t.Fatal("16 字节 JWT Key 应报错（须 32）")
	}
	args = append(minimalArgs(), "-jwt-key", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := loadConfig(args, func(string) string { return "" }); err != nil {
		t.Fatalf("32 字节 JWT Key 应合法: %v", err)
	}
}

func TestLoadConfigInvalidNodeID(t *testing.T) {
	args := []string{"-node-id", "not-a-uuid", "-controller-addr", "x", "-ca-cert", "y", "-state-dir", "z"}
	if _, err := loadConfig(args, func(string) string { return "" }); err == nil {
		t.Fatal("非法 node-id 应报错")
	}
}

func TestSelfCheckDirPermissions(t *testing.T) {
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, genCAPEM(t), 0o644); err != nil {
		t.Fatal(err)
	}
	// 新目录（0700）→ 通过。
	dir := filepath.Join(t.TempDir(), "state")
	cfg := config{StateDir: dir, CACertFile: caFile}
	if _, err := selfCheck(cfg); err != nil {
		t.Fatalf("0700 目录应通过自检: %v", err)
	}
	// 过宽权限（0755）→ 拒绝。
	wide := filepath.Join(t.TempDir(), "wide")
	if err := os.Mkdir(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg = config{StateDir: wide, CACertFile: caFile}
	if _, err := selfCheck(cfg); err == nil {
		t.Fatal("0755 目录应拒绝（保护凭据）")
	}
}

func TestSelfCheckCALoad(t *testing.T) {
	dir := t.TempDir()
	// 非法 CA 文件。
	badFile := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badFile, []byte("not a cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := selfCheck(config{StateDir: filepath.Join(dir, "s1"), CACertFile: badFile}); err == nil {
		t.Fatal("非法 CA 应报错")
	}
	// 缺失 CA 文件。
	if _, err := selfCheck(config{StateDir: filepath.Join(dir, "s2"), CACertFile: filepath.Join(dir, "absent.pem")}); err == nil {
		t.Fatal("缺失 CA 文件应报错")
	}
	// 合法 CA。
	goodFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(goodFile, genCAPEM(t), 0o644); err != nil {
		t.Fatal(err)
	}
	caPEM, err := selfCheck(config{StateDir: filepath.Join(dir, "s3"), CACertFile: goodFile})
	if err != nil || len(caPEM) == 0 {
		t.Fatalf("合法 CA 应通过: %v", err)
	}
}
