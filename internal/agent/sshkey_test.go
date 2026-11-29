package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// F20：节点 SSH Client Key 引导（生成/复用 + 私钥写入 Warpgate 密钥目录 +
// 公钥登记）。测试密钥随机生成于测试内，不入仓库。

type fakeRegistrar struct {
	mu        sync.Mutex
	nodeID    uuid.UUID
	publicKey string
	calls     int
	err       error
}

func (f *fakeRegistrar) RegisterSSHMaterial(_ context.Context, nodeID uuid.UUID, publicKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.nodeID = nodeID
	f.publicKey = publicKey
	return f.err
}

func TestProvisionSSHClientKeySkipWhenUnset(t *testing.T) {
	// SSHKeyDir 空 → 跳过（F10 既有行为），registrar nil 也不报错。
	if err := provisionSSHClientKey(context.Background(), Config{Logger: testLogger()}, nil); err != nil {
		t.Fatalf("SSHKeyDir 空应跳过: %v", err)
	}
}

func TestProvisionSSHClientKeyRequiresRegistrar(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{SSHKeyDir: dir, Logger: testLogger()}
	if err := provisionSSHClientKey(context.Background(), cfg, nil); err == nil {
		t.Fatal("SSHKeyDir 非空但无 registrar 应报错（fail-closed）")
	}
}

func TestProvisionSSHClientKeyGenerateAndReuse(t *testing.T) {
	dir := t.TempDir()
	nodeID := uuid.New()
	reg := &fakeRegistrar{}
	cfg := Config{NodeID: nodeID, SSHKeyDir: dir, Logger: testLogger()}
	ctx := context.Background()

	// 首次：生成密钥文件（0600）+ 登记公钥。
	if err := provisionSSHClientKey(ctx, cfg, reg); err != nil {
		t.Fatalf("首次置备: %v", err)
	}
	keyPath := filepath.Join(dir, sshClientKeyFile)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("私钥文件应存在: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("私钥权限须 0600，得到 %o", info.Mode().Perm())
	}
	data, _ := os.ReadFile(keyPath)
	priv, err := parseSSHClientPrivateKey(data)
	if err != nil {
		t.Fatalf("私钥应可解析为 ed25519: %v", err)
	}
	pub, _ := ssh.NewPublicKey(priv.Public())
	wantLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if reg.publicKey != wantLine || reg.nodeID != nodeID || reg.calls != 1 {
		t.Fatalf("登记公钥/节点/次数: %q %v %d", reg.publicKey, reg.nodeID, reg.calls)
	}
	// 公钥为 authorized_keys 单行（ssh-ed25519 开头，无换行）。
	if !strings.HasPrefix(reg.publicKey, "ssh-ed25519 ") || strings.ContainsAny(reg.publicKey, "\r\n") {
		t.Fatalf("公钥格式: %q", reg.publicKey)
	}

	// 重跑：复用既有密钥（公钥不变，文件内容不变），重新登记（幂等）。
	reg2 := &fakeRegistrar{}
	if err := provisionSSHClientKey(ctx, cfg, reg2); err != nil {
		t.Fatalf("重跑置备: %v", err)
	}
	data2, _ := os.ReadFile(keyPath)
	if string(data2) != string(data) {
		t.Fatal("重跑不应重新生成密钥（文件内容须保持）")
	}
	if reg2.publicKey != reg.publicKey {
		t.Fatalf("重跑公钥须一致: %q vs %q", reg2.publicKey, reg.publicKey)
	}
}

func TestProvisionSSHClientKeyCorruptExisting(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, sshClientKeyFile)
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatalf("写入损坏密钥: %v", err)
	}
	cfg := Config{NodeID: uuid.New(), SSHKeyDir: dir, Logger: testLogger()}
	if err := provisionSSHClientKey(context.Background(), cfg, &fakeRegistrar{}); err == nil {
		t.Fatal("损坏既有密钥应报错（不覆盖）")
	}
}

func TestProvisionSSHClientKeyRegisterFailure(t *testing.T) {
	dir := t.TempDir()
	reg := &fakeRegistrar{err: errors.New("controller 不可达")}
	cfg := Config{NodeID: uuid.New(), SSHKeyDir: dir, Logger: testLogger()}
	if err := provisionSSHClientKey(context.Background(), cfg, reg); err == nil {
		t.Fatal("登记失败应报错（fail-closed）")
	}
	// 密钥文件已生成（重跑复用）。
	if _, err := os.Stat(filepath.Join(dir, sshClientKeyFile)); err != nil {
		t.Fatalf("登记失败前密钥应已写入: %v", err)
	}
}

// fakeEnrollWithSSH 组合 fakeEnroll（F10 引导）与 SSH 材料登记（F20），
// 供 agent.New 集成测试注入。
type fakeEnrollWithSSH struct {
	*fakeEnroll
	reg *fakeRegistrar
}

func (f *fakeEnrollWithSSH) RegisterSSHMaterial(ctx context.Context, nodeID uuid.UUID, publicKey string) error {
	return f.reg.RegisterSSHMaterial(ctx, nodeID, publicKey)
}

// 集成：agent.New 引导凭据后置备节点 SSH Client Key（私钥写入 + 公钥登记）。
func TestAgentNewProvisionsSSHClientKey(t *testing.T) {
	keyDir := t.TempDir()
	reg := &fakeRegistrar{}
	f := newAgentFixture(t, func(cfg *Config) {
		cfg.SSHKeyDir = keyDir
		// 包装 fixture 的 fakeEnroll，附加 SSH 材料登记能力。
		cfg.Enroll = &fakeEnrollWithSSH{fakeEnroll: cfg.Enroll.(*fakeEnroll), reg: reg}
	})
	data, err := os.ReadFile(filepath.Join(keyDir, sshClientKeyFile))
	if err != nil {
		t.Fatalf("引导后私钥文件应存在: %v", err)
	}
	priv, err := parseSSHClientPrivateKey(data)
	if err != nil {
		t.Fatalf("私钥应可解析: %v", err)
	}
	pub, _ := ssh.NewPublicKey(priv.Public())
	wantLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if reg.publicKey != wantLine || reg.nodeID != f.nodeID || reg.calls == 0 {
		t.Fatalf("公钥登记: %q node=%v calls=%d", reg.publicKey, reg.nodeID, reg.calls)
	}
}
