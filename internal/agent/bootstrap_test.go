package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func bootstrapConfig(nodeID uuid.UUID, ca *testCA, dir string) Config {
	return Config{
		NodeID:         nodeID,
		ControllerAddr: "127.0.0.1:9443",
		EnrollmentAddr: "127.0.0.1:8443",
		CACertPEM:      ca.certPEM,
		JWTKey:         make([]byte, 32),
		StateDir:       dir,
	}
}

// 引导三分支：无证书 → 注册。
func TestBootstrapRegister(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	enroll := newFakeEnroll(t, ca, nodeID)

	cert, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir), creds, enroll, ca.pool)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if cert == nil || cert.Leaf == nil {
		t.Fatal("应返回客户端证书")
	}
	if calls := enroll.snapshotCalls(); len(calls) != 1 || calls[0] != "register" {
		t.Fatalf("无证书应走注册，得到 %v", calls)
	}
	// 凭据持久化：私钥文件 0600。
	assertKeyPerm(t, dir, 0o600)
	// 重载一致。
	reloaded, err := newFileCredentialStore(dir).Load()
	if err != nil || reloaded == nil {
		t.Fatalf("重载凭据: %v", err)
	}
	if reloaded.Leaf.SerialNumber.Cmp(cert.Leaf.SerialNumber) != 0 {
		t.Fatal("重载证书与引导证书不符")
	}
}

// 引导三分支：证书过期 → 恢复。
func TestBootstrapRecoverExpired(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	// 预置已过期证书。
	expiredPEM, expiredKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	if err := creds.Swap(expiredPEM, expiredKey); err != nil {
		t.Fatalf("预置过期凭据: %v", err)
	}
	enroll := newFakeEnroll(t, ca, nodeID)

	cert, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir), creds, enroll, ca.pool)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if calls := enroll.snapshotCalls(); len(calls) != 1 || calls[0] != "recover" {
		t.Fatalf("过期证书应走恢复，得到 %v", calls)
	}
	if cert.Leaf.NotAfter.Before(time.Now()) {
		t.Fatal("恢复后证书应有效")
	}
}

// 引导三分支：有效证书 → 直连（不调用 enroll）。
func TestBootstrapDirectValid(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	validPEM, validKey, validCert := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(validPEM, validKey); err != nil {
		t.Fatalf("预置有效凭据: %v", err)
	}
	enroll := newFakeEnroll(t, ca, nodeID)

	cert, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir), creds, enroll, ca.pool)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if calls := enroll.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("有效证书应直连（不调用 enroll），得到 %v", calls)
	}
	if cert.Leaf.SerialNumber.Cmp(validCert.Leaf.SerialNumber) != 0 {
		t.Fatal("直连应使用既有证书")
	}
}

// 凭据损坏/丢失 → 恢复。
func TestBootstrapRecoverCorrupt(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	validPEM, _, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	// 证书有效但私钥损坏（不匹配）。
	if err := creds.Swap(validPEM, []byte("-----BEGIN PRIVATE KEY-----\nbad\n-----END PRIVATE KEY-----\n")); err == nil {
		t.Fatal("损坏私钥 Swap 应失败")
	}
	// 直接写入损坏私钥文件模拟凭据损坏。
	if err := os.WriteFile(filepath.Join(dir, "client.crt"), validPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "client.key"), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	enroll := newFakeEnroll(t, ca, nodeID)
	if _, err := bootstrap(context.Background(), bootstrapConfig(nodeID, ca, dir), creds, enroll, ca.pool); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if calls := enroll.snapshotCalls(); len(calls) != 1 || calls[0] != "recover" {
		t.Fatalf("凭据损坏应走恢复，得到 %v", calls)
	}
}

// 凭据持久化与重载（原子替换）。
func TestCredentialPersistenceReload(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	certPEM1, keyPEM1, cert1 := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(certPEM1, keyPEM1); err != nil {
		t.Fatalf("Swap: %v", err)
	}
	assertKeyPerm(t, dir, 0o600)
	// 原子替换为新证书。
	certPEM2, keyPEM2, cert2 := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(certPEM2, keyPEM2); err != nil {
		t.Fatalf("Swap 2: %v", err)
	}
	reloaded, err := newFileCredentialStore(dir).Load()
	if err != nil {
		t.Fatalf("重载: %v", err)
	}
	if reloaded.Leaf.SerialNumber.Cmp(cert2.Leaf.SerialNumber) != 0 {
		t.Fatal("重载应为最新证书")
	}
	if reloaded.Leaf.SerialNumber.Cmp(cert1.Leaf.SerialNumber) == 0 {
		t.Fatal("旧证书应被替换")
	}
}

// 文件凭据库 Swap 失败（私钥写入失败）保留旧证书。
func TestCredentialSwapFailureKeepsOldCert(t *testing.T) {
	ca := newTestCA(t)
	nodeID := uuid.New()
	dir := t.TempDir()
	creds := newFileCredentialStore(dir)
	oldPEM, oldKey, oldCert := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(oldPEM, oldKey); err != nil {
		t.Fatalf("Swap: %v", err)
	}
	// 使私钥路径成为目录 → 新私钥写入失败 → Swap 失败，证书不变。
	if err := os.Remove(filepath.Join(dir, "client.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "client.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	newPEM, newKey, _ := ca.issueClientCert(t, nodeID, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour))
	if err := creds.Swap(newPEM, newKey); err == nil {
		t.Fatal("私钥写入失败时 Swap 应报错")
	}
	// 证书文件仍为旧证书。
	got, err := os.ReadFile(filepath.Join(dir, "client.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(oldPEM) {
		t.Fatal("Swap 失败应保留旧证书")
	}
	_ = oldCert
}

func assertKeyPerm(t *testing.T, dir string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatalf("私钥文件应存在: %v", err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("私钥文件权限应为 %o，得到 %o", want, info.Mode().Perm())
	}
}
