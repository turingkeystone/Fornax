package enroll

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/turingkeystone/fornax/internal/store"
)

// F20：节点 SSH Client 公钥登记（parseNodeSSHKey 核验 + Service upsert +
// 管理 mTLS 端点身份门控）。测试密钥随机生成于测试内，不入仓库。

func testNodeKeyLine(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成 ed25519: %v", err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("导出公钥: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func TestParseNodeSSHKey(t *testing.T) {
	line := testNodeKeyLine(t)
	canonical, fp, err := parseNodeSSHKey(line)
	if err != nil {
		t.Fatalf("合法公钥应通过: %v", err)
	}
	if canonical != line || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("规整/指纹: %q %q", canonical, fp)
	}
	// 带注释（3 字段）→ 规整去注释。
	c2, fp2, err := parseNodeSSHKey(line + " node@sc")
	if err != nil || c2 != line || fp2 != fp {
		t.Fatalf("注释应去除且指纹一致: %q %q %v", c2, fp2, err)
	}
	// 非法矩阵（fail-closed）。
	for _, bad := range []string{
		"",                            // 空
		"\n",                          // 控制字符
		line + "\n",                   // 换行
		"ssh-ed25519",                 // 缺 base64
		"ssh-ed25519 AAAA extra more", // 超 3 字段
		"ssh-unknown AAAA",            // 类型不在白名单
		"no-pty ssh-ed25519 AAAA",     // options 前缀
		"ssh-ed25519 !!!notbase64!!!", // base64 非法
	} {
		if _, _, err := parseNodeSSHKey(bad); err == nil {
			t.Fatalf("非法公钥应拒绝: %q", bad)
		}
	}
}

func TestRegisterSSHMaterialService(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	node, _ := f.mustNodeWithKey(t)
	line := testNodeKeyLine(t)

	fp, err := f.svc.RegisterSSHMaterial(ctx, node, line)
	if err != nil {
		t.Fatalf("登记: %v", err)
	}
	got, err := f.st.NodeSSHClientKey(ctx, node)
	if err != nil || got != line {
		t.Fatalf("读回公钥: %q %v", got, err)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("指纹: %q", fp)
	}
	// 幂等重登记（复用密钥）。
	if _, err := f.svc.RegisterSSHMaterial(ctx, node, line); err != nil {
		t.Fatalf("幂等重登记: %v", err)
	}
	// 非法公钥。
	if _, err := f.svc.RegisterSSHMaterial(ctx, node, "ssh-ed25519 !!!"); err == nil {
		t.Fatal("非法公钥应拒绝")
	}
	// 不存在节点。
	if _, err := f.svc.RegisterSSHMaterial(ctx, uuid.New(), line); err == nil {
		t.Fatal("不存在节点应拒绝")
	}
}

func TestSSHMaterialEndpoint(t *testing.T) {
	f := newFixture(t)
	rec := &captureRecorder{}
	f.svc.SetAuditRecorder(rec)
	enrollSrv := f.enrollmentServer(t)
	srv := f.managementServer(t)
	node, jwtKey := f.mustNodeWithKey(t)
	reg := f.registerViaHTTP(t, enrollSrv.URL, node, jwtKey)
	client := tlsClient(t, f.ca, clientTLSCert(reg.leaf, reg.key))
	line := testNodeKeyLine(t)

	// 成功登记（mTLS 身份）。
	resp := postJSON(t, client, srv.URL+"/node/v1/ssh-material", map[string]string{
		"node_id": node.String(), "client_public_key": line,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("登记应 200，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	resp.Body.Close()
	got, err := f.st.NodeSSHClientKey(context.Background(), node)
	if err != nil || got != line {
		t.Fatalf("读回公钥: %q %v", got, err)
	}
	// 审计事件（node_ssh_material，操作者空、not_applicable）。
	evs := rec.byAction(store.AuditNodeSSHMaterial)
	if len(evs) != 1 {
		t.Fatalf("应记录 1 条 node_ssh_material，得到 %d", len(evs))
	}
	if evs[0].ActorID != nil || evs[0].AuthorizationResult != store.AuditAuthNotApplicable {
		t.Fatalf("节点侧事件应操作者空/not_applicable: %+v", evs[0])
	}
	if evs[0].NodeID == nil || *evs[0].NodeID != node {
		t.Fatalf("审计节点不符: %+v", evs[0])
	}

	// node_id 与证书身份不符 → 403（防越权登记他节点）。
	other := uuid.New()
	resp = postJSON(t, client, srv.URL+"/node/v1/ssh-material", map[string]string{
		"node_id": other.String(), "client_public_key": line,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("身份不符应 403，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 非法公钥 → 400。
	resp = postJSON(t, client, srv.URL+"/node/v1/ssh-material", map[string]string{
		"node_id": node.String(), "client_public_key": "ssh-ed25519 !!!",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法公钥应 400，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 缺公钥 → 400。
	resp = postJSON(t, client, srv.URL+"/node/v1/ssh-material", map[string]string{
		"node_id": node.String(),
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("缺公钥应 400，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 未知字段 → 400（DisallowUnknownFields）。
	resp = postJSON(t, client, srv.URL+"/node/v1/ssh-material", map[string]string{
		"node_id": node.String(), "client_public_key": line, "bogus": "x",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("未知字段应 400，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 无客户端证书 → 拒绝（RequireAnyClientCert 握手即失败，或 401）。
	noCertClient := tlsClient(t, f.ca, nil)
	resp, err = postJSONErr(noCertClient, srv.URL+"/node/v1/ssh-material", map[string]string{
		"node_id": node.String(), "client_public_key": line,
	})
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("无证书应拒绝")
		}
	}
}

// 登记不触发 SSH 快照刷新（节点 Client 公钥不入快照内容，F15）：
// 登记后 ssh_snapshots 无该节点行。
func TestSSHMaterialNoSnapshotRefresh(t *testing.T) {
	f := newFixture(t)
	node, _ := f.mustNodeWithKey(t)
	if _, err := f.svc.RegisterSSHMaterial(context.Background(), node, testNodeKeyLine(t)); err != nil {
		t.Fatalf("登记: %v", err)
	}
	if _, err := f.st.SSHSnapshotStatus(context.Background(), node); err != store.ErrNotFound {
		t.Fatalf("登记不应生成快照: %v", err)
	}
}
