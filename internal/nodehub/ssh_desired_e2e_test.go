package nodehub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/turingkeystone/fornax/internal/adapter"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/sshgen"
	"github.com/turingkeystone/fornax/internal/store"
)

// F15 × F08 通道全链：期望快照生成 → SSHApply 经真实管理流下发 →
// SSHApplyStatus 上报落库 → 就绪判定翻转；撤权 → 版本推进 → 重应用。
//（真实 Warpgate 应用差异属 F14 Adapter，端到端待部署环境。）

func seedSSHDesiredEnv(t *testing.T, st *store.Store, nodeID uuid.UUID) (instID, owner uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	if err := st.SetNodeSSHEndpoint(ctx, nodeID, "node.example.test", 2222); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ('https://id.example.test', $1, 'alice') RETURNING id`, uuid.NewString()).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	var projID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, 'p-alice') RETURNING id`,
		nodeID, owner).Scan(&projID); err != nil {
		t.Fatal(err)
	}
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AllocateLinuxAccountTx(ctx, tx, nodeID, owner, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state, ssh_address)
		VALUES ($1, $2, 'inst-1', '{}'::jsonb, 'running', '10.0.0.2') RETURNING id`,
		projID, nodeID).Scan(&instID); err != nil {
		t.Fatal(err)
	}
	// Host Key 与用户公钥（随机测试密钥）。
	line := testSSHKeyLine(t)
	fields := strings.Fields(line)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
	if err != nil {
		t.Fatal(err)
	}
	tx, _ = st.Pool().Begin(ctx)
	if err := store.RegisterInstanceHostKeysTx(ctx, tx, instID, []store.HostKeyInput{
		{Algorithm: fields[0], PublicKey: line, FingerprintSHA256: ssh.FingerprintSHA256(pub)},
	}); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	if _, err := st.CreateUserSSHKey(ctx, owner, line, ssh.FingerprintSHA256(pub), "laptop"); err != nil {
		t.Fatal(err)
	}
	grantor := uuid.New()
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO users (id, zitadel_issuer, zitadel_subject, username) VALUES ($1, 'https://id.example.test', $2, 'grantor')`,
		grantor, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGrant(ctx, store.CreateGrantParams{
		UserID: owner, Scope: store.ScopeInstance, TargetID: &instID, Permission: store.PermissionSSH, GrantedBy: grantor,
	}); err != nil {
		t.Fatal(err)
	}
	return instID, owner
}

func testSSHKeyLine(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func TestSSHDesiredFullChainOverChannel(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	msgs := recvLoop(stream)

	instID, _ := seedSSHDesiredEnv(t, f.st, nodeID)
	svc, err := sshgen.New(sshgen.Config{Store: f.st, Pusher: f.hub})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 生成 → 经管理流下发 SSHApply（版本 1，含目标）。
	if _, err := svc.Regenerate(ctx, nodeID); err != nil {
		t.Fatal(err)
	}
	msg := expectMessage(t, msgs, 3*time.Second)
	apply := msg.GetSshApply()
	if apply == nil || apply.GetVersion() != 1 {
		t.Fatalf("应下发 SSHApply 版本 1: %v", msg)
	}
	snap, err := adapter.ParseSnapshot(apply.GetSnapshot())
	if err != nil || len(snap.Targets) != 1 || snap.Targets[0].ID != instID.String() {
		t.Fatalf("快照内容不符: %v %v", snap, err)
	}

	// 就绪：首次有效授权前不就绪。
	info, err := svc.InstanceSSHStatus(ctx, instID)
	if err != nil || info.Ready {
		t.Fatalf("首次应用前应不就绪: %+v %v", info, err)
	}

	// 节点上报应用成功 → 落库 → 就绪。
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_SshStatus{SshStatus: &nodev1.SSHApplyStatus{
		AppliedVersion: 1, LastValidVersion: 1,
	}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		st, _ := f.st.SSHSnapshotStatus(ctx, nodeID)
		return st != nil && st.AppliedVersion != nil && *st.AppliedVersion == 1
	}, "应用状态落库")
	info, _ = svc.InstanceSSHStatus(ctx, instID)
	if !info.Ready {
		t.Fatalf("应用确认后应就绪: %+v", info)
	}

	// 撤权 → 版本 2 下发（目标仍在快照但无授权用户）→ 上报 → 不就绪。
	if _, err := f.st.Pool().Exec(ctx,
		`DELETE FROM grants WHERE scope='instance' AND permission='ssh' AND target_id=$1`, instID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Regenerate(ctx, nodeID); err != nil {
		t.Fatal(err)
	}
	msg = expectMessage(t, msgs, 3*time.Second)
	apply = msg.GetSshApply()
	if apply == nil || apply.GetVersion() != 2 {
		t.Fatalf("撤权应下发版本 2: %v", msg)
	}
	var snap2 adapter.Snapshot
	if err := json.Unmarshal(apply.GetSnapshot(), &snap2); err != nil {
		t.Fatal(err)
	}
	if len(snap2.Users) != 0 {
		t.Fatalf("撤权后快照不应含用户: %+v", snap2.Users)
	}
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_SshStatus{SshStatus: &nodev1.SSHApplyStatus{
		AppliedVersion: 2, LastValidVersion: 2,
	}}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		st, _ := f.st.SSHSnapshotStatus(ctx, nodeID)
		return st != nil && st.AppliedVersion != nil && *st.AppliedVersion == 2
	}, "撤权应用落库")
	info, _ = svc.InstanceSSHStatus(ctx, instID)
	if info.Ready {
		t.Fatalf("撤权生效后应不就绪: %+v", info)
	}
}
