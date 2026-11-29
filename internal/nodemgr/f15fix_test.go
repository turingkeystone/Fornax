package nodemgr

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/sshgen"
	"github.com/turingkeystone/fornax/internal/store"
)

// F15 复查应修项回归测试（M2 重连对账兜底 / M6 门控失败原因传递）。

// f15KeyLine 生成测试用 ed25519 公钥行（随机密钥，不入仓库）。
func f15KeyLine(t *testing.T) (line string, pub ssh.PublicKey) {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err = ssh.NewPublicKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), pub
}

// f15SeedSSHFixture 构造含 ssh 授权/公钥/Host Key/账户/地址的实例环境。
func (f *fixture) f15SeedSSHFixture(t *testing.T) (nodeID, userID, instID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	nodeID = f.mustNode(t)
	userID = f.mustUser(t)
	grantor := f.mustUser(t)
	proj := f.mustProject(t, nodeID, userID)
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state, ssh_address)
		VALUES ($1, $2, 'web', '{}'::jsonb, 'running', '10.0.0.2') RETURNING id`,
		proj, nodeID).Scan(&instID); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	tx, err := f.st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := store.AllocateLinuxAccountTx(ctx, tx, nodeID, userID, "alice"); err != nil {
		t.Fatalf("账户映射: %v", err)
	}
	line, pub := f15KeyLine(t)
	if err := store.RegisterInstanceHostKeysTx(ctx, tx, instID, []store.HostKeyInput{{
		Algorithm: "ssh-ed25519", PublicKey: line, FingerprintSHA256: ssh.FingerprintSHA256(pub),
	}}); err != nil {
		t.Fatalf("Host Key: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CreateGrant(ctx, store.CreateGrantParams{
		UserID: userID, Scope: store.ScopeInstance, TargetID: &instID,
		Permission: store.PermissionSSH, GrantedBy: grantor,
	}); err != nil {
		t.Fatalf("ssh 授权: %v", err)
	}
	uline, upub := f15KeyLine(t)
	if _, err := f.st.CreateUserSSHKey(ctx, userID, uline, ssh.FingerprintSHA256(upub), "laptop"); err != nil {
		t.Fatalf("用户公钥: %v", err)
	}
	return nodeID, userID, instID
}

// TestF15M2ReconnectRegeneratesDesired 重连对账 ssh_apply 阶段须先按
// 当前授权重生成期望再下发（复查 M2：刷新钩子失败时期望未推进，全仓
// 无周期/重连重生成路径 → 撤权长期悬空）。修复前：重连仅推送已落库的
// 过期期望（仍含已撤权用户）。
func TestF15M2ReconnectRegeneratesDesired(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	nodeID, userID, instID := f.f15SeedSSHFixture(t)

	sshSvc, err := sshgen.New(sshgen.Config{Store: f.st, Pusher: f.hub})
	if err != nil {
		t.Fatalf("sshgen.New: %v", err)
	}
	v1, err := sshSvc.Regenerate(ctx, nodeID)
	if err != nil {
		t.Fatalf("初始生成: %v", err)
	}
	// 撤权后不触发刷新（模拟钩子随请求 ctx 取消/瞬态失败，期望未推进）。
	if err := f.st.DeleteGrant(ctx, userID, store.ScopeInstance, &instID, store.PermissionSSH); err != nil {
		t.Fatalf("撤权: %v", err)
	}

	cfg := testManagerConfig()
	cfg.SSHRegenerate = sshSvc.Regenerate
	f.runManager(t, cfg)
	srv := f.managementServer(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	sendHeartbeat(t, stream, nodev1.SyncStatus_SYNC_STATUS_SYNCED, true)

	var mu sync.Mutex
	var appliedVersions []int64
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if sa := msg.GetSshApply(); sa != nil {
				mu.Lock()
				appliedVersions = append(appliedVersions, sa.GetVersion())
				mu.Unlock()
			}
			if msg.GetReconcileRequest() != nil {
				sendReport(t, stream, time.Now(), nil)
			}
		}
	}()
	waitFor(t, 5*time.Second, func() bool { return f.reconcileStatus(t, nodeID) == "ready" }, "对账完成 ready")

	status, err := f.st.SSHSnapshotStatus(ctx, nodeID)
	if err != nil {
		t.Fatalf("读取快照: %v", err)
	}
	if strings.Contains(string(status.Snapshot), userID.String()) {
		t.Fatalf("M2: 重连对账须重生成期望（已撤权用户仍在落库快照, version=%d）", status.Version)
	}
	if status.Version <= v1 {
		t.Fatalf("M2: 重连重生成应推进版本: v1=%d now=%d", v1, status.Version)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(appliedVersions) == 0 || appliedVersions[len(appliedVersions)-1] != status.Version {
		t.Fatalf("M2: 下发的 SSHApply 应为重生成后的版本 %d: %+v", status.Version, appliedVersions)
	}
}

// stubDestructiveGate 返回固定错误的门控桩（模拟撤权应用确认超时）。
type stubDestructiveGate struct{ err error }

func (g stubDestructiveGate) PrepareDestructive(context.Context, *store.Job) error { return g.err }

// TestF15M6GateFailureReasonPropagates 门控失败具体原因须经默认跨进程
// 分发链路落 jobs 取消原因（复查 M6；F12-fix M13 已修端点/客户端原因
// 传递，本测试补门控失败路径回归守卫）。
func TestF15M6GateFailureReasonPropagates(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	openStream(t, client, nodeID, nil)

	gateDetail := "撤权应用确认未完成: 等待应用确认超时（期望版本 3）"
	f.hub.SetDestructiveGate(stubDestructiveGate{err: errors.New(gateDetail)})
	t.Cleanup(func() { f.hub.SetDestructiveGate(nil) })

	user := f.mustUser(t)
	proj := f.mustProject(t, nodeID, user)
	var inst uuid.UUID
	if err := f.st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, 'web', '{}'::jsonb, 'running') RETURNING id`, proj, nodeID).Scan(&inst); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	job, _, err := f.st.EnqueueJob(ctx, store.EnqueueJobParams{
		Kind: jobs.KindInstanceDelete, NodeID: &nodeID, TargetKind: "instance",
		TargetID: &inst, Params: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	claimed, err := f.st.ClaimJobs(ctx, "w", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v n=%d", err, len(claimed))
	}
	ep := f.dispatchEndpoint(t)
	dc := f.dispatchClient(ep.URL, dispatchTestToken)
	_, err = dc.Send(ctx, claimed[0])
	if !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("门控失败应映射 ErrNotSubmitted: %v", err)
	}
	if !strings.Contains(err.Error(), gateDetail) {
		t.Fatalf("M6: 跨进程分发错误须携带门控失败具体原因: %v", err)
	}
	// Worker 处置口径（worker.go：取消原因="确定未提交: "+err.Error()）。
	reason := "确定未提交: " + err.Error()
	status, err := f.st.CancelOrVerifyJob(ctx, job.ID, false, reason)
	if err != nil || status != store.JobCancelled {
		t.Fatalf("未提交任务应取消: %s %v", status, err)
	}
	j, err := f.st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if j.Error == nil || !strings.Contains(*j.Error, gateDetail) {
		t.Fatalf("M6: jobs.error 须含门控失败具体原因: %v", j.Error)
	}
}
