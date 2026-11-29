package jobs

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

	"github.com/turingkeystone/fornax/internal/store"
)

// F15 回执确认的 SSH 材料登记：创建成功登记 Host Key/SSH 地址；
// 删除/重建/创建失败撤销 Host Key；重建后启动登记新 Host Key；
// 实例种类任务触发 SSH 快照刷新通知。

func testKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func hostKeyResult(t *testing.T, address string, lines ...string) json.RawMessage {
	t.Helper()
	keys := make([]map[string]string, 0, len(lines))
	for _, line := range lines {
		keys = append(keys, map[string]string{"type": "ed25519", "key": line})
	}
	raw, err := json.Marshal(map[string]any{"address": address, "host_public_keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func seedHostKeys(t *testing.T, st *store.Store, instanceID uuid.UUID, lines ...string) {
	t.Helper()
	tx, err := st.Pool().Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	inputs := make([]store.HostKeyInput, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, store.HostKeyInput{
			Algorithm: fields[0], PublicKey: line, FingerprintSHA256: ssh.FingerprintSHA256(pub),
		})
	}
	if err := store.RegisterInstanceHostKeysTx(context.Background(), tx, instanceID, inputs); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func activeKeyCount(t *testing.T, st *store.Store, instanceID uuid.UUID) int {
	t.Helper()
	keys, err := st.ActiveInstanceHostKeys(context.Background(), instanceID)
	if err != nil {
		t.Fatal(err)
	}
	return len(keys)
}

// dispatchClaimed 领取并置 dispatched（供回执确认）。
func dispatchClaimed(t *testing.T, st *store.Store, jobID uuid.UUID) *store.Job {
	t.Helper()
	ctx := context.Background()
	jobs, err := st.ClaimJobs(ctx, "w-ssh", 50, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var target *store.Job
	for _, j := range jobs {
		if j.ID == jobID {
			target = j
		} else if err := st.ReleaseJobClaim(ctx, j.ID, "w-ssh"); err != nil {
			t.Fatal(err)
		}
	}
	if target == nil {
		t.Fatalf("未领取到任务 %s", jobID)
	}
	if err := st.MarkJobDispatched(ctx, target.ID, "w-ssh"); err != nil {
		t.Fatal(err)
	}
	return target
}

func confirmWithResult(t *testing.T, svc *Service, job *store.Job, final store.JobStatus, result json.RawMessage) {
	t.Helper()
	p := confirmParams(job, final)
	p.Result = result
	if _, err := svc.ConfirmReceipt(context.Background(), p); err != nil {
		t.Fatalf("确认回执: %v", err)
	}
}

func TestConfirmCreateRegistersSSHMaterial(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)

	var notified []uuid.UUID
	svc.SetSSHNotifier(func(_ context.Context, nodeID uuid.UUID) { notified = append(notified, nodeID) })

	res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	if err != nil {
		t.Fatal(err)
	}
	instID := *res.Job.TargetID
	// 受理（账户映射分配）即触发通知。
	if len(notified) != 1 || notified[0] != f.node {
		t.Fatalf("受理应触发节点通知: %+v", notified)
	}

	job := dispatchClaimed(t, st, res.Job.ID)
	line := testKeyLine(t)
	confirmWithResult(t, svc, job, store.JobSucceeded, hostKeyResult(t, "10.0.0.7", line))

	keys, err := st.ActiveInstanceHostKeys(ctx, instID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("创建成功应登记 Host Key: %+v %v", keys, err)
	}
	if keys[0].Algorithm != "ssh-ed25519" || !strings.HasPrefix(keys[0].FingerprintSHA256, "SHA256:") {
		t.Fatalf("Host Key 字段: %+v", keys[0])
	}
	addr, err := st.InstanceSSHAddress(ctx, instID)
	if err != nil || addr != "10.0.0.7" {
		t.Fatalf("SSH 地址: %q %v", addr, err)
	}
	if len(notified) != 2 {
		t.Fatalf("确认应再次触发通知: %+v", notified)
	}
}

func TestConfirmCreateFailedRevokesHostKeys(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	res, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
	if err != nil {
		t.Fatal(err)
	}
	instID := *res.Job.TargetID
	seedHostKeys(t, st, instID, testKeyLine(t))

	job := dispatchClaimed(t, st, res.Job.ID)
	confirmWithResult(t, svc, job, store.JobFailed, json.RawMessage(`{"cleaned":true}`))
	if activeKeyCount(t, st, instID) != 0 {
		t.Fatal("创建失败确认应撤销 Host Key")
	}
}

func TestRebuildConfirmRevokesHostKeys(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "stopped")
	seedHostKeys(t, st, inst, testKeyLine(t))
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionPower)

	res, err := svc.AcceptInstanceRebuild(ctx, f.user, inst, "")
	if err != nil {
		t.Fatal(err)
	}
	job := dispatchClaimed(t, st, res.Job.ID)
	confirmWithResult(t, svc, job, store.JobSucceeded, json.RawMessage(`{"rebuilt":true}`))
	if activeKeyCount(t, st, inst) != 0 {
		t.Fatal("重建确认应撤销旧 Host Key（新 Key 待下次启动登记）")
	}
}

func TestDeleteConfirmRevokesHostKeys(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "running")
	seedHostKeys(t, st, inst, testKeyLine(t))
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionInstanceDelete)

	res, err := svc.AcceptInstanceDelete(ctx, f.user, inst, "")
	if err != nil {
		t.Fatal(err)
	}
	job := dispatchClaimed(t, st, res.Job.ID)
	confirmWithResult(t, svc, job, store.JobSucceeded, json.RawMessage(`{"deleted":true}`))
	if activeKeyCount(t, st, inst) != 0 {
		t.Fatal("删除确认应撤销 Host Key")
	}
}

func TestPowerStartRegistersReinitKeys(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "stopped")
	oldLine := testKeyLine(t)
	seedHostKeys(t, st, inst, oldLine)
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionPower)

	res, err := svc.AcceptInstancePower(ctx, f.user, inst, PowerStart, "")
	if err != nil {
		t.Fatal(err)
	}
	job := dispatchClaimed(t, st, res.Job.ID)
	newLine := testKeyLine(t)
	confirmWithResult(t, svc, job, store.JobSucceeded, hostKeyResult(t, "10.0.0.9", newLine))

	keys, err := st.ActiveInstanceHostKeys(ctx, inst)
	if err != nil || len(keys) != 1 {
		t.Fatalf("启动应登记新 Host Key: %+v %v", keys, err)
	}
	if keys[0].PublicKey != newLine {
		t.Fatal("有效 Host Key 应为新密钥")
	}
	addr, _ := st.InstanceSSHAddress(ctx, inst)
	if addr != "10.0.0.9" {
		t.Fatalf("启动应刷新 SSH 地址: %q", addr)
	}
	// 旧密钥已撤销（历史行保留）。
	var revoked int
	if err := st.Pool().QueryRow(ctx,
		`SELECT count(*) FROM instance_host_keys WHERE instance_id=$1 AND status='revoked'`, inst).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked != 1 {
		t.Fatalf("旧密钥应撤销留档: %d", revoked)
	}
}

func TestPowerStopKeepsHostKeys(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	inst := mustInstance(t, st, f.project, f.node, "running")
	seedHostKeys(t, st, inst, testKeyLine(t))
	mustGrant(t, st, f.user, store.ScopeInstance, &inst, store.PermissionPower)

	res, err := svc.AcceptInstancePower(ctx, f.user, inst, PowerStop, "")
	if err != nil {
		t.Fatal(err)
	}
	job := dispatchClaimed(t, st, res.Job.ID)
	confirmWithResult(t, svc, job, store.JobSucceeded, json.RawMessage(`{"status":"Stopped"}`))
	if activeKeyCount(t, st, inst) != 1 {
		t.Fatal("停机不应撤销 Host Key（授权保持）")
	}
}
