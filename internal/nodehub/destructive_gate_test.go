package nodehub

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// F15 破坏性前置撤权门控接线：instance_delete/rebuild 分发前先经门控
//（撤下目标 SSH 配置并等待应用确认）；门控未放行不分发；门控失败按
// 确定未提交（ErrNotSubmitted）处置。非破坏性种类不经门控。

// recordingGate 记录门控调用；block 非 nil 时阻塞至释放。
type recordingGate struct {
	called chan uuid.UUID
	block  chan struct{}
	err    error
}

func (g *recordingGate) PrepareDestructive(ctx context.Context, job *store.Job) error {
	g.called <- *job.TargetID
	if g.block != nil {
		select {
		case <-g.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return g.err
}

// recvLoop 单一接收协程喂消息通道（避免多个 Recv 协程相互消费消息）。
func recvLoop(stream nodev1.NodeManagement_StreamClient) <-chan *nodev1.ControllerMessage {
	ch := make(chan *nodev1.ControllerMessage, 16)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				close(ch)
				return
			}
			ch <- msg
		}
	}()
	return ch
}

func expectNoMessage(t *testing.T, ch <-chan *nodev1.ControllerMessage, d time.Duration) {
	t.Helper()
	select {
	case msg, ok := <-ch:
		if ok {
			t.Fatalf("不应收到消息: %v", msg)
		}
	case <-time.After(d):
	}
}

func expectMessage(t *testing.T, ch <-chan *nodev1.ControllerMessage, d time.Duration) *nodev1.ControllerMessage {
	t.Helper()
	select {
	case msg, ok := <-ch:
		if !ok {
			t.Fatal("管理流已关闭")
		}
		return msg
	case <-time.After(d):
		t.Fatal("等待管理消息超时")
		return nil
	}
}

// seedDestructiveTarget 登记实例/Project/节点 SSH 材料（富化可通过），
// 返回实例 ID。createdJobID 供删除富化引用。
func seedDestructiveTarget(t *testing.T, st *store.Store, nodeID, createdJobID uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var userID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ('https://id.example.test', $1, $2) RETURNING id`,
		uuid.NewString(), "user-"+uuid.NewString()[:8]).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var projID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		nodeID, userID, "p-"+uuid.NewString()[:12]).Scan(&projID); err != nil {
		t.Fatal(err)
	}
	var instID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state, created_job_id)
		VALUES ($1, $2, $3, '{"image":{"source_id":"00000000-0000-0000-0000-000000000000","fingerprint":"fp","architecture":"x86_64"}}'::jsonb, 'stopped', $4)
		RETURNING id`,
		projID, nodeID, "inst-"+uuid.NewString()[:8], createdJobID).Scan(&instID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO node_ssh_material (node_id, client_public_key, host_public_key)
		VALUES ($1, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGTestKeyMaterial00000000000000000000000000', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGTestKeyMaterial00000000000000000000000000')
		ON CONFLICT (node_id) DO NOTHING`, nodeID); err != nil {
		t.Fatal(err)
	}
	return instID
}

func enqueueDestructive(t *testing.T, st *store.Store, nodeID, instID uuid.UUID, kind string) *store.Job {
	t.Helper()
	job, _, err := st.EnqueueJob(context.Background(), store.EnqueueJobParams{
		Kind:         kind,
		NodeID:       &nodeID,
		TargetKind:   "instance",
		TargetID:     &instID,
		Params:       json.RawMessage(`{}`),
		ResourceKeys: []string{"instance:" + instID.String()},
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	return job
}

func TestDestructiveGateBlocksDispatchUntilReleased(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	msgs := recvLoop(stream)

	gate := &recordingGate{called: make(chan uuid.UUID, 1), block: make(chan struct{})}
	f.hub.SetDestructiveGate(gate)

	job := enqueueDestructive(t, f.st, nodeID, uuid.New(), jobs.KindInstanceDelete)
	// 登记实例（created_job_id 引用本任务），回填任务目标。
	instID := seedDestructiveTarget(t, f.st, nodeID, job.ID)
	if _, err := f.st.Pool().Exec(context.Background(),
		`UPDATE jobs SET target_id=$2 WHERE id=$1`, job.ID, instID); err != nil {
		t.Fatal(err)
	}

	claimed, err := f.st.ClaimJobs(context.Background(), "w-gate", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v", err)
	}

	sendDone := make(chan error, 1)
	go func() {
		_, err := f.hub.Send(context.Background(), claimed[0])
		sendDone <- err
	}()

	// 门控被调用。
	select {
	case got := <-gate.called:
		if got != instID {
			t.Fatalf("门控目标不符: %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("门控未被调用")
	}
	// 门控未放行：节点不应收到任务分发。
	expectNoMessage(t, msgs, 300*time.Millisecond)
	// 放行门控 → 分发送达。
	close(gate.block)
	select {
	case err := <-sendDone:
		if err != nil {
			t.Fatalf("放行后分发应成功: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("放行后分发超时")
	}
	msg := expectMessage(t, msgs, 3*time.Second)
	if d := msg.GetTaskDispatch(); d == nil || d.GetJobId() != job.ID.String() {
		t.Fatalf("分发不符: %v", msg)
	}
}

func TestDestructiveGateFailureNotSubmitted(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	msgs := recvLoop(stream)

	gate := &recordingGate{called: make(chan uuid.UUID, 1), err: errors.New("撤权应用确认超时")}
	f.hub.SetDestructiveGate(gate)

	job := enqueueDestructive(t, f.st, nodeID, uuid.New(), jobs.KindInstanceRebuild)
	instID := seedDestructiveTarget(t, f.st, nodeID, job.ID)
	if _, err := f.st.Pool().Exec(context.Background(),
		`UPDATE jobs SET target_id=$2 WHERE id=$1`, job.ID, instID); err != nil {
		t.Fatal(err)
	}
	claimed, err := f.st.ClaimJobs(context.Background(), "w-gate", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v", err)
	}
	_, err = f.hub.Send(context.Background(), claimed[0])
	if !errors.Is(err, jobs.ErrNotSubmitted) {
		t.Fatalf("门控失败应 ErrNotSubmitted: %v", err)
	}
	// 未分发。
	expectNoMessage(t, msgs, 300*time.Millisecond)
}

func TestNonDestructiveSkipsGate(t *testing.T) {
	f := newFixture(t)
	srv := f.managementServer(t)
	nodeID := f.mustNode(t)
	cert, _ := f.nodeCert(t, nodeID)
	client := f.dial(t, srv, cert)
	stream, _ := openStream(t, client, nodeID, nil)
	msgs := recvLoop(stream)

	gate := &recordingGate{called: make(chan uuid.UUID, 1), err: errors.New("不应被调用")}
	f.hub.SetDestructiveGate(gate)

	job := f.enqueueJob(t, nodeID, nil) // instance_power
	f.claimAndDispatch(t, job)
	msg := expectMessage(t, msgs, 3*time.Second)
	if msg.GetTaskDispatch() == nil {
		t.Fatalf("非破坏性任务应直接分发: %v", msg)
	}
	select {
	case <-gate.called:
		t.Fatal("非破坏性种类不应经门控")
	default:
	}
}
