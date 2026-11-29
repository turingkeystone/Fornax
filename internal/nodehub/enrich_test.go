package nodehub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// F12-fix 分发富化：平台标识 → 节点执行字段逐项断言、缺失数据
// fail-closed（ErrNotSubmitted）、透传边界、管理流下发载荷。

const enrichTestKey = "ssh-ed25519 " + "QUJDREVG" + " node@sc"

// enrichFixture 布置富化所需目录：节点/用户/Project/池/实例（含创建任务
// 与期望配置）/关联卷/账户映射/节点 SSH 公钥。
type enrichFixture struct {
	f           *fixture
	node        uuid.UUID
	user        uuid.UUID
	project     uuid.UUID
	incusName   string
	pool        uuid.UUID
	poolName    string
	instance    uuid.UUID
	instName    string
	creationJob uuid.UUID
	volume      uuid.UUID
	volumeName  string
	fingerprint string
}

func newEnrichFixture(t *testing.T) *enrichFixture {
	t.Helper()
	ctx := context.Background()
	f := newFixture(t)
	st := f.st
	ef := &enrichFixture{
		f:           f,
		node:        f.mustNode(t),
		incusName:   "p-" + uuid.NewString()[:12],
		poolName:    "pool-" + uuid.NewString()[:8],
		instName:    "inst-" + uuid.NewString()[:8],
		volumeName:  "vol-" + uuid.NewString()[:8],
		fingerprint: strings.Repeat("ab", 32),
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ('https://id.example.test', $1, 'alice') RETURNING id`, uuid.NewString()).Scan(&ef.user); err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		ef.node, ef.user, ef.incusName).Scan(&ef.project); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO storage_pools (node_id, name, driver, is_default_root)
		VALUES ($1, $2, 'zfs', true) RETURNING id`, ef.node, ef.poolName).Scan(&ef.pool); err != nil {
		t.Fatalf("创建池: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO jobs (kind, node_id, target_kind, status)
		VALUES ('instance_create', $1, 'instance', 'succeeded') RETURNING id`, ef.node).Scan(&ef.creationJob); err != nil {
		t.Fatalf("创建原创建任务: %v", err)
	}
	cfg := map[string]any{
		"image":              map[string]any{"source_id": uuid.NewString(), "fingerprint": ef.fingerprint, "architecture": "x86_64"},
		"cpu_limit":          2,
		"memory_limit_bytes": 1073741824,
		"root_disk":          map[string]any{"pool_id": ef.pool, "size_bytes": 10737418240},
	}
	cfgJSON, _ := json.Marshal(cfg)
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state, created_job_id)
		VALUES ($1, $2, $3, $4::jsonb, 'running', $5) RETURNING id`,
		ef.project, ef.node, ef.instName, cfgJSON, ef.creationJob).Scan(&ef.instance); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state, attached_instance_id)
		VALUES ($1, $2, $3, $4, 1073741824, 'attached', $5) RETURNING id`,
		ef.project, ef.node, ef.pool, ef.volumeName, ef.instance).Scan(&ef.volume); err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO linux_accounts (node_id, user_id, username, uid, gid)
		VALUES ($1, $2, 'alice', 10000, 10000)`, ef.node, ef.user); err != nil {
		t.Fatalf("创建账户映射: %v", err)
	}
	ef.registerSSHKey(t, enrichTestKey)
	return ef
}

func (ef *enrichFixture) registerSSHKey(t *testing.T, key string) {
	t.Helper()
	if _, err := ef.f.st.Pool().Exec(context.Background(), `
		INSERT INTO node_ssh_material (node_id, client_public_key, host_public_key)
		VALUES ($1, $2, $2)
		ON CONFLICT (node_id) DO UPDATE SET client_public_key = EXCLUDED.client_public_key`,
		ef.node, key); err != nil {
		t.Fatalf("登记节点 SSH 公钥: %v", err)
	}
}

func (ef *enrichFixture) createJobParams(t *testing.T) json.RawMessage {
	t.Helper()
	raw := map[string]any{
		"project_id": ef.project,
		"name":       ef.instName,
		"image":      map[string]any{"source_id": uuid.NewString(), "fingerprint": ef.fingerprint, "architecture": "x86_64"},
		"volume_id":  ef.volume,
		"root_disk":  map[string]any{"size_bytes": 10737418240},
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("序列化受理参数: %v", err)
	}
	return b
}

func (ef *enrichFixture) enqueue(t *testing.T, kind string, params json.RawMessage, targetID *uuid.UUID) *store.Job {
	t.Helper()
	job, _, err := ef.f.st.EnqueueJob(context.Background(), store.EnqueueJobParams{
		Kind:       kind,
		NodeID:     &ef.node,
		TargetKind: "instance",
		TargetID:   targetID,
		Params:     params,
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	return job
}

func TestEnrichCreateFields(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)
	job := ef.enqueue(t, jobs.KindInstanceCreate, ef.createJobParams(t), &ef.instance)

	raw, err := EnrichJobParams(ctx, ef.f.st, job)
	if err != nil {
		t.Fatalf("富化: %v", err)
	}
	var p execCreateParams
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("解析执行参数: %v", err)
	}
	if p.InstanceID != ef.instance.String() || p.Project != ef.incusName || p.Name != ef.instName {
		t.Fatalf("标识解析不符: %+v", p)
	}
	if p.ImageFingerprint != ef.fingerprint || p.RootDiskPool != ef.poolName || p.RootDiskSizeBytes != 10737418240 {
		t.Fatalf("镜像/根盘解析不符: %+v", p)
	}
	if p.CPULimit != 2 || p.MemoryLimitBytes != 1073741824 {
		t.Fatalf("上限解析不符: %+v", p)
	}
	if p.Volume == nil || p.Volume.Pool != ef.poolName || p.Volume.Name != ef.volumeName || p.Volume.VolumeID != ef.volume.String() {
		t.Fatalf("卷解析不符: %+v", p.Volume)
	}
	if p.Account.Username != "alice" || p.Account.UID != 10000 || p.Account.GID != 10000 {
		t.Fatalf("账户映射解析不符: %+v", p.Account)
	}
	if p.NodeSSHPublicKey != enrichTestKey {
		t.Fatalf("节点 SSH 公钥不符: %q", p.NodeSSHPublicKey)
	}
}

func TestEnrichDeletePowerRebuildFields(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)

	// delete：creation_job_id + 卷引用。
	del := ef.enqueue(t, jobs.KindInstanceDelete, json.RawMessage(`{}`), &ef.instance)
	raw, err := EnrichJobParams(ctx, ef.f.st, del)
	if err != nil {
		t.Fatalf("delete 富化: %v", err)
	}
	var dp execCleanupParams
	if err := json.Unmarshal(raw, &dp); err != nil {
		t.Fatalf("解析 delete 参数: %v", err)
	}
	if dp.InstanceID != ef.instance.String() || dp.Project != ef.incusName || dp.Name != ef.instName ||
		dp.CreationJobID != ef.creationJob.String() {
		t.Fatalf("delete 标识解析不符: %+v", dp)
	}
	if dp.Volume == nil || dp.Volume.Pool != ef.poolName || dp.Volume.Name != ef.volumeName {
		t.Fatalf("delete 卷解析不符: %+v", dp.Volume)
	}

	// power：action 透传 + 标识/卷解析。
	pow := ef.enqueue(t, jobs.KindInstancePower, json.RawMessage(`{"action":"stop"}`), &ef.instance)
	raw, err = EnrichJobParams(ctx, ef.f.st, pow)
	if err != nil {
		t.Fatalf("power 富化: %v", err)
	}
	var pp execPowerParams
	if err := json.Unmarshal(raw, &pp); err != nil {
		t.Fatalf("解析 power 参数: %v", err)
	}
	if pp.Action != "stop" || pp.InstanceID != ef.instance.String() || pp.Project != ef.incusName || pp.Name != ef.instName {
		t.Fatalf("power 解析不符: %+v", pp)
	}
	if pp.Volume == nil || pp.Volume.Name != ef.volumeName {
		t.Fatalf("power 卷解析不符: %+v", pp.Volume)
	}

	// rebuild：原镜像指纹取期望配置。
	rb := ef.enqueue(t, jobs.KindInstanceRebuild, json.RawMessage(`{}`), &ef.instance)
	raw, err = EnrichJobParams(ctx, ef.f.st, rb)
	if err != nil {
		t.Fatalf("rebuild 富化: %v", err)
	}
	var rp execRebuildParams
	if err := json.Unmarshal(raw, &rp); err != nil {
		t.Fatalf("解析 rebuild 参数: %v", err)
	}
	if rp.ImageFingerprint != ef.fingerprint || rp.InstanceID != ef.instance.String() ||
		rp.Project != ef.incusName || rp.Name != ef.instName {
		t.Fatalf("rebuild 解析不符: %+v", rp)
	}
	if rp.Volume == nil || rp.Volume.Name != ef.volumeName {
		t.Fatalf("rebuild 卷解析不符: %+v", rp.Volume)
	}
}

func TestEnrichFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("节点SSH公钥缺失", func(t *testing.T) {
		ef := newEnrichFixture(t)
		if _, err := ef.f.st.Pool().Exec(ctx, `DELETE FROM node_ssh_material WHERE node_id = $1`, ef.node); err != nil {
			t.Fatalf("删除公钥: %v", err)
		}
		job := ef.enqueue(t, jobs.KindInstanceCreate, ef.createJobParams(t), &ef.instance)
		_, err := EnrichJobParams(ctx, ef.f.st, job)
		if err == nil || !strings.Contains(err.Error(), "node_ssh_material") {
			t.Fatalf("公钥缺失应 fail-closed 并指明来源，得到 %v", err)
		}
		// 分发链路包装为 ErrNotSubmitted（确定未提交 → 取消）。
		srv := ef.f.managementServer(t)
		cert, _ := ef.f.nodeCert(t, ef.node)
		client := ef.f.dial(t, srv, cert)
		openStream(t, client, ef.node, nil)
		claimed, err := ef.f.st.ClaimJobs(ctx, "w", 1, time.Minute)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("领取: %v n=%d", err, len(claimed))
		}
		if _, err := ef.f.hub.Send(ctx, claimed[0]); !errors.Is(err, jobs.ErrNotSubmitted) {
			t.Fatalf("富化失败应 ErrNotSubmitted，得到 %v", err)
		}
	})

	t.Run("节点SSH公钥非法", func(t *testing.T) {
		ef := newEnrichFixture(t)
		for _, key := range []string{
			"ssh-ed25519",                    // 缺 base64
			"ssh-ed25519 !!!!",               // base64 非法
			"command=\"x\" ssh-ed25519 QUJD", // options 注入
			"ssh-ed25519 QUJD\nssh-rsa QUJD", // 多行
			"unknown-type QUJD",              // 类型不在白名单
		} {
			ef.registerSSHKey(t, key)
			job := ef.enqueue(t, jobs.KindInstanceCreate, ef.createJobParams(t), &ef.instance)
			if _, err := EnrichJobParams(ctx, ef.f.st, job); err == nil {
				t.Fatalf("非法公钥 %q 应拒绝", key)
			}
		}
	})

	t.Run("账户映射缺失", func(t *testing.T) {
		ef := newEnrichFixture(t)
		if _, err := ef.f.st.Pool().Exec(ctx, `DELETE FROM linux_accounts WHERE node_id = $1`, ef.node); err != nil {
			t.Fatalf("删除映射: %v", err)
		}
		job := ef.enqueue(t, jobs.KindInstanceCreate, ef.createJobParams(t), &ef.instance)
		_, err := EnrichJobParams(ctx, ef.f.st, job)
		if err == nil || !strings.Contains(err.Error(), "linux_accounts") {
			t.Fatalf("映射缺失应 fail-closed 并指明来源，得到 %v", err)
		}
	})

	t.Run("删除无创建任务记录", func(t *testing.T) {
		ef := newEnrichFixture(t)
		if _, err := ef.f.st.Pool().Exec(ctx, `UPDATE instances SET created_job_id = NULL WHERE id = $1`, ef.instance); err != nil {
			t.Fatalf("清空创建任务: %v", err)
		}
		job := ef.enqueue(t, jobs.KindInstanceDelete, json.RawMessage(`{}`), &ef.instance)
		_, err := EnrichJobParams(ctx, ef.f.st, job)
		if err == nil || !strings.Contains(err.Error(), "creation_job_id") {
			t.Fatalf("无创建任务记录应拒绝，得到 %v", err)
		}
	})

	t.Run("期望配置无根盘池", func(t *testing.T) {
		ef := newEnrichFixture(t)
		if _, err := ef.f.st.Pool().Exec(ctx,
			`UPDATE instances SET desired_config = '{"image":{"fingerprint":"`+ef.fingerprint+`"}}'::jsonb WHERE id = $1`, ef.instance); err != nil {
			t.Fatalf("更新期望配置: %v", err)
		}
		job := ef.enqueue(t, jobs.KindInstanceCreate, ef.createJobParams(t), &ef.instance)
		if _, err := EnrichJobParams(ctx, ef.f.st, job); err == nil {
			t.Fatal("无根盘池记录应拒绝")
		}
	})

	t.Run("跨节点拒绝", func(t *testing.T) {
		ef := newEnrichFixture(t)
		other := ef.f.mustNode(t)
		job, _, err := ef.f.st.EnqueueJob(ctx, store.EnqueueJobParams{
			Kind: jobs.KindInstancePower, NodeID: &other, TargetKind: "instance",
			TargetID: &ef.instance, Params: json.RawMessage(`{"action":"stop"}`),
		})
		if err != nil {
			t.Fatalf("EnqueueJob: %v", err)
		}
		if _, err := EnrichJobParams(ctx, ef.f.st, job); err == nil {
			t.Fatal("实例不属于目标节点应拒绝")
		}
	})

	t.Run("未知启停动作", func(t *testing.T) {
		ef := newEnrichFixture(t)
		job := ef.enqueue(t, jobs.KindInstancePower, json.RawMessage(`{"action":"hibernate"}`), &ef.instance)
		if _, err := EnrichJobParams(ctx, ef.f.st, job); err == nil {
			t.Fatal("未知动作应拒绝")
		}
	})
}

func TestEnrichPassthrough(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)

	// 非 F12/F13 执行面种类原样透传，不伪造执行参数（F13 种类富化见
	// TestEnrichF13*；ssh_apply 经 SSHApply 消息下发，不经 Execute 富化）。
	otherParams := json.RawMessage(`{"version":3}`)
	otherJob := ef.enqueue(t, "ssh_apply", otherParams, &ef.instance)
	raw, err := EnrichJobParams(ctx, ef.f.st, otherJob)
	if err != nil || string(raw) != string(otherJob.Params) {
		t.Fatalf("非执行面种类应原样透传: %s %v", raw, err)
	}

	// 无目标任务透传（Executor 对缺失节点本地字段 fail-closed）。
	noTarget := ef.enqueue(t, jobs.KindInstancePower, json.RawMessage(`{"action":"start"}`), nil)
	raw, err = EnrichJobParams(ctx, ef.f.st, noTarget)
	if err != nil || string(raw) != string(noTarget.Params) {
		t.Fatalf("无目标任务应透传: %s %v", raw, err)
	}
}

func TestDispatchCarriesEnrichedParams(t *testing.T) {
	ef := newEnrichFixture(t)
	srv := ef.f.managementServer(t)
	cert, _ := ef.f.nodeCert(t, ef.node)
	client := ef.f.dial(t, srv, cert)
	stream, _ := openStream(t, client, ef.node, nil)

	job := ef.enqueue(t, jobs.KindInstanceCreate, ef.createJobParams(t), &ef.instance)
	ef.f.claimAndDispatch(t, job)

	msg := recvMessage(t, stream, 3*time.Second)
	dispatch := msg.GetTaskDispatch()
	if dispatch == nil || dispatch.GetJobId() != job.ID.String() || dispatch.GetKind() != jobs.KindInstanceCreate {
		t.Fatalf("任务分发不符: %v", msg)
	}
	var p execCreateParams
	if err := json.Unmarshal(dispatch.GetParams(), &p); err != nil {
		t.Fatalf("下发参数应为节点执行参数: %v（%s）", err, dispatch.GetParams())
	}
	if p.Project != ef.incusName || p.Account.Username != "alice" || p.Account.UID != 10000 ||
		p.NodeSSHPublicKey != enrichTestKey || p.RootDiskPool != ef.poolName {
		t.Fatalf("下发富化字段不符: %+v", p)
	}
	if dispatch.GetConfigVersion() != 1 {
		t.Fatalf("配置版本应取库内当前值: %d", dispatch.GetConfigVersion())
	}
	// 期望变更原样下发（受理定稿内容，含账户映射；本夹具直接 EnqueueJob，
	// 此处断言传输不改写 desired_changes）。
	if string(dispatch.GetDesiredChanges()) != string(job.DesiredChanges) {
		t.Fatalf("期望变更应原样下发: %s vs %s", dispatch.GetDesiredChanges(), job.DesiredChanges)
	}
}

// 富化用 SSH 公钥须为合法 base64（上方常量保持可解码）。
func TestEnrichTestKeyValid(t *testing.T) {
	fields := strings.Fields(enrichTestKey)
	if _, err := base64.StdEncoding.DecodeString(fields[1]); err != nil {
		t.Fatalf("测试公钥 base64 非法: %v", err)
	}
}

// TestEnrichProjectProvisionPassthrough project_provision 受理参数即节点
// 执行参数（internal_id/limits_containers/允许清单均为节点本地标识），
// 富化原样透传，不改写。
func TestEnrichProjectProvisionPassthrough(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)
	params := json.RawMessage(`{"internal_id":"` + ef.user.String() + `","limits_containers":5,` +
		`"allowed_storage_pools":["` + ef.poolName + `"],"allowed_networks":["scbr0"]}`)
	job, _, err := ef.f.st.EnqueueJob(ctx, store.EnqueueJobParams{
		Kind:       jobs.KindProjectProvision,
		NodeID:     &ef.node,
		TargetKind: "project",
		TargetID:   &ef.project,
		Params:     params,
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	raw, err := EnrichJobParams(ctx, ef.f.st, job)
	if err != nil {
		t.Fatalf("project_provision 富化: %v", err)
	}
	// jsonb 落库会规整键序/空白，按解析后的 JSON 值断言透传不改写。
	var want, got map[string]any
	if err := json.Unmarshal(params, &want); err != nil {
		t.Fatalf("解析期望参数: %v", err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析透传参数: %v", err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("project_provision 参数应原样透传: %s vs %s", raw, params)
	}
}
