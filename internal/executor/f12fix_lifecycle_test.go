package executor

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

// F12 复查修复验证测试（生命周期执行面：M5/M6/M7/M8/M9/M10/M12）。

// TestM10VolumeUsedByExactMatch 卷 UsedBy 核验须精确比对实例名路径段与
// project 查询参数（官方 URL 格式 /1.0/instances/<name>?project=<project>，
// default project 省略参数，cmd/incusd/storage_volumes_utils.go:125、
// shared/api/url.go:54-62）。修复前：前缀匹配放行前缀同名（inst-life-2）
// 与跨 Project 同名实例，一卷一实例守卫失效（设计 §6.3）。
func TestM10VolumeUsedByExactMatch(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	vol := &VolumeRef{Pool: "pool-a", Name: "home-vol"}

	cases := []struct {
		name    string
		usedBy  []string
		wantErr bool
	}{
		{"空", nil, false},
		{"本实例精确匹配", []string{"/1.0/instances/inst-life?project=" + testProject}, false},
		{"前缀同名实例", []string{"/1.0/instances/inst-life-2?project=" + testProject}, true},
		{"跨Project同名", []string{"/1.0/instances/inst-life?project=other"}, true},
		{"其他对象", []string{"/1.0/profiles/default?project=" + testProject}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.mu.Lock()
			f.volumes["pool-a"][0].UsedBy = c.usedBy
			f.mu.Unlock()
			err := e.verifyVolumeForCreate(ctx, testProject, "inst-life", vol)
			if c.wantErr && err == nil {
				t.Fatalf("M10：UsedBy=%v 应拒绝（前缀/跨 Project 误判）", c.usedBy)
			}
			if !c.wantErr && err != nil {
				t.Fatalf("UsedBy=%v 应放行: %v", c.usedBy, err)
			}
		})
	}
	// default project 省略 project 参数：本实例 URL 无查询参数亦放行。
	t.Run("default省略project", func(t *testing.T) {
		f.mu.Lock()
		f.volumes["pool-a"] = append(f.volumes["pool-a"], api.StorageVolume{
			StorageVolumePut: api.StorageVolumePut{Config: map[string]string{}},
			Name:             "home-def", Type: "custom", ContentType: "filesystem", Project: "default",
			UsedBy: []string{"/1.0/instances/inst-life"},
		})
		f.mu.Unlock()
		if err := e.verifyVolumeForCreate(ctx, "default", "inst-life", &VolumeRef{Pool: "pool-a", Name: "home-def"}); err != nil {
			t.Fatalf("default project 本实例应放行: %v", err)
		}
	})
}

// TestM12SSHDIncludeTopLevelOnly 主配置 Include 核验须逐行解析顶层非注释
// Include：被注释或 Match 块内的 Include 不算数（drop-in 不被 sshd 加载，
// 镜像默认配置可能允许密码登录）。修复前：子串匹配命中即跳过回写。
func TestM12SSHDIncludeTopLevelOnly(t *testing.T) {
	cases := []struct {
		name        string
		main        string
		wantPrepend bool
	}{
		{"注释Include", "#Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n", true},
		{"Match块内Include", "Match User bob\n    Include /etc/ssh/sshd_config.d/*.conf\n", true},
		{"无Include", "PasswordAuthentication yes\n", true},
		{"顶层Include", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n", false},
		{"大小写关键字", "include /etc/ssh/sshd_config.d/*.conf\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			f.addInstance(api.Instance{
				InstancePut: api.InstancePut{Config: map[string]string{}},
				Name:        "inst-sshd", Project: testProject, Type: "container",
				Status: "Running", StatusCode: api.Running,
			}, nil)
			f.mu.Lock()
			f.files[testProject+"/inst-sshd"] = map[string]fakeFile{
				"/usr/sbin/sshd":       {content: []byte("bin"), mode: 0o755},
				"/etc/ssh/sshd_config": {content: []byte(c.main), mode: 0o644},
			}
			f.mu.Unlock()
			if err := e.ensureSSHD(context.Background(), testProject, "inst-sshd"); err != nil {
				t.Fatalf("ensureSSHD: %v", err)
			}
			got := string(f.fileContent(testProject, "inst-sshd", "/etc/ssh/sshd_config"))
			hasActive := strings.HasPrefix(got, sshdIncludeLine+"\n")
			if c.wantPrepend && !hasActive {
				t.Fatalf("M12：顶层 Include 缺失须置首行回写（实际 %q）", got)
			}
			if !c.wantPrepend && got != c.main {
				t.Fatalf("已有顶层 Include 不应改写主配置: %q", got)
			}
		})
	}
}

// TestM9CleanupStepsPersisted 创建失败自动清理的步骤与删除操作 ID 须落
// 最终执行记录。修复前：cleanupCreated 另读记录副本写步骤，外层 finish
// 以原 rec 覆盖回写 → 清理步骤/删除操作 ID 丢失（规格 §4/§5）。
func TestM9CleanupStepsPersisted(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	f.mu.Lock()
	f.execFn = func(project, name string, cmd []string) (int, string, string) {
		if cmd[0] == "useradd" {
			return 1, "", "useradd failed (simulated)"
		}
		return f.defaultExec(project, name, cmd)
	}
	f.mu.Unlock()
	p := testCreateParams()
	jobID := uuid.NewString()
	out := e.CreateInstance(context.Background(), jobID, p, 1)
	if out.Status != StatusFailed {
		t.Fatalf("初始化失败应 FAILED: %+v", out)
	}
	rec, err := e.store.Execution(jobID)
	if err != nil || rec == nil {
		t.Fatalf("读取记录: %v", err)
	}
	var steps []ExecutionStep
	_ = json.Unmarshal(rec.Steps, &steps)
	var sawOwnership, sawDelete bool
	for _, s := range steps {
		if s.Step == "ownership" && s.OK {
			sawOwnership = true
		}
		if s.Step == "delete" && s.OK {
			sawDelete = true
		}
	}
	if !sawOwnership || !sawDelete {
		t.Fatalf("M9：最终记录丢失清理步骤（ownership=%v delete=%v）: %s", sawOwnership, sawDelete, rec.Steps)
	}
	// 删除操作 ID 须保留（恢复核验依据）：与 fake 删除操作一致。
	f.mu.Lock()
	deleteOp := f.lastDeleteOpID
	f.mu.Unlock()
	if deleteOp == "" || rec.OperationID != deleteOp {
		t.Fatalf("M9：最终记录操作 ID 应为删除操作（rec=%q delete=%q）", rec.OperationID, deleteOp)
	}
}

// TestM5RebuildRegistrationUncertain 重建后置元数据登记的传输错误属
// 结果不明，须保留 RUNNING 待对账。修复前：一律 FAILED（init_state 仍
// ready，下次启动跳过补做初始化，根盘已替换但无账户/公钥）。
func TestM5RebuildRegistrationUncertain(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	if out := e.CreateInstance(ctx, uuid.NewString(), p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建前置: %+v", out)
	}
	if out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, Action: "stop", Volume: p.Volume,
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("停机前置: %+v", out)
	}
	// 登记提交（PUT 实例配置）注入传输错误（断连）。
	f.mu.Lock()
	f.instancePutReset = true
	f.mu.Unlock()
	out := e.RebuildInstance(ctx, uuid.NewString(), RebuildParams{
		InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, ImageFingerprint: testFingerprint, Volume: p.Volume,
	}, 1)
	if out.Status != StatusRunning {
		t.Fatalf("M5：登记传输错误应保留 RUNNING（结果不明）: %+v", out)
	}
	if !out.Submitted {
		t.Fatal("重建已提交，submitted 应为 true")
	}
}

// TestM6RejectNonPositiveConfigVersion power/rebuild 入口须拒绝
// configVersion<=0（分发读库失败/缺省字段携带 0 时不得跳过核验并清零
// 元数据版本链）。修复前：VerifyConfigVersion expected=0 跳过，rebuild
// 随后把元数据版本写为 0。
func TestM6RejectNonPositiveConfigVersion(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	jobID := uuid.NewString()
	if out := e.CreateInstance(ctx, jobID, p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建前置: %+v", out)
	}
	// 停机供 rebuild/power 前置。
	if out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, Action: "stop", Volume: p.Volume,
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("停机前置: %+v", out)
	}
	for _, cv := range []int64{0, -1} {
		rp := RebuildParams{InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, ImageFingerprint: testFingerprint, Volume: p.Volume}
		out := e.RebuildInstance(ctx, uuid.NewString(), rp, cv)
		if out.Status != StatusFailed || out.Submitted {
			t.Fatalf("M6：rebuild config_version=%d 应入口拒绝（实际 %+v）", cv, out)
		}
		pp := PowerParams{InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, Action: "start", Volume: p.Volume}
		out = e.PowerInstance(ctx, uuid.NewString(), pp, cv)
		if out.Status != StatusFailed || out.Submitted {
			t.Fatalf("M6：power config_version=%d 应入口拒绝（实际 %+v）", cv, out)
		}
	}
	// 元数据版本链未被清零。
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		t.Fatalf("读取实例: %v", err)
	}
	if inst.Config[MetaConfigVersion] != "1" {
		t.Fatalf("M6：元数据版本被破坏: %q", inst.Config[MetaConfigVersion])
	}
}

// TestM7ReplayFailClosedOnStoreError 幂等辨别对本地库错误 fail-closed：
// 读库失败不得视同无记录继续执行（删除/重建等破坏性操作禁止重提交）。
// 修复前：replayOutcome err→nil → 继续执行（库故障窗口内重复执行破坏性
// 操作）并覆盖既有记录。
func TestM7ReplayFailClosedOnStoreError(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	// 既有终态删除记录（正常重放应返回既有结果）。
	jobID := uuid.NewString()
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID, Kind: KindInstanceDelete, Status: StatusSucceeded, Submitted: true,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	// 关闭本地库模拟读库故障。
	if err := e.store.Close(); err != nil {
		t.Fatalf("关闭库: %v", err)
	}
	out := e.CleanupCreatedInstance(context.Background(), jobID, CleanupParams{
		Project: testProject, Name: "inst-life", CreationJobID: uuid.NewString(),
	})
	if out == nil || out.Status != StatusRunning {
		t.Fatalf("M7：读库失败应返回 RUNNING 错误回执拒绝执行（实际 %+v）", out)
	}
	if out.Error == "" {
		t.Fatal("M7：拒绝回执须携带读库失败原因")
	}
}

// TestM8SaveExpectedFailureNoCleanup 期望快照本地登记失败不得按明确失败
// 清理已完整初始化的健康实例（规格 §5 明确失败枚举不含本地存储失败）。
// 修复前：saveExpected 失败硬编码 uncertain=false → createFailure 清理。
// 注入：独立库句柄删除 expected_configs 表（执行记录表仍可写，模拟期望
// 快照写路径的本地存储故障）。
func TestM8SaveExpectedFailureNoCleanup(t *testing.T) {
	f := newFakeIncus(t)
	seedLifecycle(f)
	dir := t.TempDir()
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	dbPath := filepath.Join(dir, "executor.db")
	store, err := openStore(dbPath)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer store.Close()
	inv := newInventoryManager(client, store, time.Hour)
	e := &Executor{
		cfg: Config{InventoryInterval: time.Hour}, client: client, store: store,
		locks: NewLockManager(inv.metaLookup), inv: inv,
	}
	// 破坏期望快照表（本地存储故障注入）。
	other, err := openStore(dbPath)
	if err != nil {
		t.Fatalf("openStore 2: %v", err)
	}
	if _, err := other.db.Exec("DROP TABLE expected_configs"); err != nil {
		t.Fatalf("注入故障: %v", err)
	}
	other.Close()

	p := testCreateParams()
	jobID := uuid.NewString()
	out := e.CreateInstance(context.Background(), jobID, p, 1)
	if out.Status == StatusSucceeded {
		t.Fatalf("期望快照登记失败不应报成功: %+v", out)
	}
	// 健康实例不得被清理（本地存储失败不在 §5 明确失败枚举内）。
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst == nil {
		t.Fatal("M8：本地库故障致健康实例被误删")
	}
	if inst.Config[MetaInitState] != InitReady {
		t.Fatalf("实例应已完整初始化: %+v", inst.Config)
	}
}
