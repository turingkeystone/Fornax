package executor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
)

// F12 实例生命周期测试（fake Incus REST，不依赖真实 Incus；覆盖见
// docs/specs/F12-instance-lifecycle.md §14）。

const testProject = "fornax-u-a"
const testFingerprint = "abababababababababababababababababababababababababababababababab"

func testNodeKey() string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("test-node-ssh-client-key-material")) + " node@sc"
}

// seedLifecycle 播种池/卷/镜像（创建前置）。
func seedLifecycle(f *fakeIncus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pools = []api.StoragePool{{Name: "pool-a", Driver: "zfs", Status: "Created"}}
	f.volumes["pool-a"] = []api.StorageVolume{
		{StorageVolumePut: api.StorageVolumePut{Config: map[string]string{"size": "10GiB"}},
			Name: "home-vol", Type: "custom", ContentType: "filesystem", Project: testProject},
	}
	f.images[testFingerprint] = &api.Image{Fingerprint: testFingerprint, Architecture: "x86_64"}
}

func testCreateParams() CreateInstanceParams {
	return CreateInstanceParams{
		InstanceID:        uuid.NewString(),
		Project:           testProject,
		Name:              "inst-life",
		ImageFingerprint:  testFingerprint,
		CPULimit:          2,
		MemoryLimitBytes:  1024 * 1024 * 1024,
		RootDiskPool:      "pool-a",
		RootDiskSizeBytes: 10 * 1024 * 1024 * 1024,
		Volume:            &VolumeRef{Pool: "pool-a", Name: "home-vol", VolumeID: uuid.NewString()},
		Account:           AccountMapping{Username: "alice", UID: 1000, GID: 1000},
		NodeSSHPublicKey:  testNodeKey(),
	}
}

// TestCreateFullSequence 创建全序列：元数据/非依赖挂载/独立映射/账户/
// SSH/Host 公钥/执行记录/期望快照/幂等重放。
func TestCreateFullSequence(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	jobID := uuid.NewString()

	out := e.CreateInstance(ctx, jobID, p, 1)
	if out.Status != StatusSucceeded || !out.Submitted {
		t.Fatalf("创建应成功: %+v", out)
	}

	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst == nil {
		t.Fatal("实例未创建")
	}
	if inst.StatusCode != api.Running || inst.Type != "container" {
		t.Fatalf("实例应运行中容器: %+v", inst)
	}
	// 元数据断言。
	for k, want := range map[string]string{
		MetaInstanceID: p.InstanceID, MetaJobID: jobID, MetaConfigVersion: "1",
		MetaImageFingerprint: testFingerprint, MetaInitState: InitReady,
		MetaAccount: "alice:1000:1000", MetaNodeSSHPubkey: p.NodeSSHPublicKey,
		"security.idmap.isolated": "true",
		"limits.cpu":              "2",
		"limits.memory":           "1073741824",
	} {
		if inst.Config[k] != want {
			t.Fatalf("元数据/配置 %s = %q，期望 %q", k, inst.Config[k], want)
		}
	}
	// 非依赖挂载参数断言（disk pool+source 引用独立卷，path=/home）。
	home := inst.Devices["home"]
	if home["type"] != "disk" || home["pool"] != "pool-a" || home["source"] != "home-vol" || home["path"] != "/home" {
		t.Fatalf("/home 非依赖挂载参数错误: %v", home)
	}
	root := inst.Devices["root"]
	if root["pool"] != "pool-a" || root["path"] != "/" || root["size"] != "10737418240" {
		t.Fatalf("根盘设备错误: %v", root)
	}
	// 受管 NIC 断言（F17，设计 §8.1）：同桥受管 NIC + 端口隔离/防伪三键。
	nic := inst.Devices["eth0"]
	for k, want := range map[string]string{
		"type": "nic", "network": DefaultNetworkBridge,
		"security.port_isolation": "true",
		"security.ipv4_filtering": "true",
		"security.mac_filtering":  "true",
	} {
		if nic[k] != want {
			t.Fatalf("受管 NIC %s = %q，期望 %q（设备: %v）", k, nic[k], want, nic)
		}
	}

	// exec 白名单断言：全部命令在白名单内，useradd/groupadd 固定参数。
	calls := f.execCallLog()
	if len(calls) == 0 {
		t.Fatal("应有初始化 exec 调用")
	}
	var sawUseradd, sawGroupadd bool
	for _, c := range calls {
		if !execWhitelist[c.Command[0]] {
			t.Fatalf("exec 命令不在白名单: %v", c.Command)
		}
		for _, arg := range c.Command {
			if strings.ContainsAny(arg, ";&|$`") {
				t.Fatalf("exec 参数含元字符: %v", c.Command)
			}
		}
		if c.Command[0] == "useradd" {
			sawUseradd = true
			joined := strings.Join(c.Command, " ")
			if !strings.Contains(joined, "--uid 1000") || !strings.Contains(joined, "--gid 1000") ||
				!strings.Contains(joined, "--home-dir /home/alice") || strings.Contains(joined, "-G") {
				t.Fatalf("useradd 固定参数错误（无 sudo 组）: %v", c.Command)
			}
		}
		if c.Command[0] == "groupadd" {
			sawGroupadd = true
		}
	}
	if !sawUseradd || !sawGroupadd {
		t.Fatal("应执行 groupadd/useradd")
	}

	// authorized_keys：仅本节点公钥，属主/权限正确。
	ak := f.fileContent(testProject, p.Name, "/home/alice/.ssh/authorized_keys")
	if string(ak) != p.NodeSSHPublicKey+"\n" {
		t.Fatalf("authorized_keys 应仅含本节点公钥: %q", ak)
	}
	uid, gid, mode, ok := f.fileMeta(testProject, p.Name, "/home/alice/.ssh/authorized_keys")
	if !ok || uid != 1000 || gid != 1000 || mode != 0o600 {
		t.Fatalf("authorized_keys 属主/权限错误: %d:%d %o", uid, gid, mode)
	}
	// sshd 配置：仅公钥、禁 root、禁密码。
	dropIn := string(f.fileContent(testProject, p.Name, sshdDropInPath))
	for _, want := range []string{"PermitRootLogin no", "PasswordAuthentication no", "AuthenticationMethods publickey", "PubkeyAuthentication yes"} {
		if !strings.Contains(dropIn, want) {
			t.Fatalf("sshd drop-in 缺 %q: %s", want, dropIn)
		}
	}
	mainCfg := string(f.fileContent(testProject, p.Name, "/etc/ssh/sshd_config"))
	if !strings.Contains(mainCfg, sshdIncludeLine) {
		t.Fatalf("sshd_config 应含 Include: %s", mainCfg)
	}

	// 结果含 Host 公钥。
	var result struct {
		HostKeys []HostKey `json:"host_public_keys"`
		Status   string    `json:"status"`
	}
	if err := json.Unmarshal(out.Result, &result); err != nil {
		t.Fatalf("结果 JSON: %v", err)
	}
	if len(result.HostKeys) == 0 || result.Status != "Running" {
		t.Fatalf("结果应含 Host 公钥与运行状态: %s", out.Result)
	}

	// 执行记录：succeeded + 逐步记录 + operation_id。
	rec, err := e.store.Execution(jobID)
	if err != nil || rec == nil || rec.Status != StatusSucceeded || rec.OperationID == "" || len(rec.Steps) == 0 {
		t.Fatalf("执行记录错误: %+v %v", rec, err)
	}
	var steps []ExecutionStep
	_ = json.Unmarshal(rec.Steps, &steps)
	if len(steps) < 5 {
		t.Fatalf("逐步执行记录不足: %s", rec.Steps)
	}

	// 期望快照登记 → 对账无漂移；外部改动 → 漂移（F11 §6 覆盖）。
	if err := e.inv.reconcile(ctx, "test"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	expected, _ := e.store.AllExpected()
	if len(expected) != 1 || expected[0].Name != p.Name {
		t.Fatalf("期望快照未登记: %+v", expected)
	}
	sub := e.inv.subscribe()
	defer e.inv.unsubscribe(sub)
	f.updateInstanceConfig(testProject, p.Name, map[string]string{MetaInstanceID: p.InstanceID, "limits.cpu": "4"})
	if err := e.inv.reconcile(ctx, "test"); err != nil {
		t.Fatalf("reconcile 2: %v", err)
	}
	if d := expectDrift(t, sub); d.ResourceId != testProject+"/"+p.Name {
		t.Fatalf("漂移目标错误: %v", d)
	}

	// 幂等：同 Job 重放不重复创建（实例数/exec 调用数不变）。
	before := len(f.execCallLog())
	out2 := e.CreateInstance(ctx, jobID, p, 1)
	if out2.Status != StatusSucceeded || string(out2.Result) != string(out.Result) {
		t.Fatalf("重放应返回既有结果: %+v", out2)
	}
	f.mu.Lock()
	n := len(f.instances)
	f.mu.Unlock()
	if n != 1 || len(f.execCallLog()) != before {
		t.Fatalf("重放不应重复创建/初始化: instances=%d exec=%d", n, len(f.execCallLog()))
	}
}

// TestCreateInitFailureCleanup 初始化明确失败 → 原 Job 自动清理：只删
// 本 Job 对象，卷保留。
func TestCreateInitFailureCleanup(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	f.execFn = func(project, name string, cmd []string) (int, string, string) {
		if cmd[0] == "useradd" {
			return 1, "", "useradd failed (simulated)"
		}
		return f.defaultExec(project, name, cmd)
	}
	p := testCreateParams()
	jobID := uuid.NewString()
	out := e.CreateInstance(context.Background(), jobID, p, 1)
	if out.Status != StatusFailed {
		t.Fatalf("初始化失败应 FAILED: %+v", out)
	}
	var result struct {
		Cleaned        bool `json:"cleaned"`
		VolumeRetained bool `json:"volume_retained"`
	}
	_ = json.Unmarshal(out.Result, &result)
	if !result.Cleaned || !result.VolumeRetained {
		t.Fatalf("应清理本 Job 实例且卷保留: %s", out.Result)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	vols := len(f.volumes["pool-a"])
	f.mu.Unlock()
	if inst != nil {
		t.Fatal("失败实例应已删除")
	}
	if vols != 1 {
		t.Fatalf("独立卷应保留: %d", vols)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusFailed {
		t.Fatalf("失败记录应保留: %+v", rec)
	}
}

// TestCreateUncertainNoCleanup 结果不明（操作未终态/超时）→ 不清理，
// 保留记录与冲突控制（设计 §7.3）。
func TestCreateUncertainNoCleanup(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	f.blockWait = make(chan struct{})
	defer close(f.blockWait)
	p := testCreateParams()
	jobID := uuid.NewString()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	out := e.CreateInstance(ctx, jobID, p, 1)
	if out.Status != StatusRunning || !out.Submitted {
		t.Fatalf("结果不明应保留 RUNNING: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst == nil {
		t.Fatal("结果不明不应清理实例")
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusRunning || !rec.Submitted {
		t.Fatalf("结果不明记录应保留: %+v", rec)
	}
}

// TestCreateForeignInstanceRejected 已存在但非本 Job 元数据 → 拒绝，
// 不触碰非本任务对象。
func TestCreateForeignInstanceRejected(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{Config: map[string]string{MetaJobID: uuid.NewString(), MetaInstanceID: uuid.NewString()}},
		Name:        "inst-life", Project: testProject, Type: "container", Status: "Stopped", StatusCode: api.Stopped,
	}, nil)
	out := e.CreateInstance(context.Background(), uuid.NewString(), testCreateParams(), 1)
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("非本 Job 实例应拒绝且不提交: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, "inst-life")
	f.mu.Unlock()
	if inst == nil || inst.StatusCode != api.Stopped {
		t.Fatal("不应触碰非本任务对象")
	}
}

// TestCreateVolumeValidation 卷核验：已关联/不存在/非 filesystem 拒绝。
func TestCreateVolumeValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(f *fakeIncus)
	}{
		{"attached", func(f *fakeIncus) {
			f.volumes["pool-a"][0].UsedBy = []string{"/1.0/instances/other"}
		}},
		{"missing", func(f *fakeIncus) { f.volumes["pool-a"] = nil }},
		{"block", func(f *fakeIncus) { f.volumes["pool-a"][0].ContentType = "block" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			seedLifecycle(f)
			f.mu.Lock()
			c.mutate(f)
			f.mu.Unlock()
			out := e.CreateInstance(context.Background(), uuid.NewString(), testCreateParams(), 1)
			if out.Status != StatusFailed || out.Submitted {
				t.Fatalf("卷核验应拒绝且不提交: %+v", out)
			}
			f.mu.Lock()
			n := len(f.instances)
			f.mu.Unlock()
			if n != 0 {
				t.Fatal("卷核验失败不应创建实例")
			}
		})
	}
}

// TestCreateValidationRejects 用户名非法/保留/冲突前校验、UID/GID 越界、
// 指纹/名称非法、公钥注入 → 拒绝（不触碰 Incus，无 exec）。
func TestCreateValidationRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(p *CreateInstanceParams)
	}{
		{"username_upper", func(p *CreateInstanceParams) { p.Account.Username = "Alice" }},
		{"username_reserved", func(p *CreateInstanceParams) { p.Account.Username = "root" }},
		{"username_systemd", func(p *CreateInstanceParams) { p.Account.Username = "systemd-foo" }},
		{"username_injection", func(p *CreateInstanceParams) { p.Account.Username = "foo;rm -rf /" }},
		{"username_at", func(p *CreateInstanceParams) { p.Account.Username = "foo@bar" }},
		{"uid_zero", func(p *CreateInstanceParams) { p.Account.UID = 0 }},
		{"uid_system", func(p *CreateInstanceParams) { p.Account.UID = 999 }},
		{"gid_high", func(p *CreateInstanceParams) { p.Account.GID = 60001 }},
		{"fingerprint", func(p *CreateInstanceParams) { p.ImageFingerprint = "xyz" }},
		{"name", func(p *CreateInstanceParams) { p.Name = "bad name" }},
		{"root_disk", func(p *CreateInstanceParams) { p.RootDiskSizeBytes = 0 }},
		{"key_options_injection", func(p *CreateInstanceParams) {
			p.NodeSSHPublicKey = `command="/bin/sh" ssh-ed25519 AAAA node@sc`
		}},
		{"key_multiline", func(p *CreateInstanceParams) { p.NodeSSHPublicKey = testNodeKey() + "\nssh-rsa AAAA" }},
		{"key_bad_base64", func(p *CreateInstanceParams) { p.NodeSSHPublicKey = "ssh-ed25519 !!!!" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			seedLifecycle(f)
			p := testCreateParams()
			c.mutate(&p)
			out := e.CreateInstance(context.Background(), uuid.NewString(), p, 1)
			if out.Status != StatusFailed || out.Submitted {
				t.Fatalf("非法参数应拒绝且不提交: %+v", out)
			}
			if len(f.execCallLog()) != 0 {
				t.Fatal("参数校验失败不应 exec")
			}
			f.mu.Lock()
			n := len(f.instances)
			f.mu.Unlock()
			if n != 0 {
				t.Fatal("参数校验失败不应创建实例")
			}
		})
	}
}

// TestAccountConflictRejected 账号冲突：已有同名账户数字身份不符 /
// UID 被占用 / GID 被占用 → 初始化失败并清理。
func TestAccountConflictRejected(t *testing.T) {
	cases := []struct {
		name string
		exec func(project, name string, cmd []string) (int, string, string)
	}{
		{"username_uid_mismatch", func(p, n string, cmd []string) (int, string, string) {
			if cmd[0] == "getent" && cmd[1] == "passwd" && cmd[2] == "alice" {
				return 0, "alice:x:1001:1000::/home/alice:/bin/bash\n", ""
			}
			return 2, "", ""
		}},
		{"uid_occupied", func(p, n string, cmd []string) (int, string, string) {
			if cmd[0] == "getent" && cmd[1] == "passwd" && cmd[2] == "1000" {
				return 0, "bob:x:1000:1000::/home/bob:/bin/bash\n", ""
			}
			return 2, "", ""
		}},
		{"gid_occupied", func(p, n string, cmd []string) (int, string, string) {
			if cmd[0] == "getent" && cmd[1] == "group" && cmd[2] == "1000" {
				return 0, "other:x:1000:\n", ""
			}
			return 2, "", ""
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			seedLifecycle(f)
			f.execFn = c.exec
			out := e.CreateInstance(context.Background(), uuid.NewString(), testCreateParams(), 1)
			if out.Status != StatusFailed {
				t.Fatalf("账号冲突应失败: %+v", out)
			}
			if !strings.Contains(out.Error, "冲突") && !strings.Contains(out.Error, "占用") {
				t.Fatalf("应报告冲突原因: %s", out.Error)
			}
			f.mu.Lock()
			inst := f.findInstance(testProject, "inst-life")
			f.mu.Unlock()
			if inst != nil {
				t.Fatal("冲突失败后实例应清理")
			}
		})
	}
}

// TestAccountVerifyIdempotent 已有账户数字身份一致 → 核验通过不重复
// useradd（创建或核验语义）。
func TestAccountVerifyIdempotent(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	f.execFn = func(p, n string, cmd []string) (int, string, string) {
		if cmd[0] == "getent" && cmd[1] == "passwd" && cmd[2] == "alice" {
			return 0, "alice:x:1000:1000::/home/alice:/bin/bash\n", ""
		}
		if cmd[0] == "getent" {
			return 2, "", ""
		}
		return f.defaultExec(p, n, cmd)
	}
	out := e.CreateInstance(context.Background(), uuid.NewString(), testCreateParams(), 1)
	if out.Status != StatusSucceeded {
		t.Fatalf("已有账户核验应成功: %+v", out)
	}
	for _, c := range f.execCallLog() {
		if c.Command[0] == "useradd" {
			t.Fatal("已有账户不应重复 useradd")
		}
	}
}

// TestExecWhitelist exec 命令白名单：非白名单命令/元字符参数拒绝。
func TestExecWhitelist(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	p := testCreateParams()
	if out := e.CreateInstance(context.Background(), uuid.NewString(), p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建: %+v", out)
	}
	ctx := context.Background()
	if _, err := e.execFixed(ctx, testProject, p.Name, "sh", "-c", "id"); err == nil {
		t.Fatal("非白名单命令应拒绝")
	}
	if _, err := e.execFixed(ctx, testProject, p.Name, "getent", "passwd", "foo;id"); err == nil {
		t.Fatal("元字符参数应拒绝")
	}
	if _, err := e.execFixed(ctx, testProject, p.Name, "useradd", "foo$(id)"); err == nil {
		t.Fatal("注入参数应拒绝")
	}
}

// TestSSHDControlledInstall 镜像缺 sshd → 受控安装（os-release 识别 +
// 固定包管理命令）；缺 os-release 无法识别 → 失败清理。
func TestSSHDControlledInstall(t *testing.T) {
	// 缺 os-release：受控安装无法识别发行版 → 初始化失败并清理。
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	f.seedSSH = false
	out := e.CreateInstance(context.Background(), uuid.NewString(), testCreateParams(), 1)
	if out.Status != StatusFailed {
		t.Fatalf("缺 os-release 应失败: %+v", out)
	}

	// alpine 安装路径：首次 exec 时补种 os-release + Host Key（无 sshd）。
	f2 := newFakeIncus(t)
	e2 := newTestExecutor(t, f2)
	seedLifecycle(f2)
	f2.seedSSH = false
	f2.execFn = func(p, n string, cmd []string) (int, string, string) {
		f2.mu.Lock()
		if f2.files[p+"/"+n] == nil {
			f2.files[p+"/"+n] = map[string]fakeFile{}
		}
		if _, ok := f2.files[p+"/"+n]["/etc/os-release"]; !ok {
			f2.files[p+"/"+n]["/etc/os-release"] = fakeFile{content: []byte("ID=alpine\n"), mode: 0o644}
			f2.files[p+"/"+n]["/etc/ssh/ssh_host_ed25519_key.pub"] = fakeFile{content: []byte("ssh-ed25519 AAAAHostKey root@fake\n"), mode: 0o644}
		}
		f2.mu.Unlock()
		return f2.defaultExec(p, n, cmd)
	}
	out2 := e2.CreateInstance(context.Background(), uuid.NewString(), testCreateParams(), 1)
	if out2.Status != StatusSucceeded {
		t.Fatalf("受控安装应成功: %+v", out2)
	}
	var sawApk bool
	for _, c := range f2.execCallLog() {
		if c.Command[0] == "apk" {
			sawApk = true
		}
	}
	if !sawApk {
		t.Fatal("alpine 应经 apk 受控安装")
	}
}

// executeReq 构造 ExecuteRequest（测试助手）。
func executeReq(jobID, kind string, params []byte, cv int64) *executorv1.ExecuteRequest {
	return &executorv1.ExecuteRequest{JobId: jobID, Kind: kind, Params: params, ConfigVersion: cv}
}

// TestSSHDInstallWhitelist 受控安装发行版映射（含 ID_LIKE 派生回退，
// 未知发行版拒绝）与 os-release 解析。
func TestSSHDInstallWhitelist(t *testing.T) {
	cases := []struct {
		id     string
		like   []string
		expect string // 首命令；空=拒绝
	}{
		{"ubuntu", []string{"debian"}, "apt-get"},
		{"debian", nil, "apt-get"},
		{"alpine", nil, "apk"},
		{"rocky", []string{"rhel", "centos", "fedora"}, "dnf"},
		{"fedora", nil, "dnf"},
		{"arch", nil, "pacman"},
		{"opensuse", []string{"sles"}, "zypper"},
		{"linuxmint", []string{"ubuntu"}, "apt-get"},
		{"", []string{"debian"}, "apt-get"},
		{"gentoo", nil, ""},
		{"unknown", []string{"also-unknown"}, ""},
	}
	for _, c := range cases {
		cmds := sshdInstallCommands(c.id, c.like)
		if c.expect == "" {
			if len(cmds) != 0 {
				t.Fatalf("发行版 %q 应拒绝: %v", c.id, cmds)
			}
			continue
		}
		if len(cmds) == 0 || cmds[0][0] != c.expect {
			t.Fatalf("发行版 %q 映射错误: %v（期望 %s）", c.id, cmds, c.expect)
		}
	}
	id, like := parseOSRelease("ID=\"ubuntu\"\nID_LIKE=\"debian\"\nNAME=\"Ubuntu\"\n")
	if id != "ubuntu" || len(like) != 1 || like[0] != "debian" {
		t.Fatalf("os-release 解析错误: %q %v", id, like)
	}
}

// TestRebuild 重建：停机前置、原指纹、保持停止、镜像不可用报错、
// 版本/归属核验、init_state=pending。
func TestRebuild(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	createJob := uuid.NewString()
	if out := e.CreateInstance(ctx, createJob, p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建: %+v", out)
	}
	stopJob := uuid.NewString()
	if out := e.PowerInstance(ctx, stopJob, PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "stop",
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("停机: %+v", out)
	}

	// 运行中拒绝（先启动）。
	if out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "start", Volume: p.Volume,
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("启动: %+v", out)
	}
	rebuildP := RebuildParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		ImageFingerprint: testFingerprint, Volume: p.Volume,
	}
	if out := e.RebuildInstance(ctx, uuid.NewString(), rebuildP, 1); out.Status != StatusFailed {
		t.Fatalf("运行中重建应拒绝: %+v", out)
	}
	// 停机后重建成功。
	if out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "stop",
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("停机: %+v", out)
	}
	rebuildJob := uuid.NewString()
	out := e.RebuildInstance(ctx, rebuildJob, rebuildP, 1)
	if out.Status != StatusSucceeded {
		t.Fatalf("重建应成功: %+v", out)
	}
	if f.rebuildCalls != 1 {
		t.Fatalf("应调用原生 rebuild 一次: %d", f.rebuildCalls)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst.StatusCode != api.Stopped {
		t.Fatal("重建后应保持停止")
	}
	if inst.Config[MetaInitState] != InitPending || inst.Config[MetaConfigVersion] != "1" {
		t.Fatalf("重建后元数据错误: %v", inst.Config)
	}
	if inst.Devices["home"]["source"] != "home-vol" || inst.Config["limits.cpu"] != "2" {
		t.Fatal("重建应沿用设备配置与资源上限")
	}
	var result struct {
		Status   string          `json:"status"`
		PreState json.RawMessage `json:"pre_state"`
	}
	_ = json.Unmarshal(out.Result, &result)
	if result.Status != "Stopped" || len(result.PreState) == 0 {
		t.Fatalf("重建结果应含停止状态与前置快照: %s", out.Result)
	}

	// 镜像不可用 → 报告实际阻断原因。
	f.mu.Lock()
	delete(f.images, testFingerprint)
	f.mu.Unlock()
	out = e.RebuildInstance(ctx, uuid.NewString(), rebuildP, 1)
	if out.Status != StatusFailed || !strings.Contains(out.Error, "原镜像不可用") {
		t.Fatalf("镜像不可用应报告阻断原因: %+v", out)
	}
	// 指纹与元数据不符 → 拒绝。
	badFP := rebuildP
	badFP.ImageFingerprint = strings.Repeat("cd", 32)
	f.mu.Lock()
	f.images[badFP.ImageFingerprint] = &api.Image{Fingerprint: badFP.ImageFingerprint}
	f.mu.Unlock()
	if out := e.RebuildInstance(ctx, uuid.NewString(), badFP, 1); out.Status != StatusFailed {
		t.Fatalf("非原指纹应拒绝: %+v", out)
	}
	// config_version 不符 → 拒绝。
	if out := e.RebuildInstance(ctx, uuid.NewString(), rebuildP, 99); out.Status != StatusFailed ||
		!strings.Contains(out.Error, "config_version") {
		t.Fatalf("版本不符应拒绝: %+v", out)
	}
	// 归属不符 → 拒绝。
	badOwner := rebuildP
	badOwner.InstanceID = uuid.NewString()
	if out := e.RebuildInstance(ctx, uuid.NewString(), badOwner, 1); out.Status != StatusFailed {
		t.Fatalf("归属不符应拒绝: %+v", out)
	}
}

// TestStartAfterRebuildReinit 重建后启动补做初始化（原卷挂载/账户/SSH
// 核验），init_state 置 ready；初始化失败记在原实例操作结果。
func TestStartAfterRebuildReinit(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	if out := e.CreateInstance(ctx, uuid.NewString(), p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建: %+v", out)
	}
	if out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "stop",
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("停机: %+v", out)
	}
	if out := e.RebuildInstance(ctx, uuid.NewString(), RebuildParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		ImageFingerprint: testFingerprint, Volume: p.Volume,
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("重建: %+v", out)
	}
	// 账户已存在（卷保留数字身份）→ 核验通过，不重复 useradd。
	f.execFn = func(pr, n string, cmd []string) (int, string, string) {
		if cmd[0] == "getent" && cmd[1] == "passwd" && cmd[2] == "alice" {
			return 0, "alice:x:1000:1000::/home/alice:/bin/bash\n", ""
		}
		if cmd[0] == "getent" {
			return 2, "", ""
		}
		return f.defaultExec(pr, n, cmd)
	}
	startJob := uuid.NewString()
	beforeStart := len(f.execCallLog())
	out := e.PowerInstance(ctx, startJob, PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "start", Volume: p.Volume,
	}, 1)
	if out.Status != StatusSucceeded {
		t.Fatalf("重建后启动应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst.Config[MetaInitState] != InitReady || inst.StatusCode != api.Running {
		t.Fatalf("启动后应 ready/运行: %v", inst.Config)
	}
	for _, c := range f.execCallLog()[beforeStart:] {
		if c.Command[0] == "useradd" {
			t.Fatal("重建后启动应核验已有账户，不重复 useradd")
		}
	}
	if string(f.fileContent(testProject, p.Name, "/home/alice/.ssh/authorized_keys")) != p.NodeSSHPublicKey+"\n" {
		t.Fatal("重建后启动应重新注入本节点公钥")
	}

	// 初始化失败（sshd 服务未运行）→ 记在原实例启动操作结果。
	f.execFn = func(pr, n string, cmd []string) (int, string, string) {
		if cmd[0] == "systemctl" && cmd[1] == "is-active" {
			return 3, "", "inactive"
		}
		if cmd[0] == "getent" {
			return 2, "", ""
		}
		return f.defaultExec(pr, n, cmd)
	}
	if out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "stop",
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("停机: %+v", out)
	}
	// 再重建置 pending。
	if out := e.RebuildInstance(ctx, uuid.NewString(), RebuildParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		ImageFingerprint: testFingerprint, Volume: p.Volume,
	}, 1); out.Status != StatusSucceeded {
		t.Fatalf("重建: %+v", out)
	}
	failJob := uuid.NewString()
	out = e.PowerInstance(ctx, failJob, PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "start", Volume: p.Volume,
	}, 1)
	if out.Status != StatusFailed {
		t.Fatalf("重建后初始化失败应 FAILED: %+v", out)
	}
	rec, _ := e.store.Execution(failJob)
	if rec == nil || rec.Status != StatusFailed || rec.Kind != KindInstancePower {
		t.Fatalf("失败应记在原实例操作记录: %+v", rec)
	}
}

// TestPowerStateAndVersion 启停状态核验与 config_version 不符拒绝；
// 停机保留配置上限。
func TestPowerStateAndVersion(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	if out := e.CreateInstance(ctx, uuid.NewString(), p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建: %+v", out)
	}
	power := func(action string, cv int64) *Outcome {
		return e.PowerInstance(ctx, uuid.NewString(), PowerParams{
			InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: action, Volume: p.Volume,
		}, cv)
	}
	// 运行中 start 拒绝；stop 成功；停机 stop 拒绝；start 成功；restart 成功。
	if out := power("start", 1); out.Status != StatusFailed {
		t.Fatalf("运行中 start 应拒绝: %+v", out)
	}
	if out := power("stop", 1); out.Status != StatusSucceeded {
		t.Fatalf("stop 应成功: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst.Config["limits.cpu"] != "2" || inst.Config["limits.memory"] != "1073741824" {
		t.Fatal("停机应保留配置上限")
	}
	if out := power("stop", 1); out.Status != StatusFailed {
		t.Fatalf("停机 stop 应拒绝: %+v", out)
	}
	if out := power("start", 1); out.Status != StatusSucceeded {
		t.Fatalf("start 应成功: %+v", out)
	}
	if out := power("restart", 1); out.Status != StatusSucceeded {
		t.Fatalf("restart 应成功: %+v", out)
	}
	// config_version 不符拒绝。
	if out := power("stop", 99); out.Status != StatusFailed || !strings.Contains(out.Error, "config_version") {
		t.Fatalf("版本不符应拒绝: %+v", out)
	}
	// 未知动作拒绝。
	if out := power("freeze", 1); out.Status != StatusFailed {
		t.Fatalf("未知动作应拒绝: %+v", out)
	}
	// 归属不符拒绝。
	out := e.PowerInstance(ctx, uuid.NewString(), PowerParams{
		InstanceID: uuid.NewString(), Project: testProject, Name: p.Name, Action: "stop",
	}, 1)
	if out.Status != StatusFailed {
		t.Fatalf("归属不符应拒绝: %+v", out)
	}
}

// TestCleanupRPC 清理 RPC：本 Job 对象删除 + 卷保留 + 幂等；任务归属
// 不符拒绝；已删除幂等；挂载不符拒绝。
func TestCleanupRPC(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	createJob := uuid.NewString()
	if out := e.CreateInstance(ctx, createJob, p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建: %+v", out)
	}
	cleanupP := CleanupParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		CreationJobID: createJob, Volume: p.Volume,
	}
	// 任务归属不符 → 拒绝，不删除。
	bad := cleanupP
	bad.CreationJobID = uuid.NewString()
	if out := e.CleanupCreatedInstance(ctx, uuid.NewString(), bad); out.Status != StatusFailed {
		t.Fatalf("非本创建 Job 应拒绝: %+v", out)
	}
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst == nil {
		t.Fatal("归属不符不应删除")
	}
	// 正常清理（运行中 → 停止 → 删除）。
	cleanupJob := uuid.NewString()
	out := e.CleanupCreatedInstance(ctx, cleanupJob, cleanupP)
	if out.Status != StatusSucceeded {
		t.Fatalf("清理应成功: %+v", out)
	}
	var result struct {
		InstanceDeleted bool `json:"instance_deleted"`
		VolumeRetained  bool `json:"volume_retained"`
	}
	_ = json.Unmarshal(out.Result, &result)
	if !result.InstanceDeleted || !result.VolumeRetained {
		t.Fatalf("清理结果错误: %s", out.Result)
	}
	f.mu.Lock()
	inst = f.findInstance(testProject, p.Name)
	vols := len(f.volumes["pool-a"])
	f.mu.Unlock()
	if inst != nil || vols != 1 {
		t.Fatalf("实例应删除、卷应保留: inst=%v vols=%d", inst, vols)
	}
	// 期望快照行删除。
	expected, _ := e.store.AllExpected()
	if len(expected) != 0 {
		t.Fatalf("清理后期望快照应删除: %+v", expected)
	}
	// 幂等重放。
	out2 := e.CleanupCreatedInstance(ctx, cleanupJob, cleanupP)
	if out2.Status != StatusSucceeded || string(out2.Result) != string(out.Result) {
		t.Fatalf("清理重放应返回既有结果: %+v", out2)
	}
	// 已删除（新 Job）→ already_absent 幂等成功。
	out3 := e.CleanupCreatedInstance(ctx, uuid.NewString(), cleanupP)
	if out3.Status != StatusSucceeded || !strings.Contains(string(out3.Result), `"already_absent":true`) {
		t.Fatalf("已删除应幂等成功: %+v", out3)
	}
}

// TestCleanupMountMismatchRefused /home 设备与卷引用不符 → 拒绝删除
// （非依赖核验 fail-closed）。
func TestCleanupMountMismatchRefused(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()
	p := testCreateParams()
	createJob := uuid.NewString()
	if out := e.CreateInstance(ctx, createJob, p, 1); out.Status != StatusSucceeded {
		t.Fatalf("创建: %+v", out)
	}
	// 外部篡改 home 设备为路径挂载。
	f.mu.Lock()
	inst := f.findInstance(testProject, p.Name)
	inst.Devices["home"] = map[string]string{"type": "disk", "source": "/srv/data", "path": "/home"}
	f.mu.Unlock()
	out := e.CleanupCreatedInstance(ctx, uuid.NewString(), CleanupParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		CreationJobID: createJob, Volume: p.Volume,
	})
	if out.Status != StatusFailed {
		t.Fatalf("挂载不符应拒绝删除: %+v", out)
	}
	f.mu.Lock()
	inst = f.findInstance(testProject, p.Name)
	f.mu.Unlock()
	if inst == nil {
		t.Fatal("非依赖核验失败不应删除实例")
	}
}

// TestReplayRunningRecord 未终态记录辨别（复查 M4 修正）：破坏性种类
// （重建/删除/启停）未终态 → RUNNING 不重新提交（设计 §2.4）；创建种类
// 未终态 → 续做分支可达（规格 §4 步骤 4：存在性复核 + 任务归属核验保证
// 幂等，不存在才创建），不再永久滞留 RUNNING。
func TestReplayRunningRecord(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	ctx := context.Background()

	// 破坏性种类：未终态回 RUNNING，不触碰 Incus。
	rebuildJob := uuid.NewString()
	_ = e.store.UpsertExecution(&ExecutionRecord{
		JobID: rebuildJob, Kind: KindInstanceRebuild, Status: StatusRunning, Submitted: true, StartedAt: time.Now(),
	})
	out := e.RebuildInstance(ctx, rebuildJob, RebuildParams{
		InstanceID: uuid.NewString(), Project: testProject, Name: "inst-life", ImageFingerprint: testFingerprint,
	}, 1)
	if out.Status != StatusRunning || !out.Submitted {
		t.Fatalf("重建未终态应回 RUNNING: %+v", out)
	}
	f.mu.Lock()
	n := len(f.instances)
	f.mu.Unlock()
	if n != 0 {
		t.Fatal("未终态不应重新提交")
	}

	// 创建种类：未终态记录存在时续做分支可达（实例不存在 → 创建完成）。
	createJob := uuid.NewString()
	_ = e.store.UpsertExecution(&ExecutionRecord{
		JobID: createJob, Kind: KindInstanceCreate, Status: StatusRunning, Submitted: true, StartedAt: time.Now(),
	})
	out = e.CreateInstance(ctx, createJob, testCreateParams(), 1)
	if out.Status != StatusSucceeded {
		t.Fatalf("M4：创建未终态记录应可续做完成: %+v", out)
	}
	// 续做保留既有记录步骤（不重置审计依据）。
	rec, _ := e.store.Execution(createJob)
	if rec == nil || rec.Status != StatusSucceeded {
		t.Fatalf("续做记录: %+v", rec)
	}
}

// TestExecuteDispatch Execute RPC 按 kind 路由（节点执行参数 schema）。
func TestExecuteDispatch(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	s := &grpcServer{e: e}
	ctx := context.Background()
	p := testCreateParams()
	paramsJSON, _ := json.Marshal(p)
	jobID := uuid.NewString()

	resp, err := s.Execute(ctx, executeReq(jobID, KindInstanceCreate, paramsJSON, 1))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute instance_create: %+v %v", resp, err)
	}
	// instance_power stop。
	powerJSON, _ := json.Marshal(PowerParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name, Action: "stop",
	})
	resp, err = s.Execute(ctx, executeReq(uuid.NewString(), KindInstancePower, powerJSON, 1))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute instance_power: %+v %v", resp, err)
	}
	// instance_rebuild（停机后）。
	rebuildJSON, _ := json.Marshal(RebuildParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		ImageFingerprint: testFingerprint, Volume: p.Volume,
	})
	resp, err = s.Execute(ctx, executeReq(uuid.NewString(), KindInstanceRebuild, rebuildJSON, 1))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute instance_rebuild: %+v %v", resp, err)
	}
	// instance_delete（清理，creation_job_id 限定）。
	cleanupJSON, _ := json.Marshal(CleanupParams{
		InstanceID: p.InstanceID, Project: testProject, Name: p.Name,
		CreationJobID: jobID, Volume: p.Volume,
	})
	resp, err = s.Execute(ctx, executeReq(uuid.NewString(), KindInstanceDelete, cleanupJSON, 0))
	if err != nil || resp.GetStatus() != executeStatusProto(StatusSucceeded) {
		t.Fatalf("Execute instance_delete: %+v %v", resp, err)
	}
	// 参数非法 → InvalidArgument；未知 kind → Unimplemented。
	if _, err := s.Execute(ctx, executeReq(uuid.NewString(), KindInstanceCreate, []byte("{bad"), 1)); err == nil {
		t.Fatal("非法 JSON 应拒绝")
	}
	if _, err := s.Execute(ctx, executeReq(uuid.NewString(), "future_kind", []byte("{}"), 0)); err == nil {
		t.Fatal("未知 kind 应 Unimplemented")
	}
}
