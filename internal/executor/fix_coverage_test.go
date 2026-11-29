package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
)

// F11 复查应修项（M1–M11）验证测试（验证先行：修复前运行记录失败，
// 修复后重跑必须通过）。编号对应 docs/reviews/F11-review.md。

// --- M1 连接种子请求超时 ---

// TestM1ConnectSeedTimeout 半死守护进程（接受连接不响应）：ConnectIncus
// 种子请求须受 requestTimeout 约束，不得阻塞启动。
func TestM1ConnectSeedTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "halfdead.sock")
	lis, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("监听: %v", err)
	}
	defer lis.Close()
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			_ = conn // 持有连接但不响应（半死）
		}
	}()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		c, err := ConnectIncus(path, 300*time.Millisecond, time.Second)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("半死守护进程应连接失败")
		}
		if time.Since(start) > 3*time.Second {
			t.Fatalf("种子请求未受 requestTimeout 约束: %v", time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("M1 复现：种子 GetServer 无超时，半死守护进程阻塞启动（3s 守卫）")
	}
}

// --- M2 操作等待共享 transport 竞争 ---

// TestM2WaitOperationTransportRace 并发操作等待 + REST 读取（-race 运行）：
// 官方 GetOperationWait 无锁改写共享 transport.ResponseHeaderTimeout，
// 与并发请求的每请求读构成数据竞争。
func TestM2WaitOperationTransportRace(t *testing.T) {
	f := newFakeIncus(t)
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	block := make(chan struct{})
	f.mu.Lock()
	f.blockWait = block
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	op, err := client.CreateInstance(ctx, "default", api.InstancesPost{Name: "race-inst", Type: api.InstanceTypeContainer})
	if err != nil {
		t.Fatalf("提交操作: %v", err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = client.ServerInfo(ctx)
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = client.WaitOperation(ctx, op)
		}()
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	close(block)
	close(stop)
	wg.Wait()
}

// --- M3 记录保留清理 ---

// TestM3RecordRetentionCleanup 超期终态执行记录与已删除实例的未托管接管
// 记录须周期清理；非终态/托管/仍存在实例的记录保留。
func TestM3RecordRetentionCleanup(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedInventory(f) // fornax-u-a/inst-1 仍存在
	old := time.Now().Add(-31 * 24 * time.Hour)
	mustUpsert := func(rec *ExecutionRecord) {
		t.Helper()
		if err := e.store.UpsertExecution(rec); err != nil {
			t.Fatalf("落库: %v", err)
		}
	}
	mustUpsert(&ExecutionRecord{JobID: "job-old", Kind: "instance_create", Status: StatusSucceeded, StartedAt: old, FinishedAt: old})
	mustUpsert(&ExecutionRecord{JobID: "job-pending", Kind: "instance_create", Status: StatusRunning, StartedAt: old})
	mustTakeover := func(rec *TakeoverRecord) {
		t.Helper()
		if err := e.store.SaveTakeover(rec); err != nil {
			t.Fatalf("接管落库: %v", err)
		}
	}
	mustTakeover(&TakeoverRecord{Project: "fornax-u-a", Name: "gone", RecordedAt: old})
	mustTakeover(&TakeoverRecord{Project: "fornax-u-a", Name: "gone-managed", Managed: true, InstanceID: "iid", RecordedAt: old, ManagedAt: old})
	mustTakeover(&TakeoverRecord{Project: "fornax-u-a", Name: "inst-1", RecordedAt: old})

	if err := e.inv.reconcile(context.Background(), "test"); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if rec, _ := e.store.Execution("job-old"); rec != nil {
		t.Fatal("M3：超期终态执行记录未清理（磁盘无界增长）")
	}
	if rec, _ := e.store.Execution("job-pending"); rec == nil {
		t.Fatal("非终态记录不得清理（幂等辨别依赖）")
	}
	if rec, _ := e.store.Takeover("fornax-u-a", "gone"); rec != nil {
		t.Fatal("M3：实例已删除的未托管接管记录未清理")
	}
	if rec, _ := e.store.Takeover("fornax-u-a", "gone-managed"); rec == nil {
		t.Fatal("托管接管记录须保留（托管语义）")
	}
	if rec, _ := e.store.Takeover("fornax-u-a", "inst-1"); rec == nil {
		t.Fatal("仍存在实例的接管记录须保留")
	}
}

// --- M4 接管 profile 继承设备 ---

// TestM4TakeoverExpandedDevices 外部创建实例根盘/nic 在 profile（本地
// Devices 为空）：接管记录须以 ExpandedDevices 为准。
func TestM4TakeoverExpandedDevices(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{
			Config:  map[string]string{},
			Devices: map[string]map[string]string{},
		},
		ExpandedConfig: map[string]string{
			"limits.cpu": "2",
		},
		ExpandedDevices: map[string]map[string]string{
			"root": {"type": "disk", "pool": "pool-a", "path": "/", "size": "20GiB"},
			"eth0": {"type": "nic", "network": "incusbr0"},
		},
		Name: "ext-inst", Project: "default", Type: "container", Status: "Running", StatusCode: api.Running,
	}, nil)
	rec, err := e.RecordTakeover(context.Background(), "default", "ext-inst")
	if err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	var devices map[string]map[string]string
	if err := json.Unmarshal(rec.DevicesJSON, &devices); err != nil {
		t.Fatalf("设备 JSON: %v", err)
	}
	if devices["root"]["pool"] != "pool-a" || devices["eth0"]["network"] != "incusbr0" {
		t.Fatalf("M4：profile 继承设备漏记（本地 Devices 为空）: %v", devices)
	}
	var root map[string]string
	if err := json.Unmarshal(rec.RootDiskJSON, &root); err != nil {
		t.Fatalf("根盘 JSON: %v", err)
	}
	if root["pool"] != "pool-a" {
		t.Fatalf("M4：根盘漏记: %v", root)
	}
	var networks struct {
		Nics map[string]map[string]string `json:"nics"`
	}
	if err := json.Unmarshal(rec.NetworksJSON, &networks); err != nil {
		t.Fatalf("网络 JSON: %v", err)
	}
	if networks.Nics["eth0"]["network"] != "incusbr0" {
		t.Fatalf("M4：nic 漏记: %v", networks.Nics)
	}
}

// --- M5 根盘识别规则 ---

// TestM5RootDiskPathRule 根盘按官方规则 type=disk && path="/" && source
// 为空识别（与设备名无关）；名为 root 但 path=/home 的设备不是根盘。
func TestM5RootDiskPathRule(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{
			Devices: map[string]map[string]string{
				"sysdisk": {"type": "disk", "pool": "pool-sys", "path": "/"},
				"root":    {"type": "disk", "source": "/srv/home", "path": "/home"},
			},
		},
		Name: "odd-inst", Project: "default", Type: "container",
	}, nil)
	rec, err := e.RecordTakeover(context.Background(), "default", "odd-inst")
	if err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	var root map[string]string
	if err := json.Unmarshal(rec.RootDiskJSON, &root); err != nil {
		t.Fatalf("根盘 JSON: %v", err)
	}
	if root["pool"] != "pool-sys" {
		t.Fatalf("M5：根盘须按 path=/ 识别（设备名 sysdisk）: %v", root)
	}
	if rec.HomeLocation != "/srv/home" {
		t.Fatalf("M5：名为 root 的 path=/home 设备应记为 Home 位置: %q", rec.HomeLocation)
	}
}

// --- M6 Run 退出路径 ---

// TestM6RunEarlyCancelNil 启动早期 ctx 取消：优雅退出须返回 nil（不得以
// 退出码 1 结束）。
func TestM6RunEarlyCancelNil(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	e.cfg.SocketPath = filepath.Join(t.TempDir(), "run", "executor.sock")
	e.cfg.ShutdownTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("M6(b)：启动早期取消应优雅退出（nil），实际: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run 未退出")
	}
}

// --- M7 RPC 错误码与并发创建 ---

// TestM7RPCTransportErrorCodes Incus 传输错误须映射 Unavailable（瞬时
// 可重试），不得映射 InvalidArgument/NotFound（永久错误语义）。
func TestM7RPCTransportErrorCodes(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	s := &grpcServer{e: e}
	f.srv.Close() // Incus 不可达（传输错误）
	ctx := context.Background()
	_, err := s.EnsureProject(ctx, &executorv1.EnsureProjectRequest{InternalId: uuid.NewString()})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("M7：EnsureProject 传输错误应 Unavailable，实际 %v: %v", status.Code(err), err)
	}
	_, err = s.GetInstanceState(ctx, &executorv1.GetInstanceStateRequest{
		Project: "p", Name: "i", ExpectedInstanceId: uuid.NewString(),
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("M7：GetInstanceState 预检传输错误应 Unavailable（非 NotFound），实际 %v: %v", status.Code(err), err)
	}
}

// TestM7EnsureProjectCreateConflict 并发创建 409：重读 Project 走核验/
// 修正路径（幂等），不得直接失败。
func TestM7EnsureProjectCreateConflict(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.mu.Lock()
	f.createProjectConflict = true
	f.mu.Unlock()
	name, created, _, err := e.EnsureProject(context.Background(), EnsureProjectOptions{InternalID: uuid.NewString()})
	if err != nil {
		t.Fatalf("M7：并发创建 409 应重读核验（幂等），实际: %v", err)
	}
	if created {
		t.Fatal("409 冲突路径不应标记 created")
	}
	f.mu.Lock()
	p := f.projects[name]
	f.mu.Unlock()
	if p == nil || p.Config["restricted"] != "true" {
		t.Fatalf("Project 未按期望配置存在: %+v", p)
	}
}

// --- M8 MarkManaged 原子性与实例锁 ---

// TestM8MarkManagedAtomicOnMidFailure 两写间隙接管记录被并发删除：
// SetManaged 失败不得残留孤儿期望基线（否则未托管目标持续误漂移）。
func TestM8MarkManagedAtomicOnMidFailure(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedTakeoverInstance(f)
	ctx := context.Background()
	if _, err := e.RecordTakeover(ctx, "default", "old-inst"); err != nil {
		t.Fatalf("RecordTakeover: %v", err)
	}
	f.mu.Lock()
	f.instanceGetHook = func(project, name string) {
		_, _ = e.store.db.Exec(`DELETE FROM takeover_records WHERE project=? AND name=?`, project, name)
	}
	f.mu.Unlock()
	if _, err := e.MarkManaged(ctx, "default", "old-inst", uuid.NewString()); err == nil {
		t.Fatal("接管记录被并发删除时 SetManaged 应失败")
	}
	all, err := e.store.AllExpected()
	if err != nil {
		t.Fatalf("AllExpected: %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("M8：MarkManaged 半途失败残留孤儿期望基线: %+v", all)
	}
}

// TestM8TakeoverHoldsInstanceLock RecordTakeover/MarkManaged 须持实例锁
// （读实例与登记基线之间防并发配置修改交错）。
func TestM8TakeoverHoldsInstanceLock(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedTakeoverInstance(f)
	ctx := context.Background()

	check := func(label string, run func() error) {
		t.Helper()
		entered := make(chan struct{})
		releaseHook := make(chan struct{})
		var once sync.Once
		f.mu.Lock()
		f.instanceGetHook = func(string, string) {
			once.Do(func() { close(entered) })
			<-releaseHook
		}
		f.mu.Unlock()
		done := make(chan error, 1)
		go func() { done <- run() }()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: 未进入实例读取", label)
		}
		found := false
		for _, h := range e.locks.Held() {
			if h.Kind == KindInstance && h.ID == "default/old-inst" {
				found = true
			}
		}
		close(releaseHook)
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if !found {
			t.Fatalf("M8：%s 须持实例锁，实际持有: %+v", label, e.locks.Held())
		}
		f.mu.Lock()
		f.instanceGetHook = nil
		f.mu.Unlock()
	}
	check("RecordTakeover", func() error {
		_, err := e.RecordTakeover(ctx, "default", "old-inst")
		return err
	})
	check("MarkManaged", func() error {
		_, err := e.MarkManaged(ctx, "default", "old-inst", uuid.NewString())
		return err
	})
}

// --- M9 事件 flapping 退避 ---

// TestM9EventFlappingBackoff 服务端接受事件连接后立即关闭（flapping）：
// 重连须按退避等待，不得形成高频 dial 热循环。
func TestM9EventFlappingBackoff(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedInventory(f)
	f.mu.Lock()
	f.eventFlap = true
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.inv.eventLoop(ctx)
	time.Sleep(1500 * time.Millisecond)
	f.mu.Lock()
	n := f.eventDialCount
	f.mu.Unlock()
	// 1s 起退避：1.5s 内至多 2–3 次 dial；热循环可达数百次。
	if n > 5 {
		t.Fatalf("M9：断线重连无退避，1.5s 内 dial %d 次（flapping 热循环）", n)
	}
}

// --- M10 恢复单条失败继续 ---

// TestM10RecoverContinuesAfterRecordError 单条记录核验失败（非 404）须
// 记日志继续处理其余记录，不得中止整批；失败记录保持原状（fail-closed）。
func TestM10RecoverContinuesAfterRecordError(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.mu.Lock()
	f.operations["op-broken"] = &api.Operation{ID: "op-broken", StatusCode: api.Success}
	f.operations["op-ok"] = &api.Operation{ID: "op-ok", StatusCode: api.Success}
	f.operationGetErrID = "op-broken"
	f.mu.Unlock()
	// 失败记录先插入：修复前首错即中止后续核验。删除种类（单操作成功
	// 语义）；多步创建种类恢复核验见 f12fix_recovery_test.go（复查 M4）。
	intent, _ := json.Marshal(map[string]string{"project": "default", "name": "recover-inst"})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: "job-broken", Kind: "instance_delete", OperationID: "op-broken", Status: StatusRunning, Submitted: true, Intent: intent,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: "job-ok", Kind: "instance_delete", OperationID: "op-ok", Status: StatusRunning, Submitted: true, Intent: intent,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	_ = e.RecoverExecutions(context.Background())
	broken, _ := e.store.Execution("job-broken")
	if broken == nil || broken.Status != StatusRunning {
		t.Fatalf("核验失败不得当终态（fail-closed）: %+v", broken)
	}
	ok, _ := e.store.Execution("job-ok")
	if ok == nil || ok.Status != StatusSucceeded {
		t.Fatalf("M10：单条失败中止后续核验，job-ok status=%d（期望 succeeded）", ok.Status)
	}
}

// --- M11 socket 目录权限与残留探测 ---

// TestM11SocketDirTightened 既有父目录宽权限须收紧 0700（MkdirAll 不改
// 既有权限）。
func TestM11SocketDirTightened(t *testing.T) {
	sub := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("预创建目录: %v", err)
	}
	lis, err := listenSocket(filepath.Join(sub, "executor.sock"))
	if err != nil {
		t.Fatalf("listenSocket: %v", err)
	}
	defer lis.Close()
	fi, err := os.Stat(sub)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("M11：既有 socket 目录权限未收紧: %o（期望 0700）", fi.Mode().Perm())
	}
}

// TestM11StaleSocketRebuild 真残留 socket（bind 未 listen，connect 获
// ECONNREFUSED）：启动重建。
func TestM11StaleSocketRebuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stale.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		t.Fatalf("bind: %v", err)
	}
	syscall.Close(fd) // 不 listen → 残留 inode
	lis, err := listenSocket(path)
	if err != nil {
		t.Fatalf("残留 socket 应重建: %v", err)
	}
	lis.Close()
}

// --- 修复后确定性测试（新接线/助手）---

// TestM6ServeGRPCServeEarlyError Serve 提前返回真实错误（监听器预先
// 关闭，ctx 未取消）：须返回错误且不得永久阻塞（修复前 <-stopDone 挂死）。
func TestM6ServeGRPCServeEarlyError(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	e.cfg.ShutdownTimeout = time.Second
	lis, err := net.Listen("unix", filepath.Join(t.TempDir(), "early.sock"))
	if err != nil {
		t.Fatalf("监听: %v", err)
	}
	lis.Close() // Serve 立即返回真实错误
	srv := e.newGRPCServer()
	done := make(chan error, 1)
	go func() { done <- e.serveGRPC(context.Background(), srv, lis) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve 真实错误应返回错误")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("M6(a)：Serve 提前返回后永久阻塞")
	}
}

// TestM6ServeGRPCGracefulStopBeforeServe GracefulStop 先于 Serve（启动
// 早期取消的最坏调度）：ErrServerStopped 属优雅退出，返回 nil。
func TestM6ServeGRPCGracefulStopBeforeServe(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	e.cfg.ShutdownTimeout = time.Second
	lis, err := net.Listen("unix", filepath.Join(t.TempDir(), "early.sock"))
	if err != nil {
		t.Fatalf("监听: %v", err)
	}
	defer lis.Close()
	srv := e.newGRPCServer()
	srv.GracefulStop() // 受控复现 GracefulStop 先于 Serve
	done := make(chan error, 1)
	go func() { done <- e.serveGRPC(context.Background(), srv, lis) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("M6(b)：ErrServerStopped 应优雅退出（nil），实际: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveGRPC 未退出")
	}
}

// TestM2MainTransportHeaderTimeoutPreserved 操作等待与 Exec 后主 REST
// transport 的响应头超时安全网须保留（不被官方 GetOperationWait 置零）。
func TestM2MainTransportHeaderTimeoutPreserved(t *testing.T) {
	f := newFakeIncus(t)
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	seedTakeoverInstance(f)
	ctx := context.Background()
	op, err := client.CreateInstance(ctx, "default", api.InstancesPost{Name: "wait-inst", Type: api.InstanceTypeContainer})
	if err != nil {
		t.Fatalf("提交操作: %v", err)
	}
	if err := client.WaitOperation(ctx, op); err != nil {
		t.Fatalf("WaitOperation: %v", err)
	}
	if _, err := client.Exec(ctx, "default", "old-inst", []string{"test", "-x", "/usr/sbin/sshd"}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if got := client.restTransport.ResponseHeaderTimeout; got != 3600*time.Second {
		t.Fatalf("M2：主 transport 响应头超时被改写: %v（期望 3600s 保留）", got)
	}
}

// TestM1UnixDialContextDeadline 注入拨号受 ctx 约束（官方 unixDial 忽略
// ctx）：已取消 ctx 立即返回错误。
func TestM1UnixDialContextDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dial.sock")
	lis, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("监听: %v", err)
	}
	defer lis.Close()
	dial := unixDialContext(path, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	conn, err := dial(ctx, "unix", "ignored")
	if err == nil {
		conn.Close()
		t.Fatal("已取消 ctx 应拒绝拨号")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("拨号未受 ctx 约束: %v", time.Since(start))
	}
}

// TestM11StaleSocketErrClassifier 残留探测错误分类：ECONNREFUSED/路径
// 消失判残留；超时/其他失败不得判残留。
func TestM11StaleSocketErrClassifier(t *testing.T) {
	if !isStaleSocketErr(syscall.ECONNREFUSED) {
		t.Fatal("ECONNREFUSED 应判残留")
	}
	if !isStaleSocketErr(os.ErrNotExist) {
		t.Fatal("路径消失应判残留")
	}
	if isStaleSocketErr(os.ErrDeadlineExceeded) {
		t.Fatal("超时不得判残留（可能为活服务 backlog 满）")
	}
	if isStaleSocketErr(syscall.EACCES) {
		t.Fatal("权限失败不得判残留")
	}
}

// TestM10ReverifyPendingResolvesStaleRunning 启动时仍在运行、其后完成的
// 操作记录：周期再核验须落终态（不得滞留 running 至下次重启）。
func TestM10ReverifyPendingResolvesStaleRunning(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.mu.Lock()
	f.operations["op-late"] = &api.Operation{ID: "op-late", StatusCode: api.Running}
	f.mu.Unlock()
	intent, _ := json.Marshal(map[string]string{"project": "default", "name": "late-inst"})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: "job-late", Kind: "instance_delete", OperationID: "op-late",
		Status: StatusRunning, Submitted: true, Intent: intent,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	ctx := context.Background()
	// 启动核验：操作仍在运行 → 保留 running。
	if err := e.RecoverExecutions(ctx); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution("job-late")
	if rec.Status != StatusRunning {
		t.Fatalf("未终态应保留 running: %d", rec.Status)
	}
	// 操作其后完成 → 周期再核验落终态。
	f.mu.Lock()
	f.operations["op-late"] = &api.Operation{ID: "op-late", StatusCode: api.Success, Metadata: map[string]any{"ok": true}}
	f.mu.Unlock()
	if err := e.reverifyPending(ctx); err != nil {
		t.Fatalf("reverifyPending: %v", err)
	}
	rec, _ = e.store.Execution("job-late")
	if rec.Status != StatusSucceeded || string(rec.Result) != `{"ok":true}` {
		t.Fatalf("M10：周期再核验未落终态: %+v", rec)
	}
}

// TestM10ReverifyPendingSkipsActiveLock 在途执行持有目标锁时，周期再
// 核验须跳过该记录（防与在途执行竞争写）；锁释放后再核验落终态。
func TestM10ReverifyPendingSkipsActiveLock(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.mu.Lock()
	f.operations["op-active"] = &api.Operation{ID: "op-active", StatusCode: api.Success}
	f.mu.Unlock()
	intent, _ := json.Marshal(map[string]string{"project": "default", "name": "active-inst"})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: "job-active", Kind: "instance_delete", OperationID: "op-active",
		Status: StatusRunning, Submitted: true, Intent: intent,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	ctx := context.Background()
	release, err := e.locks.Acquire(ctx, "in-flight-job", []ResourceRef{
		{Kind: KindInstance, ID: "default/active-inst"},
	})
	if err != nil {
		t.Fatalf("持锁: %v", err)
	}
	if err := e.reverifyPending(ctx); err != nil {
		t.Fatalf("reverifyPending: %v", err)
	}
	rec, _ := e.store.Execution("job-active")
	if rec.Status != StatusRunning {
		t.Fatalf("在途执行持锁时再核验须跳过（保留 running）: %d", rec.Status)
	}
	release()
	if err := e.reverifyPending(ctx); err != nil {
		t.Fatalf("reverifyPending 2: %v", err)
	}
	rec, _ = e.store.Execution("job-active")
	if rec.Status != StatusSucceeded {
		t.Fatalf("锁释放后再核验应落终态: %d", rec.Status)
	}
}

// TestM11ProbeTimeoutRefusesRemoval 活服务 backlog 满致探测超时：不得
// 误判残留删除活 socket，须拒绝启动（fail-closed）。
func TestM11ProbeTimeoutRefusesRemoval(t *testing.T) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		t.Skipf("读取 fd 上限: %v", err)
	}
	if rl.Cur < 8192 {
		t.Skipf("fd 上限 %d 不足以填满 backlog（somaxconn=4096），待实机验证", rl.Cur)
	}
	path := filepath.Join(t.TempDir(), "busy.sock")
	lis, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("监听: %v", err)
	}
	defer lis.Close()
	// 不 accept，填满 backlog：后续 connect 阻塞 → 探测超时。
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 4200; i++ {
		c, derr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if derr != nil {
			break
		}
		conns = append(conns, c)
	}
	_, probeErr := net.DialTimeout("unix", path, 200*time.Millisecond)
	if probeErr == nil || errors.Is(probeErr, syscall.ECONNREFUSED) {
		t.Skipf("backlog 未填满（probe=%v），无法复现探测超时", probeErr)
	}
	if _, err := listenSocket(path); err == nil {
		t.Fatal("M11：探测超时应拒绝启动（可能为活服务），不得删除活 socket")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("M11：活 socket 被误删")
	}
}
