package executor

import (
	"context"
	"testing"
	"time"

	"github.com/lxc/incus/v7/shared/api"
)

// F12 复查修复验证测试（B1/M1/M2 执行面与 files 路径；其余条目见
// f12fix_lifecycle_test.go / f12fix_recovery_test.go）。fake 语义对齐官方
// v7.0.2 源码（exec-output DELETE 不存在 → 404；操作终态后延时清除；
// WaitForWS exec websocket 路径）。

// seedExecInstance 播种一个运行中实例（exec/files 测试用）。
func seedExecInstance(f *fakeIncus) {
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{Config: map[string]string{}},
		Name:        "inst-exec", Project: "default", Type: "container",
		Status: "Running", StatusCode: api.Running,
	}, nil)
}

// TestB1ExecSucceedsWithRealDeleteSemantics exec 输出取回在官方 DELETE
// 语义（文件不存在 → 404）下必须成功。修复前：RecordOutput+Stdout/Stderr
// 缓冲路径命中上游 client v7.0.2 对文件"1"的双重 DELETE（client/
// incus_instances.go:1269/1279，stderr 分支 :1289 亦误删"1"），第二次
// DELETE 收 404 → Exec 失败。修复后：官方非交互 websocket 执行路径
// （WaitForWS=true，无 exec-output 日志文件），退出码取自等待返回的
// 操作 metadata.return。
func TestB1ExecSucceedsWithRealDeleteSemantics(t *testing.T) {
	f := newFakeIncus(t)
	seedExecInstance(f)
	f.mu.Lock()
	f.execFn = func(project, name string, cmd []string) (int, string, string) {
		return 3, "stdout-line\n", "stderr-line\n"
	}
	f.mu.Unlock()
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()

	res, err := client.Exec(context.Background(), "default", "inst-exec", []string{"getent", "passwd", "alice"})
	if err != nil {
		t.Fatalf("B1：exec 在官方 DELETE 语义下失败（上游双重 DELETE 路径未规避）: %v", err)
	}
	if res.ReturnCode != 3 || res.Stdout != "stdout-line\n" || res.Stderr != "stderr-line\n" {
		t.Fatalf("exec 结果错误: %+v", res)
	}
	// websocket 路径不产生 exec-output 日志文件（无宿主残留）。
	f.mu.Lock()
	n := len(f.outputFiles)
	f.mu.Unlock()
	if n != 0 {
		t.Fatalf("websocket 执行路径不应产生 exec-output 日志文件: %d", n)
	}
}

// TestM1ExecWaitsOperationOnce 一次 Exec 只允许一次操作等待。修复前：
// ExecInstance 内部 op.Wait 后封装再 WaitOperation 同一操作（防御性二次
// 等待）；官方操作终态 5s 后清除（internal/server/operations/
// operations.go:272），二次等待命中清除窗口 → 404 → 明确失败误判。
func TestM1ExecWaitsOperationOnce(t *testing.T) {
	f := newFakeIncus(t)
	seedExecInstance(f)
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	if _, err := client.Exec(context.Background(), "default", "inst-exec", []string{"test", "-x", "/usr/sbin/sshd"}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if n := f.totalWaitCalls(); n != 1 {
		t.Fatalf("M1：一次 exec 应仅一次操作等待（实际 %d 次）——二次等待与服务端 5s 清除竞争", n)
	}
}

// TestM1ClearedOperationWait404 机制验证：操作终态后被清除（fake 模拟
// 官方 5s 清除），再等待返回 404 状态错误——二次等待路径在该窗口内
// 必然把成功 exec 判为明确失败。
func TestM1ClearedOperationWait404(t *testing.T) {
	f := newFakeIncus(t)
	seedExecInstance(f)
	f.mu.Lock()
	f.clearOpsAfter = 20 * time.Millisecond
	f.mu.Unlock()
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	op, err := client.UpdateInstanceState(context.Background(), "default", "inst-exec", api.InstanceStatePut{
		Action: "stop", Timeout: 30,
	})
	if err != nil {
		t.Fatalf("提交停机: %v", err)
	}
	if err := client.WaitOperation(context.Background(), op); err != nil {
		t.Fatalf("首次等待应成功: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	err = client.WaitOperation(context.Background(), op)
	if !IsNotFound(err) {
		t.Fatalf("清除后等待应返回 404 状态错误（实际 %v）", err)
	}
}

// TestM2FilesRespectCtxDeadline files 端点请求必须受调用 ctx 超时约束。
// 修复前：官方 GetInstanceFile/CreateInstanceFile 以 http.NewRequest（无
// ctx）发起请求（client/incus_instances.go:1532/1624），DoHTTP 不注入
// r.ctx，封装注入的超时/取消实际失效，incusd 停滞时持锁协程永久阻塞。
func TestM2FilesRespectCtxDeadline(t *testing.T) {
	f := newFakeIncus(t)
	seedExecInstance(f)
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	f.mu.Lock()
	f.filesStall = stall
	f.mu.Unlock()
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()

	t.Run("ReadFile", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := client.ReadFile(ctx, "default", "inst-exec", "/etc/os-release")
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("停滞端点应返回错误")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("M2：ReadFile 不受 ctx 超时约束（官方 files 请求无 ctx，封装超时失效）")
		}
	})
	t.Run("WriteFile", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- client.WriteFile(ctx, "default", "inst-exec", "/etc/motd", []byte("x"), 0, 0, 0o644)
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("停滞端点应返回错误")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("M2：WriteFile 不受 ctx 超时约束（官方 files 请求无 ctx，封装超时失效）")
		}
	})
}

// TestM2FilesRespectCtxCancel files 端点请求必须响应调用方取消（gRPC
// 取消传导），不得永久阻塞。
func TestM2FilesRespectCtxCancel(t *testing.T) {
	f := newFakeIncus(t)
	seedExecInstance(f)
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	f.mu.Lock()
	f.filesStall = stall
	f.mu.Unlock()
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.ReadFile(ctx, "default", "inst-exec", "/etc/os-release")
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("取消后应返回错误")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("M2：ReadFile 不响应 ctx 取消")
	}
}

// TestB1ExecErrorPropagates 执行面错误口径保持：操作 Failure（如命令
// 不存在 127 类服务端错误）仍返回错误；REST 404（实例不存在）透传。
func TestB1ExecErrorPropagates(t *testing.T) {
	f := newFakeIncus(t)
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake: %v", err)
	}
	defer client.Close()
	_, err = client.Exec(context.Background(), "default", "no-such-inst", []string{"getent", "passwd", "alice"})
	if !IsNotFound(err) {
		t.Fatalf("实例不存在应透传 404: %v", err)
	}
}

// TestM11OSReleaseTransportErrorUncertain installSSHD 的 os-release 读取
// 传输错误须保留错误链（%w），经 uncertainErr 判为结果不明（不清理）。
// 修复前：%v 包装切断内层 url/net 错误链 → 明确失败 → 误清理。
// 注入方式：fake 对 os-release 读取直接断开连接（传输错误，非 REST 状态
// 错误），复现连接重置类故障。
func TestM11OSReleaseTransportErrorUncertain(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{Config: map[string]string{}},
		Name:        "inst-life", Project: testProject, Type: "container",
		Status: "Stopped", StatusCode: api.Stopped,
	}, nil)
	f.mu.Lock()
	f.filesResetPath = "/etc/os-release"
	f.mu.Unlock()
	ctx := context.Background()
	err := e.installSSHD(ctx, testProject, "inst-life")
	if err == nil {
		t.Fatal("os-release 读取断连应失败")
	}
	if !uncertainErr(ctx, err) {
		t.Fatalf("M11：os-release 传输错误应判为结果不明（错误链被切断）: %v", err)
	}
}
