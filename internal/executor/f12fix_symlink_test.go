package executor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lxc/incus/v7/shared/api"
)

// F12 修复验证测试：ReadFile 跟随符号链接。官方 files GET 对符号链接
// 返回 X-Incus-type: symlink，body 为经 RealPath 解析后的绝对目标路径
// 字符串而非文件内容（cmd/incusd/instance_file.go fileSFTPGet symlink
// 分支）。修复前：只判 directory，目标路径字符串被当文件内容返回 →
// 现代 Debian/Ubuntu 的 /etc/os-release（符号链接 → /usr/lib/os-release）
// 解析不出 ID= → 受控 SSH 安装报"发行版 "" 不在受控安装白名单"。

// seedExecFiles 播种 files 端点测试用实例内文件（inst-exec/default）。
func seedExecFiles(f *fakeIncus, files map[string]fakeFile) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files["default/inst-exec"] = files
}

// TestReadFileSymlinkFollow 普通文件回归 + 符号链接跟随 + 目录/环/空
// 目标/未知类型/404 各错误口径。
func TestReadFileSymlinkFollow(t *testing.T) {
	osRelease := "ID=ubuntu\nID_LIKE=debian\n"
	cases := []struct {
		name      string
		files     map[string]fakeFile
		path      string
		want      string // 成功时期望内容
		wantErr   bool
		condition bool // errors.Is(err, ErrCondition)
		notFound  bool // IsNotFound(err)
	}{
		{
			name:  "普通文件原样返回",
			files: map[string]fakeFile{"/etc/os-release": {content: []byte(osRelease), mode: 0o644}},
			path:  "/etc/os-release",
			want:  osRelease,
		},
		{
			name: "符号链接到普通文件",
			files: map[string]fakeFile{
				"/etc/os-release":     {fileType: "symlink", content: []byte("/usr/lib/os-release"), mode: 0o777},
				"/usr/lib/os-release": {content: []byte(osRelease), mode: 0o644},
			},
			path: "/etc/os-release",
			want: osRelease,
		},
		{
			name: "多级符号链接",
			files: map[string]fakeFile{
				"/a":                  {fileType: "symlink", content: []byte("/b")},
				"/b":                  {fileType: "symlink", content: []byte("/c")},
				"/c":                  {fileType: "symlink", content: []byte("/usr/lib/os-release")},
				"/usr/lib/os-release": {content: []byte(osRelease)},
			},
			path: "/a",
			want: osRelease,
		},
		{
			name: "符号链接环",
			files: map[string]fakeFile{
				"/loop-a": {fileType: "symlink", content: []byte("/loop-b")},
				"/loop-b": {fileType: "symlink", content: []byte("/loop-a")},
			},
			path: "/loop-a", wantErr: true, condition: true,
		},
		{
			name: "符号链接到目录",
			files: map[string]fakeFile{
				"/link-dir": {fileType: "symlink", content: []byte("/etc")},
				"/etc":      {fileType: "directory"},
			},
			path: "/link-dir", wantErr: true, condition: true,
		},
		{
			name:      "目录",
			files:     map[string]fakeFile{"/etc": {fileType: "directory"}},
			path:      "/etc",
			wantErr:   true,
			condition: true,
		},
		{
			name:      "空目标",
			files:     map[string]fakeFile{"/empty-link": {fileType: "symlink", content: []byte("")}},
			path:      "/empty-link",
			wantErr:   true,
			condition: true,
		},
		{
			name:      "空白目标",
			files:     map[string]fakeFile{"/blank-link": {fileType: "symlink", content: []byte("  \n")}},
			path:      "/blank-link",
			wantErr:   true,
			condition: true,
		},
		{
			name:      "未知类型",
			files:     map[string]fakeFile{"/dev-node": {fileType: "char-device", content: []byte("x")}},
			path:      "/dev-node",
			wantErr:   true,
			condition: true,
		},
		{
			name:     "404",
			files:    map[string]fakeFile{},
			path:     "/no-such-file",
			wantErr:  true,
			notFound: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeIncus(t)
			seedExecInstance(f)
			seedExecFiles(f, c.files)
			client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
			if err != nil {
				t.Fatalf("连接 fake: %v", err)
			}
			defer client.Close()
			got, err := client.ReadFile(context.Background(), "default", "inst-exec", c.path)
			if c.wantErr {
				if err == nil {
					t.Fatalf("应返回错误（实际拿到内容 %q）", got)
				}
				if c.condition && !errors.Is(err, ErrCondition) {
					t.Fatalf("应为 ErrCondition 明确条件错误: %v", err)
				}
				if c.notFound && !IsNotFound(err) {
					t.Fatalf("应为 404（IsNotFound 成立）: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if string(got) != c.want {
				t.Fatalf("内容不符: 得到 %q，期望 %q", got, c.want)
			}
		})
	}
}

// TestReadFileSymlinkHopLimit 跳数上限边界：恰好 maxFileSymlinkHops 个
// 符号链接后接普通文件须成功；再多一跳返回 ErrCondition（不死循环）。
func TestReadFileSymlinkHopLimit(t *testing.T) {
	for _, hops := range []int{maxFileSymlinkHops, maxFileSymlinkHops + 1} {
		t.Run(fmt.Sprintf("%d跳链", hops), func(t *testing.T) {
			f := newFakeIncus(t)
			seedExecInstance(f)
			files := map[string]fakeFile{"/target": {content: []byte("ID=debian\n"), mode: 0o644}}
			for i := 0; i < hops; i++ {
				next := "/target"
				if i+1 < hops {
					next = fmt.Sprintf("/link-%d", i+1)
				}
				files[fmt.Sprintf("/link-%d", i)] = fakeFile{fileType: "symlink", content: []byte(next)}
			}
			seedExecFiles(f, files)
			client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
			if err != nil {
				t.Fatalf("连接 fake: %v", err)
			}
			defer client.Close()
			got, err := client.ReadFile(context.Background(), "default", "inst-exec", "/link-0")
			if hops <= maxFileSymlinkHops {
				if err != nil || string(got) != "ID=debian\n" {
					t.Fatalf("上限内链应跟随成功: got=%q err=%v", got, err)
				}
				return
			}
			if !errors.Is(err, ErrCondition) {
				t.Fatalf("超跳数上限应返回 ErrCondition（不死循环）: %v", err)
			}
		})
	}
}

// TestReadFileSymlinkTransportUncertain 跟随链上的传输错误仍须可被
// uncertainErr 判为结果不明（错误链不被切断，复查 M11 口径）：首跳与
// 跟随后目标路径分别注入断连。
func TestReadFileSymlinkTransportUncertain(t *testing.T) {
	for _, c := range []struct{ label, resetPath string }{
		{"首跳断连", "/etc/os-release"},
		{"目标断连", "/usr/lib/os-release"},
	} {
		t.Run(c.label, func(t *testing.T) {
			resetPath := c.resetPath
			f := newFakeIncus(t)
			seedExecInstance(f)
			seedExecFiles(f, map[string]fakeFile{
				"/etc/os-release":     {fileType: "symlink", content: []byte("/usr/lib/os-release")},
				"/usr/lib/os-release": {content: []byte("ID=ubuntu\n")},
			})
			f.mu.Lock()
			f.filesResetPath = resetPath
			f.mu.Unlock()
			client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
			if err != nil {
				t.Fatalf("连接 fake: %v", err)
			}
			defer client.Close()
			ctx := context.Background()
			_, err = client.ReadFile(ctx, "default", "inst-exec", "/etc/os-release")
			if err == nil {
				t.Fatal("断连注入应失败")
			}
			if !uncertainErr(ctx, err) {
				t.Fatalf("传输错误应判为结果不明（错误链被切断）: %v", err)
			}
		})
	}
}

// TestInstallSSHDOSReleaseSymlink 端到端：/etc/os-release 为符号链接
// （现代 Debian/Ubuntu 镜像形态），installSSHD 须跟随读取真实内容识别
// ubuntu/debian 并选中 apt 命令族。修复前：目标路径字符串被当内容 →
// id="" → "发行版 "" 不在受控安装白名单"。
func TestInstallSSHDOSReleaseSymlink(t *testing.T) {
	for _, c := range []struct{ id, content string }{
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\n"},
		{"debian", "ID=debian\n"},
	} {
		t.Run(c.id, func(t *testing.T) {
			f := newFakeIncus(t)
			e := newTestExecutor(t, f)
			f.addInstance(api.Instance{
				InstancePut: api.InstancePut{Config: map[string]string{}},
				Name:        "inst-life", Project: testProject, Type: "container",
				Status: "Running", StatusCode: api.Running,
			}, nil)
			f.mu.Lock()
			f.files[testProject+"/inst-life"] = map[string]fakeFile{
				"/etc/os-release":     {fileType: "symlink", content: []byte("/usr/lib/os-release"), mode: 0o777},
				"/usr/lib/os-release": {content: []byte(c.content), mode: 0o644},
			}
			f.mu.Unlock()
			if err := e.installSSHD(context.Background(), testProject, "inst-life"); err != nil {
				t.Fatalf("installSSHD 应经符号链接 os-release 识别 %s: %v", c.id, err)
			}
			// apt 命令族按白名单映射提交（非空命令，顺序一致）。
			want := [][]string{
				{"apt-get", "update"},
				{"apt-get", "install", "-y", "--no-install-recommends", "openssh-server"},
			}
			calls := f.execCallLog()
			if len(calls) != len(want) {
				t.Fatalf("应提交 %d 条 apt 命令（实际 %d）: %v", len(want), len(calls), calls)
			}
			for i, w := range want {
				if strings.Join(calls[i].Command, " ") != strings.Join(w, " ") {
					t.Fatalf("命令 %d 不符: 得到 %v，期望 %v", i, calls[i].Command, w)
				}
			}
			if f.fileContent(testProject, "inst-life", "/usr/sbin/sshd") == nil {
				t.Fatal("安装命令应已执行（sshd marker 缺失）")
			}
		})
	}
}

// TestEnsureSSHDOSReleaseSymlink 生产失败全链路：镜像未预装 openssh-
// server + 符号链接 os-release，ensureSSHD 经受控安装 → 配置回写 →
// 服务启用核验全程成功。
func TestEnsureSSHDOSReleaseSymlink(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{Config: map[string]string{}},
		Name:        "inst-sshd", Project: testProject, Type: "container",
		Status: "Running", StatusCode: api.Running,
	}, nil)
	f.mu.Lock()
	f.files[testProject+"/inst-sshd"] = map[string]fakeFile{
		"/etc/os-release":      {fileType: "symlink", content: []byte("/usr/lib/os-release"), mode: 0o777},
		"/usr/lib/os-release":  {content: []byte("ID=ubuntu\nID_LIKE=debian\n"), mode: 0o644},
		"/etc/ssh/sshd_config": {content: []byte("# default sshd_config\n"), mode: 0o644},
	}
	f.mu.Unlock()
	if err := e.ensureSSHD(context.Background(), testProject, "inst-sshd"); err != nil {
		t.Fatalf("ensureSSHD（符号链接 os-release + 受控安装）: %v", err)
	}
	if string(f.fileContent(testProject, "inst-sshd", sshdDropInPath)) != sshdDropIn {
		t.Fatal("sshd drop-in 未写入")
	}
	if !strings.HasPrefix(string(f.fileContent(testProject, "inst-sshd", "/etc/ssh/sshd_config")), sshdIncludeLine+"\n") {
		t.Fatal("主配置 Include 未置首行")
	}
}
