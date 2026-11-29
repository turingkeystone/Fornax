package executor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// newTestExecutor 组装连接 fake Incus 的 Executor（不启动服务循环）。
func newTestExecutor(t *testing.T, f *fakeIncus) *Executor {
	t.Helper()
	client, err := ConnectIncus(f.socketPath, 5*time.Second, 10*time.Second)
	if err != nil {
		t.Fatalf("连接 fake Incus: %v", err)
	}
	store, err := openStore(filepath.Join(t.TempDir(), "executor.db"))
	if err != nil {
		t.Fatalf("打开本地库: %v", err)
	}
	inv := newInventoryManager(client, store, time.Hour)
	e := &Executor{
		cfg:    Config{InventoryInterval: time.Hour},
		client: client,
		store:  store,
		locks:  NewLockManager(inv.metaLookup),
		inv:    inv,
		proc:   procFS{root: "/proc"},
		gpu:    nvidiaSMICollector{path: "nvidia-smi"},
	}
	t.Cleanup(func() {
		store.Close()
		client.Close()
	})
	return e
}

func TestProjectName(t *testing.T) {
	id := uuid.New()
	name, err := ProjectName(id.String())
	if err != nil {
		t.Fatalf("ProjectName: %v", err)
	}
	want := "fornax-u-" + strings.ReplaceAll(id.String(), "-", "")
	if name != want {
		t.Fatalf("ProjectName = %q，期望 %q", name, want)
	}
	if len(name) > 64 {
		t.Fatalf("Project 名超长: %d", len(name))
	}
	for _, bad := range []string{"", "not-a-uuid", uuid.Nil.String()} {
		if _, err := ProjectName(bad); err == nil {
			t.Fatalf("ProjectName(%q) 应拒绝", bad)
		}
	}
}

func TestEnsureProjectIdempotentAndConfigKeys(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	ctx := context.Background()
	id := uuid.New().String()

	name, created, updated, err := e.EnsureProject(ctx, EnsureProjectOptions{InternalID: id})
	if err != nil {
		t.Fatalf("EnsureProject 首次: %v", err)
	}
	if !created || updated {
		t.Fatalf("首次应 created=true updated=false，实际 %v/%v", created, updated)
	}

	// 配置键断言（restricted / 独立卷命名空间 / 受管设备网络 / 内核保护 / 嵌套关闭）。
	f.mu.Lock()
	cfg := f.projects[name].Config
	f.mu.Unlock()
	for k, v := range projectIsolationConfig() {
		if cfg[k] != v {
			t.Fatalf("配置键 %s = %q，期望 %q", k, cfg[k], v)
		}
	}
	if cfg["restricted"] != "true" || cfg["features.storage.volumes"] != "true" {
		t.Fatalf("restricted/独立卷命名空间未生效: %v", cfg)
	}

	// 幂等：重复调用不创建不更新。
	name2, created2, updated2, err := e.EnsureProject(ctx, EnsureProjectOptions{InternalID: id})
	if err != nil {
		t.Fatalf("EnsureProject 重复: %v", err)
	}
	if name2 != name || created2 || updated2 {
		t.Fatalf("幂等失败: name=%q created=%v updated=%v", name2, created2, updated2)
	}
}

func TestEnsureProjectRepairsDriftedConfig(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	ctx := context.Background()
	id := uuid.New().String()
	name, _, _, err := e.EnsureProject(ctx, EnsureProjectOptions{InternalID: id})
	if err != nil {
		t.Fatalf("EnsureProject: %v", err)
	}

	// 外部改动隔离键 + 保留无关键。
	f.mu.Lock()
	f.projects[name].Config["restricted"] = "false"
	f.projects[name].Config["features.storage.volumes"] = "false"
	f.projects[name].Config["user.custom"] = "keep"
	f.mu.Unlock()

	_, created, updated, err := e.EnsureProject(ctx, EnsureProjectOptions{InternalID: id})
	if err != nil {
		t.Fatalf("EnsureProject 修复: %v", err)
	}
	if created || !updated {
		t.Fatalf("应 updated=true created=false，实际 %v/%v", created, updated)
	}
	f.mu.Lock()
	cfg := f.projects[name].Config
	f.mu.Unlock()
	if cfg["restricted"] != "true" || cfg["features.storage.volumes"] != "true" {
		t.Fatalf("隔离键未修复: %v", cfg)
	}
	if cfg["user.custom"] != "keep" {
		t.Fatalf("managed 键之外的既有键应保留: %v", cfg)
	}
}

func TestEnsureProjectOptionalKeys(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	ctx := context.Background()
	id := uuid.New().String()

	name, _, _, err := e.EnsureProject(ctx, EnsureProjectOptions{
		InternalID:          id,
		LimitsContainers:    5,
		AllowedNetworks:     []string{"scbr0"},
		AllowedStoragePools: []string{"pool-a", "pool-b"},
	})
	if err != nil {
		t.Fatalf("EnsureProject 可选键: %v", err)
	}
	f.mu.Lock()
	cfg := f.projects[name].Config
	f.mu.Unlock()
	if cfg["limits.containers"] != "5" || cfg["restricted.networks.access"] != "scbr0" ||
		cfg["restricted.storage-pools.access"] != "pool-a,pool-b" {
		t.Fatalf("可选键未设置: %v", cfg)
	}

	// 可选键未提供时移除（回到默认）。
	_, _, updated, err := e.EnsureProject(ctx, EnsureProjectOptions{InternalID: id})
	if err != nil {
		t.Fatalf("EnsureProject 清除可选键: %v", err)
	}
	if !updated {
		t.Fatal("清除可选键应触发更新")
	}
	f.mu.Lock()
	cfg = f.projects[name].Config
	f.mu.Unlock()
	for _, k := range optionalProjectKeys {
		if _, ok := cfg[k]; ok {
			t.Fatalf("可选键 %s 应移除: %v", k, cfg)
		}
	}
}

func TestEnsureProjectRejectsBadID(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	if _, _, _, err := e.EnsureProject(context.Background(), EnsureProjectOptions{InternalID: "bad"}); err == nil {
		t.Fatal("非法内部标识应拒绝")
	}
}
