package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// F13 存储与资源目录（迁移 00014 project_pool_grants、池/GPU 发现登记、
// 默认根盘池、GPU 独占、Project 获准池清单）。

func TestProjectPoolGrantsMigration(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())
	tableExists := func() bool {
		var reg *string
		if err := s.Pool().QueryRow(ctx, `SELECT to_regclass('public.project_pool_grants')::text`).Scan(&reg); err != nil {
			t.Fatalf("查询表存在性: %v", err)
		}
		return reg != nil
	}
	if _, err := m.UpTo(ctx, 13); err != nil {
		t.Fatalf("UpTo(13): %v", err)
	}
	if tableExists() {
		t.Fatal("迁移 00014 前不应有 project_pool_grants")
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !tableExists() {
		t.Fatal("迁移 00014 后应有 project_pool_grants")
	}
	// (project_id, pool_id) 唯一约束。
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	pool := mustPool(t, s, node)
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO project_pool_grants (project_id, pool_id) VALUES ($1, $2)`, proj, pool); err != nil {
		t.Fatalf("插入获准池: %v", err)
	}
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO project_pool_grants (project_id, pool_id) VALUES ($1, $2)`, proj, pool); err == nil {
		t.Fatal("重复 (project_id, pool_id) 应被唯一约束拒绝")
	}
	// 回滚到 13（含 00014 与其后追加迁移）删除表。
	if _, err := m.DownTo(ctx, 13); err != nil {
		t.Fatalf("DownTo(13): %v", err)
	}
	if tableExists() {
		t.Fatal("Down 后 project_pool_grants 应删除")
	}
}

func TestUpsertDiscoveredPools(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	// 首次登记。
	err := s.UpsertDiscoveredPools(ctx, node, []DiscoveredPool{
		{Name: "pool-a", Driver: "zfs", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600},
	})
	if err != nil {
		t.Fatalf("登记池: %v", err)
	}
	pools, err := s.ListPoolsByNode(ctx, node)
	if err != nil || len(pools) != 1 {
		t.Fatalf("列出池: %+v %v", pools, err)
	}
	p := pools[0]
	if p.Name != "pool-a" || p.Driver != "zfs" || *p.TotalBytes != 1000 || *p.UsedBytes != 400 || *p.AvailableBytes != 600 {
		t.Fatalf("池登记字段错误: %+v", p)
	}
	if p.ObservedAt == nil {
		t.Fatal("应记录观测时间")
	}
	// 设为默认根盘池后再次发现更新容量，保留 is_default_root 与 id。
	if err := s.SetDefaultRootPool(ctx, node, p.ID); err != nil {
		t.Fatalf("设默认根盘池: %v", err)
	}
	err = s.UpsertDiscoveredPools(ctx, node, []DiscoveredPool{
		{Name: "pool-a", Driver: "zfs", TotalBytes: 1000, UsedBytes: 700, AvailableBytes: 300},
	})
	if err != nil {
		t.Fatalf("更新池: %v", err)
	}
	pools, _ = s.ListPoolsByNode(ctx, node)
	if len(pools) != 1 {
		t.Fatalf("幂等登记不应新增池: %+v", pools)
	}
	p = pools[0]
	if !p.IsDefaultRoot || *p.UsedBytes != 700 {
		t.Fatalf("更新应保留默认标记并刷新使用量: %+v", p)
	}
}

func TestSetDefaultRootPool(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	other := mustNode(t, s)
	p1 := mustPool(t, s, node)
	p2 := mustPool(t, s, node)
	foreign := mustPool(t, s, other)

	if err := s.SetDefaultRootPool(ctx, node, p1); err != nil {
		t.Fatalf("设 p1 默认: %v", err)
	}
	// 切换默认到 p2（清除 p1）。
	if err := s.SetDefaultRootPool(ctx, node, p2); err != nil {
		t.Fatalf("设 p2 默认: %v", err)
	}
	def, err := s.DefaultRootPoolByNode(ctx, node)
	if err != nil || def.ID != p2 {
		t.Fatalf("默认根盘池应为 p2: %+v %v", def, err)
	}
	// 跨节点池拒绝。
	if err := s.SetDefaultRootPool(ctx, node, foreign); !errors.Is(err, ErrNotFound) {
		t.Fatalf("跨节点池应 ErrNotFound: %v", err)
	}
	// 不存在池拒绝。
	if err := s.SetDefaultRootPool(ctx, node, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在池应 ErrNotFound: %v", err)
	}
}

func TestUpsertDiscoveredGPUs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	err := s.UpsertDiscoveredGPUs(ctx, node, []DiscoveredGPU{
		{DeviceID: "GPU-abc", PCIAddress: "0000:01:00.0", Driver: "nvidia", Nvidia: true},
	})
	if err != nil {
		t.Fatalf("登记 GPU: %v", err)
	}
	gpus, err := s.ListGPUsByNode(ctx, node)
	if err != nil || len(gpus) != 1 {
		t.Fatalf("列出 GPU: %+v %v", gpus, err)
	}
	g := gpus[0]
	if g.DeviceID != "GPU-abc" || *g.PCIAddress != "0000:01:00.0" || g.Exclusive {
		t.Fatalf("GPU 登记字段错误: %+v", g)
	}
	// 设独占后 PCI 重映射更新，保留 exclusive。
	if err := s.SetGPUExclusive(ctx, g.ID, true); err != nil {
		t.Fatalf("设独占: %v", err)
	}
	err = s.UpsertDiscoveredGPUs(ctx, node, []DiscoveredGPU{
		{DeviceID: "GPU-abc", PCIAddress: "0000:02:00.0", Driver: "nvidia", Nvidia: true},
	})
	if err != nil {
		t.Fatalf("更新 GPU: %v", err)
	}
	gpus, _ = s.ListGPUsByNode(ctx, node)
	if len(gpus) != 1 || !gpus[0].Exclusive || *gpus[0].PCIAddress != "0000:02:00.0" {
		t.Fatalf("更新应保留独占比刷新 PCI: %+v", gpus)
	}
}

func TestSetGPUExclusiveConflict(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	gpu := mustGPU(t, s, node, false)
	i1 := mustInstance(t, s, proj, node)
	i2 := mustInstance(t, s, proj, node)
	// 两个实例共享（非独占）。
	if _, err := s.CreateGPUAssignment(ctx, gpu, i1); err != nil {
		t.Fatalf("分配 i1: %v", err)
	}
	if _, err := s.CreateGPUAssignment(ctx, gpu, i2); err != nil {
		t.Fatalf("分配 i2: %v", err)
	}
	// 置独占冲突（>1 分配）。
	err := s.SetGPUExclusive(ctx, gpu, true)
	if !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("多分配置独占应冲突: %v", err)
	}
	// 释放一个后可置独占（剩 1 分配）。
	a, _ := s.ActiveGPUAssignment(ctx, gpu, i2)
	if err := s.ReleaseGPUAssignment(ctx, a.ID); err != nil {
		t.Fatalf("释放 i2: %v", err)
	}
	if err := s.SetGPUExclusive(ctx, gpu, true); err != nil {
		t.Fatalf("单分配置独占应成功: %v", err)
	}
	// 取消独占无冲突。
	if err := s.SetGPUExclusive(ctx, gpu, false); err != nil {
		t.Fatalf("取消独占应成功: %v", err)
	}
	// 不存在 GPU。
	if err := s.SetGPUExclusive(ctx, uuid.New(), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在 GPU 应 ErrNotFound: %v", err)
	}
}

func TestProjectPoolGrants(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	p1 := mustPool(t, s, node)
	p2 := mustPool(t, s, node)

	// 未配置：configured=false（默认允许全部）。
	granted, configured, err := s.ProjectPoolGranted(ctx, proj, p1)
	if err != nil || configured || granted {
		t.Fatalf("未配置应 configured=false: %v %v %v", granted, configured, err)
	}
	// 配置 {p1}。
	if err := s.SetProjectPoolGrants(ctx, proj, []uuid.UUID{p1}); err != nil {
		t.Fatalf("配置获准池: %v", err)
	}
	granted, configured, err = s.ProjectPoolGranted(ctx, proj, p1)
	if err != nil || !configured || !granted {
		t.Fatalf("p1 应获准: %v %v %v", granted, configured, err)
	}
	granted, configured, err = s.ProjectPoolGranted(ctx, proj, p2)
	if err != nil || !configured || granted {
		t.Fatalf("p2 应未获准: %v %v %v", granted, configured, err)
	}
	list, err := s.ListProjectPoolGrants(ctx, proj)
	if err != nil || len(list) != 1 || list[0] != p1 {
		t.Fatalf("获准清单应为 {p1}: %+v %v", list, err)
	}
	// 整体替换为 {p2}（去重）。
	if err := s.SetProjectPoolGrants(ctx, proj, []uuid.UUID{p2, p2}); err != nil {
		t.Fatalf("替换获准池: %v", err)
	}
	list, _ = s.ListProjectPoolGrants(ctx, proj)
	if len(list) != 1 || list[0] != p2 {
		t.Fatalf("替换后应为 {p2}: %+v", list)
	}
	// 清空回到默认。
	if err := s.SetProjectPoolGrants(ctx, proj, nil); err != nil {
		t.Fatalf("清空获准池: %v", err)
	}
	_, configured, _ = s.ProjectPoolGranted(ctx, proj, p1)
	if configured {
		t.Fatal("清空后应 configured=false")
	}
}
