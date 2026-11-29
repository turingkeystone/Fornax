package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

// 接管已有实例（设计 §4.2：先记录其真实设备、网络、根盘和 Home 数据
// 位置，经显式托管后纳入平台操作范围）。已有 Home 数据先保留原挂载
//（设计 §6.3），显式迁移由管理员安排。向 Incus 实例写入 user.fornax.*
// 元数据属 F12 写入逻辑，本功能只记录本地。

// RecordTakeover 读取已有实例真实状态并持久化接管记录（重复调用覆盖
// 更新；managed 标记保留）。持实例锁执行（复查 M8：防读实例与登记间
// 并发配置修改交错）。
func (e *Executor) RecordTakeover(ctx context.Context, project, name string) (*TakeoverRecord, error) {
	if project == "" || name == "" {
		return nil, fmt.Errorf("executor: 接管记录须指定 project 与 name")
	}
	release, err := e.locks.Acquire(ctx, "takeover-record", []ResourceRef{
		{Kind: KindInstance, ID: project + "/" + name},
	})
	if err != nil {
		return nil, err
	}
	defer release()
	inst, err := e.client.Instance(ctx, project, name)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取接管实例 %s/%s: %w", project, name, err)
	}

	// 实际生效设备以 ExpandedDevices 为准（含 profile 继承的根盘/nic；
	// 官方 GetInstance 经 Render 同时填充分展开集，复查 M4）。外部创建
	// 实例根盘/nic 通常在 default profile，本地 Devices 为空。展开集
	// 缺失时回退本地集（防御旧服务端/fake）。
	devices := inst.ExpandedDevices
	if len(devices) == 0 {
		devices = inst.Devices
	}
	if devices == nil {
		devices = map[string]map[string]string{}
	}
	devicesJSON, err := json.Marshal(devices)
	if err != nil {
		return nil, fmt.Errorf("executor: 序列化设备: %w", err)
	}

	// 根盘：按官方规则 type=disk && path="/" && source 为空识别（与设备
	// 名无关，internal/instance/device.go:10-20 IsRootDiskDevice，复查
	// M5）；设备名 root 仅作优先提示，多名匹配取字典序首个（确定性）。
	rootDisk := rootDiskDevice(devices)
	rootJSON, err := json.Marshal(rootDisk)
	if err != nil {
		return nil, fmt.Errorf("executor: 序列化根盘: %w", err)
	}

	// Home 数据位置：path=/home 的 disk 设备（pool+source 卷引用或
	// source 路径）。
	homeLocation := ""
	for _, d := range devices {
		if d["type"] == "disk" && d["path"] == "/home" {
			if d["pool"] != "" && d["source"] != "" {
				homeLocation = "pool:" + d["pool"] + "/volume:" + d["source"]
			} else {
				homeLocation = d["source"]
			}
			break
		}
	}

	// 网络：nic 设备 + 运行中实际地址（停机/不可读时仅设备）。
	nics := map[string]map[string]string{}
	for devName, d := range devices {
		if d["type"] == "nic" {
			nics[devName] = d
		}
	}
	var addresses map[string]api.InstanceStateNetwork
	if state, err := e.client.InstanceState(ctx, project, name); err == nil {
		addresses = state.Network
	}
	networksJSON, err := json.Marshal(map[string]any{"nics": nics, "addresses": addresses})
	if err != nil {
		return nil, fmt.Errorf("executor: 序列化网络: %w", err)
	}

	rec := &TakeoverRecord{
		Project:      project,
		Name:         name,
		DevicesJSON:  devicesJSON,
		NetworksJSON: networksJSON,
		RootDiskJSON: rootJSON,
		HomeLocation: homeLocation,
		RecordedAt:   time.Now(),
	}
	// 保留既有显式托管标记（重复记录不撤销托管）。
	if existing, err := e.store.Takeover(project, name); err == nil && existing != nil {
		rec.InstanceID = existing.InstanceID
		rec.Managed = existing.Managed
		rec.ManagedAt = existing.ManagedAt
	}
	if err := e.store.SaveTakeover(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// rootDiskDevice 按官方 IsRootDiskDevice 规则（type=disk && path="/" &&
// source 为空，与设备名无关）扫描根盘；设备名 root 优先，其余多名匹配
// 取字典序首个（确定性）。无匹配返回 nil。
func rootDiskDevice(devices map[string]map[string]string) map[string]string {
	var firstName string
	var found map[string]string
	for devName, d := range devices {
		if d["type"] != "disk" || d["path"] != "/" || d["source"] != "" {
			continue
		}
		if devName == "root" {
			return d
		}
		if found == nil || devName < firstName {
			firstName = devName
			found = d
		}
	}
	return found
}

// MarkManaged 显式托管：绑定平台实例标识、置 managed，并以当前实际
// 配置登记期望基线（此后外部变化表现为漂移，规格 §6）。须先有接管记录。
// 持实例锁执行；基线登记与置托管同一事务（复查 M8：半途失败不留孤儿
// 期望基线致未托管目标持续误漂移）。
func (e *Executor) MarkManaged(ctx context.Context, project, name, instanceID string) (*TakeoverRecord, error) {
	if id, err := uuid.Parse(instanceID); err != nil || id == uuid.Nil {
		return nil, fmt.Errorf("executor: 托管实例标识必须为合法非 Nil UUID: %q", instanceID)
	}
	release, err := e.locks.Acquire(ctx, "mark-managed", []ResourceRef{
		{Kind: KindInstance, ID: project + "/" + name},
	})
	if err != nil {
		return nil, err
	}
	defer release()
	rec, err := e.store.Takeover(project, name)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("executor: 接管记录不存在（先记录后托管）: %s/%s", project, name)
	}

	// 读取当前实际配置登记期望基线。
	inst, err := e.client.Instance(ctx, project, name)
	if err != nil {
		return nil, fmt.Errorf("executor: 托管读取实例 %s/%s: %w", project, name, err)
	}
	_, _, cv := metadataOf(inst.Config)
	now := time.Now()
	if err := e.store.MarkManagedWithExpected(ExpectedConfig{
		Kind:          KindInstance,
		Project:       project,
		Name:          name,
		Snapshot:      instanceSnapshot(inst.Config, inst.Devices),
		ConfigVersion: cv,
	}, instanceID, now); err != nil {
		return nil, err
	}
	rec.InstanceID = instanceID
	rec.Managed = true
	rec.ManagedAt = now
	return rec, nil
}
