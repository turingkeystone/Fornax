package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/protobuf/types/known/timestamppb"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
)

// 库存、事件与对账（设计 §4.2：周期性完整读取实例与卷配置 + Incus
// 生命周期/操作事件；事件连接恢复时立即对账；外部变化表现为漂移）。
// 库存摘要 JSON 格式见 docs/specs/F11-executor-base.md §5（供 Agent
// ReconcileReport inventory_summary，F10 §13.7）。

// InstanceEntry 为库存实例条目（完整配置与设备）。
type InstanceEntry struct {
	Project         string                       `json:"project"`
	Name            string                       `json:"name"`
	Type            string                       `json:"type"`
	Status          string                       `json:"status"`
	StatusCode      int                          `json:"status_code"`
	InstanceID      string                       `json:"instance_id"`
	JobID           string                       `json:"job_id"`
	ConfigVersion   int64                        `json:"config_version"`
	Config          map[string]string            `json:"config"`
	Devices         map[string]map[string]string `json:"devices"`
	ExpandedConfig  map[string]string            `json:"expanded_config"`
	ExpandedDevices map[string]map[string]string `json:"expanded_devices"`
}

// VolumeEntry 为库存卷条目（完整配置）。
type VolumeEntry struct {
	Pool        string            `json:"pool"`
	Project     string            `json:"project"`
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	ContentType string            `json:"content_type"`
	Config      map[string]string `json:"config"`
	UsedBy      []string          `json:"used_by"`
}

// PoolEntry 为存储池摘要（F13 扩展容量/使用，供中央登记）。
type PoolEntry struct {
	Name           string `json:"name"`
	Driver         string `json:"driver"`
	Status         string `json:"status"`
	TotalBytes     uint64 `json:"total_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

// GPUEntry 为物理 GPU 摘要（F13：稳定标识 + 当前 PCI 映射 + 驱动）。
type GPUEntry struct {
	DeviceID   string `json:"device_id"`
	PCIAddress string `json:"pci_address"`
	Driver     string `json:"driver"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Nvidia     bool   `json:"nvidia"`
}

// NetworkEntry 为受管网络摘要。
type NetworkEntry struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Managed bool   `json:"managed"`
	Status  string `json:"status"`
}

// Inventory 为一次完整库存读取结果。
type Inventory struct {
	CollectedAt  time.Time       `json:"collected_at"`
	Architecture string          `json:"architecture"`
	Instances    []InstanceEntry `json:"instances"`
	Volumes      []VolumeEntry   `json:"volumes"`
	Pools        []PoolEntry     `json:"pools"`
	GPUs         []GPUEntry      `json:"gpus"`
	Networks     []NetworkEntry  `json:"networks"`
}

// inventoryManager 管理库存缓存、事件订阅、周期/触发对账与漂移检测。
type inventoryManager struct {
	client   *IncusClient
	store    *Store
	interval time.Duration

	mu          sync.RWMutex
	current     *Inventory
	lastCleanup time.Time // 记录保留清理上次执行时刻（mu 下，复查 M3）

	subMu sync.Mutex
	subs  map[chan *executorv1.ExecutorEvent]struct{}

	reconcileCh chan string
}

func newInventoryManager(client *IncusClient, store *Store, interval time.Duration) *inventoryManager {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	return &inventoryManager{
		client:      client,
		store:       store,
		interval:    interval,
		subs:        make(map[chan *executorv1.ExecutorEvent]struct{}),
		reconcileCh: make(chan string, 1),
	}
}

// run 启动库存循环：首次完整读取 → 周期对账 + 事件触发对账 + 事件流
// 断线重连（恢复即对账）。ctx 取消退出。
func (m *inventoryManager) run(ctx context.Context) {
	if err := m.reconcile(ctx, "startup"); err != nil {
		slog.Error("executor: 首次库存读取失败", "error", err)
	}
	go m.eventLoop(ctx)

	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.requestReconcile("periodic")
		case reason := <-m.reconcileCh:
			if reason == "event" {
				// 防抖：合并短时间内的连续事件触发。
				select {
				case <-ctx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
			if err := m.reconcile(ctx, reason); err != nil {
				slog.Error("executor: 对账失败", "reason", reason, "error", err)
			}
		}
	}
}

// requestReconcile 非阻塞请求一次对账（chan 容量 1 天然合并）。
func (m *inventoryManager) requestReconcile(reason string) {
	select {
	case m.reconcileCh <- reason:
	default:
	}
}

// eventLoop 订阅全 Project 生命周期/操作事件。官方客户端不自动重连：
// 通道关闭（断线）→ 立即对账 → 按退避等待后重连（1s 起指数，上限 30s）
// → 重连成功再立即对账。退避仅在连接稳定（收到事件或持续 ≥30s）后重置
// （复查 M9：flapping——接受连接即关闭——不得重置退避形成 dial 热循环
// 与对账风暴）；断线重连前同样按退避等待。
func (m *inventoryManager) eventLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		listener, err := m.client.Events()
		if err != nil {
			slog.Warn("executor: 事件流连接失败", "error", err, "retry_in", backoff)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		ch := listener.AddChannel(nil, 0)
		// 事件连接恢复：立即对账。
		m.requestReconcile("reconnect")

		connectedAt := time.Now()
		gotEvent := false
		disconnected := false
		for !disconnected && ctx.Err() == nil {
			select {
			case <-ctx.Done():
				listener.Disconnect()
				return
			case ev, ok := <-ch:
				if !ok {
					disconnected = true
					break
				}
				gotEvent = true
				m.handleEvent(ev)
			}
		}
		listener.Disconnect()
		if ctx.Err() != nil {
			return
		}
		// 断线：立即对账（外部变化可能已在断线期间发生）。
		m.requestReconcile("reconnect")
		// 连接稳定才重置退避；flapping（即连即断）保持退避增长。
		if gotEvent || time.Since(connectedAt) >= eventStableAfter {
			backoff = time.Second
		}
		// 断线重连前按退避等待（复查 M9）。
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = nextBackoff(backoff)
	}
}

// eventStableAfter 为事件连接稳定判定时长（≥3 个服务端 10s ping 周期）。
const eventStableAfter = 30 * time.Second

// sleepCtx 等待 d 或 ctx 取消；返回 false 表示 ctx 已取消。
func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// nextBackoff 指数退避（上限 30s，规格 §5）。
func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

// handleEvent 处理单条事件：lifecycle 产出 InventoryChange 推送订阅者；
// lifecycle/operation 均触发防抖对账。
func (m *inventoryManager) handleEvent(ev api.Event) {
	if ev.Type == "lifecycle" {
		var lc api.EventLifecycle
		if err := json.Unmarshal(ev.Metadata, &lc); err == nil {
			kind, id := parseEventSource(lc.Source, ev.Project)
			m.emit(&executorv1.ExecutorEvent{Body: &executorv1.ExecutorEvent_Change{
				Change: &executorv1.InventoryChange{
					ResourceKind: kind,
					ResourceId:   id,
					ChangeKind:   lc.Action,
					Summary:      ev.Metadata,
					OccurredAt:   timestamppb.New(ev.Timestamp),
				},
			}})
		}
	}
	m.requestReconcile("event")
}

// parseEventSource 从事件 source URL 解析资源种类与标识（ID 规范与锁
// 一致：实例 project/name；卷 pool/project/name）。
func parseEventSource(source, project string) (kind, id string) {
	parts := strings.Split(strings.TrimPrefix(source, "/1.0/"), "/")
	switch {
	case len(parts) >= 2 && parts[0] == "instances":
		return "instance", project + "/" + parts[1]
	case len(parts) >= 5 && parts[0] == "storage-pools" && parts[2] == "volumes":
		return "volume", parts[1] + "/" + project + "/" + parts[4]
	case len(parts) >= 2 && parts[0] == "networks":
		return "network", parts[1]
	case len(parts) >= 2 && parts[0] == "storage-pools":
		return "pool", parts[1]
	default:
		return "unknown", source
	}
}

// reconcile 完整读取库存、漂移检测、更新缓存并推送对账完成通知。
func (m *inventoryManager) reconcile(ctx context.Context, reason string) error {
	inv, err := m.readInventory(ctx)
	if err != nil {
		return err
	}
	drifts := m.detectDrift(inv)

	m.mu.Lock()
	m.current = inv
	m.mu.Unlock()

	for _, d := range drifts {
		slog.Warn("executor: 配置漂移", "kind", d.ResourceKind, "id", d.ResourceId)
		m.emit(&executorv1.ExecutorEvent{Body: &executorv1.ExecutorEvent_Drift{Drift: d}})
	}
	m.emit(&executorv1.ExecutorEvent{Body: &executorv1.ExecutorEvent_Reconciled{
		Reconciled: &executorv1.ReconcileNotice{
			CompletedAt: timestamppb.New(inv.CollectedAt),
			Reason:      reason,
			DriftCount:  uint32(len(drifts)),
		},
	}})
	// 记录保留清理（复查 M3）：至多每小时一次，以新鲜库存判定接管目标
	// 存在性；清理失败仅记日志，不影响对账结果。
	m.mu.Lock()
	due := time.Since(m.lastCleanup) >= recordCleanupInterval
	if due {
		m.lastCleanup = time.Now()
	}
	m.mu.Unlock()
	if due {
		m.cleanupRecords(inv)
	}
	return nil
}

// recordCleanupInterval 为记录保留清理最小间隔。
const recordCleanupInterval = time.Hour

// cleanupRecords 清理超期终态执行记录与已删除实例的超期未托管接管记录。
func (m *inventoryManager) cleanupRecords(inv *Inventory) {
	now := time.Now()
	if n, err := m.store.cleanupExecutions(now); err != nil {
		slog.Warn("executor: 清理超期执行记录失败", "error", err)
	} else if n > 0 {
		slog.Info("executor: 清理超期终态执行记录", "count", n)
	}
	present := make(map[string]bool, len(inv.Instances))
	for _, inst := range inv.Instances {
		present[inst.Project+"/"+inst.Name] = true
	}
	if n, err := m.store.cleanupTakeoverRecords(present, now); err != nil {
		slog.Warn("executor: 清理超期接管记录失败", "error", err)
	} else if n > 0 {
		slog.Info("executor: 清理超期未托管接管记录", "count", n)
	}
}

// readInventory 完整读取实例/卷/池/网络（设计 §4.2 周期性完整读取）。
func (m *inventoryManager) readInventory(ctx context.Context) (*Inventory, error) {
	instances, err := m.client.Instances(ctx)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取实例库存: %w", err)
	}
	pools, err := discoverPools(ctx, m.client)
	if err != nil {
		return nil, err
	}
	gpus, err := discoverGPUs(ctx, m.client)
	if err != nil {
		return nil, err
	}
	networks, err := m.client.Networks(ctx)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取网络: %w", err)
	}
	inv := &Inventory{CollectedAt: time.Now()}
	for _, inst := range instances {
		iid, jid, cv := metadataOf(inst.Config)
		inv.Instances = append(inv.Instances, InstanceEntry{
			Project:         inst.Project,
			Name:            inst.Name,
			Type:            inst.Type,
			Status:          inst.Status,
			StatusCode:      int(inst.StatusCode),
			InstanceID:      iid,
			JobID:           jid,
			ConfigVersion:   cv,
			Config:          inst.Config,
			Devices:         inst.Devices,
			ExpandedConfig:  inst.ExpandedConfig,
			ExpandedDevices: inst.ExpandedDevices,
		})
	}
	for _, pool := range pools {
		inv.Pools = append(inv.Pools, PoolEntry{
			Name: pool.Name, Driver: pool.Driver, Status: pool.Status,
			TotalBytes: pool.TotalBytes, UsedBytes: pool.UsedBytes, AvailableBytes: pool.AvailableBytes,
		})
		volumes, err := m.client.Volumes(ctx, pool.Name)
		if err != nil {
			return nil, fmt.Errorf("executor: 读取池 %s 卷库存: %w", pool.Name, err)
		}
		for _, vol := range volumes {
			inv.Volumes = append(inv.Volumes, VolumeEntry{
				Pool:        pool.Name,
				Project:     vol.Project,
				Name:        vol.Name,
				Type:        vol.Type,
				ContentType: vol.ContentType,
				Config:      vol.Config,
				UsedBy:      vol.UsedBy,
			})
		}
	}
	for _, g := range gpus {
		inv.GPUs = append(inv.GPUs, GPUEntry{
			DeviceID: g.DeviceID, PCIAddress: g.PCIAddress, Driver: g.Driver,
			Vendor: g.Vendor, Product: g.Product, Nvidia: g.Nvidia,
		})
	}
	for _, net := range networks {
		inv.Networks = append(inv.Networks, NetworkEntry{Name: net.Name, Type: net.Type, Managed: net.Managed, Status: net.Status})
	}
	// 节点主架构（镜像架构适配前置，设计 §5.2/§7.1）：取服务端支持架构首项，
	// 缺省回退内核架构。读取失败不阻断库存上报（架构留空，创建侧 fail-closed）。
	if info, serr := m.client.ServerInfo(ctx); serr != nil {
		slog.Warn("executor: 读取服务端架构失败（库存仍上报，架构待补）", "error", serr)
	} else if len(info.Environment.Architectures) > 0 {
		inv.Architecture = info.Environment.Architectures[0]
	} else {
		inv.Architecture = info.Environment.KernelArchitecture
	}
	return inv, nil
}

// detectDrift 比对平台期望快照与实际配置（规格 §6）。期望缺失的目标
// 不判漂移（未纳管）；目标被外部删除以 actual=null 报告。
func (m *inventoryManager) detectDrift(inv *Inventory) []*executorv1.DriftItem {
	expected, err := m.store.AllExpected()
	if err != nil {
		slog.Error("executor: 读取期望快照失败", "error", err)
		return nil
	}
	instByKey := make(map[string]InstanceEntry, len(inv.Instances))
	for _, inst := range inv.Instances {
		instByKey[inst.Project+"/"+inst.Name] = inst
	}
	volByKey := make(map[string]VolumeEntry, len(inv.Volumes))
	for _, vol := range inv.Volumes {
		volByKey[vol.Pool+"/"+vol.Project+"/"+vol.Name] = vol
	}
	var drifts []*executorv1.DriftItem
	for _, exp := range expected {
		var id string
		var actual []byte
		switch exp.Kind {
		case KindInstance:
			id = exp.Project + "/" + exp.Name
			if inst, ok := instByKey[id]; ok {
				actual = instanceSnapshot(inst.Config, inst.Devices)
			}
		case KindVolume:
			id = exp.Pool + "/" + exp.Project + "/" + exp.Name
			if vol, ok := volByKey[id]; ok {
				actual = volumeSnapshot(vol.Config)
			}
		default:
			continue
		}
		if actual == nil {
			actual = []byte("null")
		}
		if !bytes.Equal(normalizeJSON(exp.Snapshot), normalizeJSON(actual)) {
			drifts = append(drifts, &executorv1.DriftItem{
				ResourceKind:    string(exp.Kind),
				ResourceId:      id,
				DesiredSnapshot: exp.Snapshot,
				ActualSnapshot:  actual,
				DetectedAt:      timestamppb.New(inv.CollectedAt),
			})
		}
	}
	return drifts
}

// instanceSnapshot 构造实例期望/实际快照（本地配置 + 设备，不含 profile
// 展开；nil 映射规范化为空对象）。
func instanceSnapshot(cfg map[string]string, devices map[string]map[string]string) []byte {
	if cfg == nil {
		cfg = map[string]string{}
	}
	if devices == nil {
		devices = map[string]map[string]string{}
	}
	b, _ := json.Marshal(map[string]any{"config": cfg, "devices": devices})
	return b
}

// volumeSnapshot 构造卷期望/实际快照。
func volumeSnapshot(cfg map[string]string) []byte {
	if cfg == nil {
		cfg = map[string]string{}
	}
	b, _ := json.Marshal(map[string]any{"config": cfg})
	return b
}

// normalizeJSON 规范化 JSON（对象键排序，encoding/json 对 map 键排序）。
func normalizeJSON(b []byte) []byte {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return b
	}
	out, err := json.Marshal(v)
	if err != nil {
		return b
	}
	return out
}

// snapshot 返回最近一次对账缓存（未就绪返回错误）。
func (m *inventoryManager) snapshot() (*Inventory, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil, fmt.Errorf("executor: 库存尚未就绪")
	}
	return m.current, nil
}

// summaryJSON 返回库存摘要 JSON 与采集时刻（Inventory RPC / Agent 上报）。
func (m *inventoryManager) summaryJSON() ([]byte, time.Time, error) {
	inv, err := m.snapshot()
	if err != nil {
		return nil, time.Time{}, err
	}
	b, err := json.Marshal(inv)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("executor: 序列化库存摘要: %w", err)
	}
	return b, inv.CollectedAt, nil
}

// metaLookup 从库存缓存读取目标实际配置（锁管理器 config_version 核验）。
func (m *inventoryManager) metaLookup(ref ResourceRef) (map[string]string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil, false
	}
	switch ref.Kind {
	case KindInstance:
		for _, inst := range m.current.Instances {
			if inst.Project+"/"+inst.Name == ref.ID {
				return inst.Config, true
			}
		}
	case KindVolume:
		for _, vol := range m.current.Volumes {
			if vol.Pool+"/"+vol.Project+"/"+vol.Name == ref.ID {
				return vol.Config, true
			}
		}
	}
	return nil, false
}

// subscribe 注册事件订阅者（WatchEvents）；缓冲 64，慢消费者丢弃不阻塞。
func (m *inventoryManager) subscribe() chan *executorv1.ExecutorEvent {
	ch := make(chan *executorv1.ExecutorEvent, 64)
	m.subMu.Lock()
	m.subs[ch] = struct{}{}
	m.subMu.Unlock()
	return ch
}

func (m *inventoryManager) unsubscribe(ch chan *executorv1.ExecutorEvent) {
	m.subMu.Lock()
	delete(m.subs, ch)
	m.subMu.Unlock()
}

func (m *inventoryManager) emit(ev *executorv1.ExecutorEvent) {
	m.subMu.Lock()
	defer m.subMu.Unlock()
	for ch := range m.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}
