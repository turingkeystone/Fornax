package observ

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 指标查询（设计 §10.1/§2.1）：节点最近采样（上限 vs 实际）与实例用量摘要。
// 数据源为 F08 入库的 metrics_samples（最近观测）与对账登记的 storage_pools/gpus
// 目录（身份/容量）。实例级实际用量（instances.observed_state）当前无写入方，
// 原样返回（不伪造）；实例相关池/GPU 实际用量经节点采样按归属关联展示。

// MetricsService 提供指标查询。
type MetricsService struct {
	st *store.Store
	az *authz.Engine
}

// NewMetricsService 构建指标查询服务。
func NewMetricsService(st *store.Store, az *authz.Engine) (*MetricsService, error) {
	if st == nil || az == nil {
		return nil, fmt.Errorf("observ: MetricsService 需要 Store 与授权引擎")
	}
	return &MetricsService{st: st, az: az}, nil
}

// SampleView 为一条节点级指标最近采样（payload 原样 protojson）。
type SampleView struct {
	MetricType string          `json:"metric_type"`
	SampledAt  time.Time       `json:"sampled_at"`
	Payload    json.RawMessage `json:"payload"`
}

// PoolUsageView 为存储池容量与实际使用（上限 vs 实际）。
type PoolUsageView struct {
	PoolID         uuid.UUID  `json:"pool_id"`
	Name           string     `json:"name"`
	Driver         string     `json:"driver"`
	TotalBytes     *int64     `json:"total_bytes"`
	UsedBytes      *int64     `json:"used_bytes"`
	AvailableBytes *int64     `json:"available_bytes"`
	UsedPercent    *float64   `json:"used_percent"`
	IsDefaultRoot  bool       `json:"is_default_root"`
	ObservedAt     *time.Time `json:"observed_at"`
}

// GPUUsageView 为 GPU 显存上限与实际占用。
type GPUUsageView struct {
	GPUID             uuid.UUID  `json:"gpu_id"`
	DeviceID          string     `json:"device_id"`
	Exclusive         bool       `json:"exclusive"`
	MemoryTotalBytes  *uint64    `json:"memory_total_bytes"`
	MemoryUsedBytes   *uint64    `json:"memory_used_bytes"`
	MemoryUsedPercent *float64   `json:"memory_used_percent"`
	ObservedAt        *time.Time `json:"observed_at"`
}

// NodeMetricsView 为节点指标视图（最近采样 + 池/GPU 上限 vs 实际 + 最近观测）。
type NodeMetricsView struct {
	NodeID         uuid.UUID       `json:"node_id"`
	LastObservedAt *time.Time      `json:"last_observed_at"`
	Samples        []SampleView    `json:"samples"`
	StoragePools   []PoolUsageView `json:"storage_pools"`
	GPUs           []GPUUsageView  `json:"gpus"`
}

// NodeMetrics 读取节点指标视图（管理员，HTTP 层 node_manage 门控）。
func (s *MetricsService) NodeMetrics(ctx context.Context, nodeID uuid.UUID) (*NodeMetricsView, error) {
	n, err := s.st.NodeDetailByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	view := &NodeMetricsView{NodeID: nodeID, LastObservedAt: n.LastObservedAt,
		Samples: make([]SampleView, 0), StoragePools: make([]PoolUsageView, 0), GPUs: make([]GPUUsageView, 0)}

	samples, err := s.st.LatestMetricsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	poolSamples := make(map[uuid.UUID]store.MetricsSampleRow)
	gpuSamples := make(map[uuid.UUID]store.MetricsSampleRow)
	for _, m := range samples {
		switch m.MetricType {
		case store.MetricStoragePool, store.MetricGPU:
			// 资源级逐资源最近采样单独读取（LatestMetricsByNode 仅任意一条）。
		default:
			view.Samples = append(view.Samples, SampleView{MetricType: m.MetricType, SampledAt: m.SampledAt, Payload: m.Payload})
		}
	}
	if err := s.collectResourceSamples(ctx, nodeID, poolSamples, gpuSamples); err != nil {
		return nil, err
	}

	pools, err := s.st.ListPoolsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	for _, p := range pools {
		pv := PoolUsageView{PoolID: p.ID, Name: p.Name, Driver: p.Driver,
			TotalBytes: p.TotalBytes, UsedBytes: p.UsedBytes, AvailableBytes: p.AvailableBytes,
			IsDefaultRoot: p.IsDefaultRoot, ObservedAt: p.ObservedAt}
		if m, ok := poolSamples[p.ID]; ok {
			overlayPoolUsage(&pv, m)
		}
		pv.UsedPercent = usedPercent(pv.UsedBytes, pv.TotalBytes)
		view.StoragePools = append(view.StoragePools, pv)
	}

	gpus, err := s.st.ListGPUsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	for _, g := range gpus {
		gv := GPUUsageView{GPUID: g.ID, DeviceID: g.DeviceID, Exclusive: g.Exclusive, ObservedAt: g.ObservedAt}
		if m, ok := gpuSamples[g.ID]; ok {
			overlayGPUUsage(&gv, m)
		}
		gv.MemoryUsedPercent = usedPercentU(gv.MemoryUsedBytes, gv.MemoryTotalBytes)
		view.GPUs = append(view.GPUs, gv)
	}
	return view, nil
}

// collectResourceSamples 读取逐资源最近采样并按平台 UUID 索引。
func (s *MetricsService) collectResourceSamples(ctx context.Context, nodeID uuid.UUID, pools, gpus map[uuid.UUID]store.MetricsSampleRow) error {
	ps, err := s.st.LatestResourceMetrics(ctx, nodeID, store.MetricStoragePool, "poolId")
	if err != nil {
		return err
	}
	for _, m := range ps {
		if id, ok := payloadUUID(m.Payload, "poolId"); ok {
			pools[id] = m
		}
	}
	gs, err := s.st.LatestResourceMetrics(ctx, nodeID, store.MetricGPU, "gpuId")
	if err != nil {
		return err
	}
	for _, m := range gs {
		if id, ok := payloadUUID(m.Payload, "gpuId"); ok {
			gpus[id] = m
		}
	}
	return nil
}

func overlayPoolUsage(pv *PoolUsageView, m store.MetricsSampleRow) {
	p, err := parsePayload(m.Payload)
	if err != nil {
		return
	}
	// 采样更近覆盖目录（规格 §2.1）；零值采样（protojson 键缺失按 0）同样
	// 覆盖，不得保留目录旧值（复查 B1）。
	if v, ok := numericField(p, "totalBytes"); ok {
		n := int64(v)
		pv.TotalBytes = &n
	}
	if v, ok := numericField(p, "usedBytes"); ok {
		n := int64(v)
		pv.UsedBytes = &n
	}
	if pv.TotalBytes != nil && pv.UsedBytes != nil {
		avail := *pv.TotalBytes - *pv.UsedBytes
		if avail < 0 {
			avail = 0
		}
		pv.AvailableBytes = &avail
	}
	t := m.SampledAt
	pv.ObservedAt = &t
}

func overlayGPUUsage(gv *GPUUsageView, m store.MetricsSampleRow) {
	p, err := parsePayload(m.Payload)
	if err != nil {
		return
	}
	if v, ok := numericField(p, "memoryTotalBytes"); ok {
		n := uint64(v)
		gv.MemoryTotalBytes = &n
	}
	if v, ok := numericField(p, "memoryUsedBytes"); ok {
		n := uint64(v)
		gv.MemoryUsedBytes = &n
	}
	t := m.SampledAt
	gv.ObservedAt = &t
}

func usedPercent(used, total *int64) *float64 {
	if used == nil || total == nil || *total <= 0 {
		return nil
	}
	v := float64(*used) / float64(*total) * 100
	return &v
}

func usedPercentU(used, total *uint64) *float64 {
	if used == nil || total == nil || *total == 0 {
		return nil
	}
	v := float64(*used) / float64(*total) * 100
	return &v
}

func payloadUUID(raw json.RawMessage, key string) (uuid.UUID, bool) {
	p, err := parsePayload(raw)
	if err != nil {
		return uuid.Nil, false
	}
	s, _ := p[key].(string)
	if s == "" {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}

// InstanceLimits 为实例配置上限（desired_config 摘要）。
type InstanceLimits struct {
	CPULimit          *int64     `json:"cpu_limit"`
	MemoryLimitBytes  *int64     `json:"memory_limit_bytes"`
	RootDiskSizeBytes *int64     `json:"root_disk_size_bytes"`
	RootDiskPoolID    *uuid.UUID `json:"root_disk_pool_id"`
}

// InstanceMetricsView 为实例用量摘要（配置上限 + 观测摘要 + 关联池/GPU 实际使用）。
type InstanceMetricsView struct {
	InstanceID     uuid.UUID       `json:"instance_id"`
	NodeID         uuid.UUID       `json:"node_id"`
	LifecycleState string          `json:"lifecycle_state"`
	Limits         InstanceLimits  `json:"limits"`
	ObservedState  json.RawMessage `json:"observed_state"`
	ObservedAt     *time.Time      `json:"observed_at"`
	GPUs           []GPUUsageView  `json:"gpus"`
	RootDiskPool   *PoolUsageView  `json:"root_disk_pool"`
}

// InstanceMetrics 读取实例用量摘要（实例 view 授权，E4）。
func (s *MetricsService) InstanceMetrics(ctx context.Context, userID, instanceID uuid.UUID) (*InstanceMetricsView, error) {
	dec, err := s.az.Authorize(ctx, userID, authz.ActionInstanceView, authz.InstanceTarget(instanceID))
	if err != nil {
		return nil, fmt.Errorf("observ: 授权判定: %w", err)
	}
	if !dec.Allowed {
		switch dec.Reason {
		case authz.DenyTargetNotFound:
			return nil, &jobs.Error{Kind: jobs.ErrNotFound, Reason: "target_not_found", Message: "目标不存在"}
		case authz.DenyScopeMismatch:
			return nil, &jobs.Error{Kind: jobs.ErrInvalid, Reason: "scope_mismatch", Message: "目标与操作不匹配"}
		default:
			return nil, &jobs.Error{Kind: jobs.ErrForbidden, Reason: "no_grant", Message: "无此操作权限"}
		}
	}
	r, err := s.st.InstanceRecordByID(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	view := &InstanceMetricsView{InstanceID: r.ID, NodeID: r.NodeID, LifecycleState: r.LifecycleState,
		ObservedState: r.ObservedState, ObservedAt: r.ObservedAt, GPUs: make([]GPUUsageView, 0)}
	view.Limits = parseInstanceLimits(r.DesiredConfig)

	// 关联 GPU 实际显存占用（节点 GPU 采样按分配关系关联）。
	assigns, err := s.st.GPUAssignmentsByInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	gpuSamples := make(map[uuid.UUID]store.MetricsSampleRow)
	if err := s.collectResourceSamples(ctx, r.NodeID, map[uuid.UUID]store.MetricsSampleRow{}, gpuSamples); err != nil {
		return nil, err
	}
	gpuCatalog := make(map[uuid.UUID]store.GPUDetail)
	if gs, err := s.st.ListGPUsByNode(ctx, r.NodeID); err == nil {
		for _, g := range gs {
			gpuCatalog[g.ID] = g
		}
	}
	for _, a := range assigns {
		if a.State != "active" {
			continue
		}
		gv := GPUUsageView{GPUID: a.GPUID, DeviceID: a.DeviceID}
		if g, ok := gpuCatalog[a.GPUID]; ok {
			gv.Exclusive = g.Exclusive
			gv.ObservedAt = g.ObservedAt
		}
		if m, ok := gpuSamples[a.GPUID]; ok {
			overlayGPUUsage(&gv, m)
		}
		gv.MemoryUsedPercent = usedPercentU(gv.MemoryUsedBytes, gv.MemoryTotalBytes)
		view.GPUs = append(view.GPUs, gv)
	}

	// 根盘池实际使用（期望根盘池，缺省节点默认根盘池）。
	poolID := view.Limits.RootDiskPoolID
	if poolID == nil {
		if def, err := s.st.DefaultRootPoolByNode(ctx, r.NodeID); err == nil {
			poolID = &def.ID
		}
	}
	if poolID != nil {
		if pv, err := s.poolUsage(ctx, r.NodeID, *poolID); err == nil && pv != nil {
			view.RootDiskPool = pv
		}
	}
	return view, nil
}

// poolUsage 读取节点某池的容量与实际使用（目录 + 最近采样）。
func (s *MetricsService) poolUsage(ctx context.Context, nodeID, poolID uuid.UUID) (*PoolUsageView, error) {
	pools, err := s.st.ListPoolsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	var catalog *store.StoragePoolDetail
	for i := range pools {
		if pools[i].ID == poolID {
			catalog = &pools[i]
			break
		}
	}
	if catalog == nil {
		return nil, nil
	}
	pv := &PoolUsageView{PoolID: catalog.ID, Name: catalog.Name, Driver: catalog.Driver,
		TotalBytes: catalog.TotalBytes, UsedBytes: catalog.UsedBytes, AvailableBytes: catalog.AvailableBytes,
		IsDefaultRoot: catalog.IsDefaultRoot, ObservedAt: catalog.ObservedAt}
	ps, err := s.st.LatestResourceMetrics(ctx, nodeID, store.MetricStoragePool, "poolId")
	if err != nil {
		return nil, err
	}
	for _, m := range ps {
		if id, ok := payloadUUID(m.Payload, "poolId"); ok && id == poolID {
			overlayPoolUsage(pv, m)
			break
		}
	}
	pv.UsedPercent = usedPercent(pv.UsedBytes, pv.TotalBytes)
	return pv, nil
}

// parseInstanceLimits 从期望配置提取上限摘要（字段口径 jobs.InstanceDesiredConfig）。
func parseInstanceLimits(raw json.RawMessage) InstanceLimits {
	var cfg struct {
		CPULimit         *int64 `json:"cpu_limit"`
		MemoryLimitBytes *int64 `json:"memory_limit_bytes"`
		RootDisk         *struct {
			PoolID    *uuid.UUID `json:"pool_id"`
			SizeBytes int64      `json:"size_bytes"`
		} `json:"root_disk"`
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	limits := InstanceLimits{CPULimit: cfg.CPULimit, MemoryLimitBytes: cfg.MemoryLimitBytes}
	if cfg.RootDisk != nil {
		size := cfg.RootDisk.SizeBytes
		limits.RootDiskSizeBytes = &size
		limits.RootDiskPoolID = cfg.RootDisk.PoolID
	}
	return limits
}
