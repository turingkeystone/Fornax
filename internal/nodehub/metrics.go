package nodehub

import (
	"context"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/store"
)

// ReportMetrics 为独立一次请求式指标上报（设计 §3.3/§10.1）：门控核验
// 客户端证书身份 → 资源标识解析为平台 UUID（F18-fix）→ 按指标类型拆分写入
// metrics_samples + 实例 observed_state/observed_at（同一确认事务，F18-fix）
// → 更新最近观测时间 → 告警评估钩子。
// 指标通道独立于管理流：不要求管理流在线，也不校验连接代次（身份来自证书）。
func (s *streamService) ReportMetrics(ctx context.Context, report *nodev1.MetricsReport) (*nodev1.MetricsAck, error) {
	h := s.hub
	node, _, err := h.peerNode(ctx)
	if err != nil {
		return nil, err
	}
	if report.GetNodeId() != node.ID.String() {
		return nil, status.Error(codes.PermissionDenied, "指标节点标识与证书身份不符")
	}
	sampledAt := time.Now()
	if report.GetSampledAt() != nil {
		sampledAt = report.GetSampledAt().AsTime()
	}
	// F18-fix：节点侧以池名/GPU 设备稳定标识报告资源级采样，入库前按节点
	// 目录解析为平台 UUID（面板按 UUID 关联目录与采样）。
	if err := h.resolveResourceIDs(ctx, node.ID, report); err != nil {
		h.log.ErrorContext(ctx, "解析指标资源标识失败", "node_id", node.ID, "error", err)
		return nil, status.Error(codes.Internal, "解析指标资源标识失败")
	}
	samples, err := metricsSamples(report, sampledAt)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "序列化指标: %v", err)
	}
	observations, err := instanceObservations(report, sampledAt)
	if err != nil {
		return nil, err
	}
	if degraded := report.GetDegradedSources(); len(degraded) > 0 {
		h.log.InfoContext(ctx, "节点监控采样来源降级", "node_id", node.ID, "sources", degraded)
	}
	// 采样与实例观测同一确认事务写入（F18-fix）。
	if err := h.st.RecordMetricsReport(ctx, node.ID, samples, observations); err != nil {
		h.log.ErrorContext(ctx, "写入指标采样失败", "node_id", node.ID, "error", err)
		return nil, status.Error(codes.Internal, "写入指标采样失败")
	}
	if err := h.st.NodeObserved(ctx, node.ID); err != nil {
		h.log.ErrorContext(ctx, "更新节点观测时间失败", "node_id", node.ID, "error", err)
		return nil, status.Error(codes.Internal, "更新节点观测时间失败")
	}
	// F18：指标入库后触发告警评估（尽力执行，失败不影响上报确认）。
	if hook := h.getMetricsHook(); hook != nil {
		if err := hook(ctx, node.ID); err != nil {
			h.log.ErrorContext(ctx, "指标入库后告警评估失败", "node_id", node.ID, "error", err)
		}
	}
	return &nodev1.MetricsAck{
		SamplesRecorded: int64(len(samples)),
		PersistedAt:     timestamppb.Now(),
	}, nil
}

// resolveResourceIDs 把资源级采样的节点本地标识解析为平台 UUID（F18-fix）：
// 存储池按池名匹配节点目录；GPU 按设备稳定标识（NVIDIA UUID/PCI 地址）匹配。
// 已是合法 UUID 的标识保留（兼容直接以平台标识上报）；目录未匹配的保留原值
// （采样仍入库，面板按 UUID 关联不到即不覆盖目录，不伪造）。
func (h *Hub) resolveResourceIDs(ctx context.Context, nodeID uuid.UUID, report *nodev1.MetricsReport) error {
	if len(report.GetStoragePools()) > 0 {
		pools, err := h.st.ListPoolsByNode(ctx, nodeID)
		if err != nil {
			return err
		}
		byName := make(map[string]uuid.UUID, len(pools))
		for _, p := range pools {
			byName[p.Name] = p.ID
		}
		for _, p := range report.GetStoragePools() {
			if _, err := uuid.Parse(p.GetPoolId()); err == nil {
				continue
			}
			if id, ok := byName[p.GetName()]; ok {
				p.PoolId = id.String()
			}
		}
	}
	if len(report.GetGpus()) > 0 {
		gpus, err := h.st.ListGPUsByNode(ctx, nodeID)
		if err != nil {
			return err
		}
		byDevice := make(map[string]uuid.UUID, len(gpus))
		for _, g := range gpus {
			byDevice[g.DeviceID] = g.ID
		}
		for _, g := range report.GetGpus() {
			if _, err := uuid.Parse(g.GetGpuId()); err == nil {
				continue
			}
			if id, ok := byDevice[g.GetGpuId()]; ok {
				g.GpuId = id.String()
			}
		}
	}
	return nil
}

// instanceObservations 把上报的实例观测转为落库输入（F18-fix：payload 为
// InstanceObservation protojson，observed_at 取观测时刻，缺省上报采样时刻）。
// instance_id 须为合法非 Nil UUID（非法拒绝整批，fail-closed）；未知/他节点/
// 已删除实例由存储层静默跳过。
func instanceObservations(report *nodev1.MetricsReport, sampledAt time.Time) ([]store.InstanceObservationUpdate, error) {
	var out []store.InstanceObservationUpdate
	for _, obs := range report.GetInstanceObservations() {
		id, err := uuid.Parse(obs.GetInstanceId())
		if err != nil || id == uuid.Nil {
			return nil, status.Errorf(codes.InvalidArgument, "实例观测 instance_id 须为平台 UUID: %q", obs.GetInstanceId())
		}
		payload, err := protojson.Marshal(obs)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "序列化实例观测: %v", err)
		}
		observedAt := sampledAt
		if obs.GetObservedAt() != nil {
			observedAt = obs.GetObservedAt().AsTime()
		}
		out = append(out, store.InstanceObservationUpdate{InstanceID: id, State: payload, ObservedAt: observedAt})
	}
	return out, nil
}

// metricsSamples 把上报拆分为按类型的采样行（payload 为对应子消息 JSON）。
// 字段对齐设计 §10.1：CPU/内存/IO 压力（PSI）、OOM、存储池实际使用、GPU 显存。
// 入库以 EmitUnpopulated 显式输出 proto3 零值（复查 B1）：观测值恰为 0
// （空闲节点 PSI、OOM 计数器重置、资源 used=0）时键不省略，评估/查询侧
// 按真实零值处理；评估/查询侧另对历史省略形态容错（键缺失按 0）。
func metricsSamples(report *nodev1.MetricsReport, sampledAt time.Time) ([]store.MetricsSample, error) {
	var samples []store.MetricsSample
	add := func(metricType string, msg proto.Message) error {
		payload, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(msg)
		if err != nil {
			return err
		}
		samples = append(samples, store.MetricsSample{MetricType: metricType, Payload: payload, SampledAt: sampledAt})
		return nil
	}
	if report.GetCpuPressure() != nil {
		if err := add("cpu_pressure", report.GetCpuPressure()); err != nil {
			return nil, err
		}
	}
	if report.GetMemoryPressure() != nil {
		if err := add("memory_pressure", report.GetMemoryPressure()); err != nil {
			return nil, err
		}
	}
	if report.GetIoPressure() != nil {
		if err := add("io_pressure", report.GetIoPressure()); err != nil {
			return nil, err
		}
	}
	if report.GetMemory() != nil {
		if err := add("memory", report.GetMemory()); err != nil {
			return nil, err
		}
	}
	if report.GetOom() != nil {
		if err := add("oom", report.GetOom()); err != nil {
			return nil, err
		}
	}
	for _, pool := range report.GetStoragePools() {
		if err := add("storage_pool", pool); err != nil {
			return nil, err
		}
	}
	for _, gpu := range report.GetGpus() {
		if err := add("gpu", gpu); err != nil {
			return nil, err
		}
	}
	return samples, nil
}
