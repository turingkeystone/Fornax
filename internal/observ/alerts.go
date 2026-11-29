package observ

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 压力告警（设计 §10.1）：阈值配置（管理员，全局/节点级）、评估（指标入库时
// 经 nodehub 钩子 + 周期巡检）、触发/恢复/确认状态机。评估按最近采样计算字段值，
// 节点级阈值覆盖同字段全局阈值；存储池/GPU 逐资源评估（resource_id 区分）。
//
// 字段值口径（F08 MetricsReport protojson）：PSI avg 为百分比（double），
// total 为累计微秒（uint64→字符串）；内存/池/GPU 字节为 uint64→字符串。
// used_percent/memory_used_percent 由 used/total 计算。OOM 按 kill_count 增量
// （最近采样 - 次新采样）评估，使新增击杀触发、无新增恢复（设计 §10.1 OOM 监控）。

// validThresholdFields 为各指标类型允许的告警字段（阈值配置校验）。
var validThresholdFields = map[string][]string{
	store.MetricCPUPressure:    {"some_avg10", "some_avg60", "some_avg300", "full_avg10", "full_avg60", "full_avg300"},
	store.MetricMemoryPressure: {"some_avg10", "some_avg60", "some_avg300", "full_avg10", "full_avg60", "full_avg300"},
	store.MetricIOPressure:     {"some_avg10", "some_avg60", "some_avg300", "full_avg10", "full_avg60", "full_avg300"},
	store.MetricMemory:         {"used_bytes", "available_bytes", "used_percent"},
	store.MetricOOM:            {"kill_count"},
	store.MetricStoragePool:    {"used_bytes", "used_percent"},
	store.MetricGPU:            {"memory_used_bytes", "memory_used_percent"},
}

var validComparators = map[string]bool{"gt": true, "gte": true, "lt": true, "lte": true}

// AlertService 提供告警阈值配置、告警查询/确认/处置与评估。
type AlertService struct {
	st  *store.Store
	log *slog.Logger
}

// NewAlertService 构建告警服务。
func NewAlertService(st *store.Store) (*AlertService, error) {
	if st == nil {
		return nil, fmt.Errorf("observ: AlertService 需要 Store")
	}
	return &AlertService{st: st, log: slog.Default()}, nil
}

// errInvalidThreshold 标记阈值参数校验失败（类型/字段/比较器非法），
// HTTP 层映射 400 invalid_request（区别于节点不存在 404 与 DB 错误 500）。
var errInvalidThreshold = errors.New("observ: 阈值参数非法")

// ValidateThreshold 校验阈值参数（指标类型/字段/比较器/节点存在性）。
func (s *AlertService) ValidateThreshold(ctx context.Context, p store.AlertThresholdParams) error {
	fields, ok := validThresholdFields[p.MetricType]
	if !ok {
		return fmt.Errorf("%w: 未知指标类型 %q", errInvalidThreshold, p.MetricType)
	}
	found := false
	for _, f := range fields {
		if f == p.MetricField {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: 指标类型 %s 不支持字段 %q", errInvalidThreshold, p.MetricType, p.MetricField)
	}
	if !validComparators[p.Comparator] {
		return fmt.Errorf("%w: 非法比较器 %q", errInvalidThreshold, p.Comparator)
	}
	if p.NodeID != nil {
		if _, err := s.st.NodeByID(ctx, *p.NodeID); err != nil {
			return err
		}
	}
	return nil
}

// ConfigureThreshold 配置阈值（管理员，HTTP 层 platform_config 门控）。
func (s *AlertService) ConfigureThreshold(ctx context.Context, p store.AlertThresholdParams) (*store.AlertThreshold, error) {
	if err := s.ValidateThreshold(ctx, p); err != nil {
		return nil, err
	}
	return s.st.UpsertAlertThreshold(ctx, p)
}

// ListThresholds 列出阈值（nodeID 非空返回全局 + 该节点；nil 返回全部）。
func (s *AlertService) ListThresholds(ctx context.Context, nodeID *uuid.UUID) ([]store.AlertThreshold, error) {
	return s.st.ListAlertThresholds(ctx, nodeID)
}

// DeleteThreshold 删除阈值配置。
func (s *AlertService) DeleteThreshold(ctx context.Context, id uuid.UUID) error {
	return s.st.DeleteAlertThreshold(ctx, id)
}

// ListAlerts 列出告警（管理员）。
func (s *AlertService) ListAlerts(ctx context.Context, f store.AlertFilter) ([]store.Alert, error) {
	return s.st.ListAlerts(ctx, f)
}

// AckAlert 确认告警（管理员）。resolved 告警返回 store.ErrInvalidTransition。
func (s *AlertService) AckAlert(ctx context.Context, actorID, alertID uuid.UUID) (*store.Alert, error) {
	if err := s.st.AckAlert(ctx, alertID, actorID); err != nil {
		return nil, err
	}
	return s.st.AlertByID(ctx, alertID)
}

// ResolveAlert 处置告警（管理员，附备注）。
func (s *AlertService) ResolveAlert(ctx context.Context, actorID, alertID uuid.UUID, note string) (*store.Alert, error) {
	if err := s.st.ResolveAlert(ctx, alertID, note, &actorID); err != nil {
		return nil, err
	}
	return s.st.AlertByID(ctx, alertID)
}

// EvaluateNode 评估节点全部生效阈值，触发/恢复告警（指标入库钩子与周期巡检共用）。
// 无生效阈值时快速返回。评估失败返回错误（调用方记录，不阻断指标上报）。
func (s *AlertService) EvaluateNode(ctx context.Context, nodeID uuid.UUID) error {
	thresholds, err := s.effectiveThresholds(ctx, nodeID)
	if err != nil {
		return err
	}
	for i := range thresholds {
		if err := s.evaluateThreshold(ctx, nodeID, &thresholds[i]); err != nil {
			s.log.ErrorContext(ctx, "告警评估失败", "node_id", nodeID,
				"metric_type", thresholds[i].MetricType, "metric_field", thresholds[i].MetricField, "error", err)
		}
	}
	return nil
}

// EvaluateAll 评估全部节点（周期巡检，覆盖指标停报后的恢复与全局阈值）。
func (s *AlertService) EvaluateAll(ctx context.Context) error {
	nodes, err := s.st.ListNodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if err := s.EvaluateNode(ctx, n.ID); err != nil {
			s.log.ErrorContext(ctx, "节点告警巡检失败", "node_id", n.ID, "error", err)
		}
	}
	return nil
}

// Run 启动周期评估巡检（间隔 interval；启动即执行一次）。ctx 取消退出。
func (s *AlertService) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	_ = s.EvaluateAll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = s.EvaluateAll(ctx)
		}
	}
}

// effectiveThresholds 返回节点生效阈值：节点级覆盖同 (type, field) 全局阈值，仅 enabled。
func (s *AlertService) effectiveThresholds(ctx context.Context, nodeID uuid.UUID) ([]store.AlertThreshold, error) {
	all, err := s.st.ListAlertThresholds(ctx, &nodeID)
	if err != nil {
		return nil, err
	}
	// ListAlertThresholds 按 node_id NULLS FIRST 排序（全局在前）；节点级覆盖全局。
	byField := make(map[string]store.AlertThreshold)
	for _, t := range all {
		if !t.Enabled {
			continue
		}
		key := t.MetricType + "/" + t.MetricField
		if t.NodeID != nil {
			byField[key] = t // 节点级覆盖
		} else if _, exists := byField[key]; !exists {
			byField[key] = t
		}
	}
	out := make([]store.AlertThreshold, 0, len(byField))
	for _, t := range byField {
		out = append(out, t)
	}
	return out, nil
}

// candidate 为一个待评估观测值（节点级 resourceID 空；池/GPU 逐资源）。
type candidate struct {
	resourceID *uuid.UUID
	value      float64
	details    map[string]any
}

// evaluateThreshold 计算阈值字段当前值并触发/恢复告警。
func (s *AlertService) evaluateThreshold(ctx context.Context, nodeID uuid.UUID, t *store.AlertThreshold) error {
	cands, err := s.thresholdCandidates(ctx, nodeID, t)
	if err != nil {
		return err
	}
	for _, c := range cands {
		met := compare(c.value, t.Comparator, t.ThresholdValue)
		if met {
			_, err := s.st.FireAlert(ctx, store.FireAlertParams{
				NodeID: nodeID, ThresholdID: &t.ID, MetricType: t.MetricType, MetricField: t.MetricField,
				ResourceID: c.resourceID, Comparator: t.Comparator, Value: c.value, ThresholdValue: t.ThresholdValue,
				Message: alertMessage(t, c.value), Details: mustJSON(c.details),
			})
			if err != nil {
				return err
			}
		} else {
			active, err := s.st.ActiveAlertByCondition(ctx, nodeID, t.MetricType, t.MetricField, c.resourceID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if active != nil {
				if err := s.st.ResolveAlert(ctx, active.ID, "条件恢复，自动解除", nil); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// thresholdCandidates 按指标类型计算阈值字段的当前观测值候选。
func (s *AlertService) thresholdCandidates(ctx context.Context, nodeID uuid.UUID, t *store.AlertThreshold) ([]candidate, error) {
	switch t.MetricType {
	case store.MetricStoragePool, store.MetricGPU:
		return s.resourceCandidates(ctx, nodeID, t)
	case store.MetricOOM:
		return s.oomCandidates(ctx, nodeID)
	default:
		// 节点级 PSI/内存：最近一条采样。
		m, err := s.st.LatestMetricByType(ctx, nodeID, t.MetricType)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil // 无采样不评估（不触发也不恢复）
		}
		if err != nil {
			return nil, err
		}
		p, err := parsePayload(m.Payload)
		if err != nil {
			return nil, err
		}
		v, ok := extractField(t.MetricType, t.MetricField, p)
		if !ok {
			return nil, nil
		}
		return []candidate{{value: v, details: map[string]any{"sampled_at": m.SampledAt.UTC().Format(time.RFC3339)}}}, nil
	}
}

// resourceCandidates 逐资源（池/GPU）计算字段值。
func (s *AlertService) resourceCandidates(ctx context.Context, nodeID uuid.UUID, t *store.AlertThreshold) ([]candidate, error) {
	jsonKey := "poolId"
	if t.MetricType == store.MetricGPU {
		jsonKey = "gpuId"
	}
	samples, err := s.st.LatestResourceMetrics(ctx, nodeID, t.MetricType, jsonKey)
	if err != nil {
		return nil, err
	}
	out := make([]candidate, 0, len(samples))
	for _, m := range samples {
		p, err := parsePayload(m.Payload)
		if err != nil {
			continue
		}
		// 逐资源语义要求 resource_id 区分（规格 §3.2）。目录未匹配的采样
		// 保留原始标识（非平台 UUID，规格 §9.2 不伪造），无法定位资源 →
		// 跳过评估，不以 NULL 条件合并/互相覆盖（复查 M3）。
		idStr, _ := p[jsonKey].(string)
		id, err := uuid.Parse(idStr)
		if err != nil || id == uuid.Nil {
			s.log.DebugContext(ctx, "告警评估跳过无法定位资源的采样",
				"node_id", nodeID, "metric_type", t.MetricType, "resource_key", idStr)
			continue
		}
		v, ok := extractField(t.MetricType, t.MetricField, p)
		if !ok {
			continue
		}
		c := candidate{resourceID: &id, value: v, details: map[string]any{"sampled_at": m.SampledAt.UTC().Format(time.RFC3339)}}
		if name, _ := p["name"].(string); name != "" {
			c.details["name"] = name
		}
		out = append(out, c)
	}
	return out, nil
}

// oomCandidates 按 kill_count 增量评估（最近 - 次新；首次采样增量按 0）。
func (s *AlertService) oomCandidates(ctx context.Context, nodeID uuid.UUID) ([]candidate, error) {
	latest, err := s.st.LatestMetricByType(ctx, nodeID, store.MetricOOM)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	lp, err := parsePayload(latest.Payload)
	if err != nil {
		return nil, err
	}
	cur, ok := numericField(lp, "killCount")
	if !ok {
		return nil, nil
	}
	// 无次新采样（首次观测）无法判定增量，按 0 处理（不触发）；
	// kill_count 为累计值，仅新增击杀（增量 > 0）触发告警。
	prevSample, err := s.st.PreviousOOMSample(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return []candidate{{value: 0, details: map[string]any{
			"kill_count": cur, "kill_delta": 0, "sampled_at": latest.SampledAt.UTC().Format(time.RFC3339),
		}}}, nil
	}
	if err != nil {
		return nil, err
	}
	// prev 与 cur 同口径：键缺失（protojson 零值省略）按 0；载荷/键值非法
	// 则不评估（不静默按 0 伪造增量，复查 B1）。
	pp, perr := parsePayload(prevSample.Payload)
	if perr != nil {
		return nil, nil
	}
	prev, ok := numericField(pp, "killCount")
	if !ok {
		return nil, nil
	}
	delta := cur - prev
	if delta < 0 {
		delta = 0 // 计数器重置（节点重启）按无新增处理
	}
	return []candidate{{value: delta, details: map[string]any{
		"kill_count": cur, "kill_delta": delta, "sampled_at": latest.SampledAt.UTC().Format(time.RFC3339),
	}}}, nil
}

// compare 按比较器判定观测值是否满足阈值条件。
func compare(value float64, comparator string, threshold float64) bool {
	switch comparator {
	case "gt":
		return value > threshold
	case "gte":
		return value >= threshold
	case "lt":
		return value < threshold
	case "lte":
		return value <= threshold
	default:
		return false
	}
}

func alertMessage(t *store.AlertThreshold, value float64) string {
	symbol := map[string]string{"gt": ">", "gte": "≥", "lt": "<", "lte": "≤"}[t.Comparator]
	return fmt.Sprintf("%s %s = %.2f %s 阈值 %.2f", t.MetricType, t.MetricField, value, symbol, t.ThresholdValue)
}

// parsePayload 把采样 protojson 解析为通用 map（uint64 字段为字符串，double 为数字）。
func parsePayload(raw json.RawMessage) (map[string]any, error) {
	var p map[string]any
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("observ: 解析指标载荷: %w", err)
	}
	return p, nil
}

// toFloat 把 protojson 数值（double 数字或 uint64 十进制字符串）严格转为
// float64。非法值（非数字/前缀数字/NaN/Inf）返回 false（不评估/降级），
// 避免 NaN 使比较恒假导致活动告警误自动恢复（复查 B1/M4 链接）。
func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

// numericField 按 protojson 语义提取数值字段：proto3 零值标量被默认 Marshal
// 省略（键缺失按 0，覆盖历史入库形态）；键存在但值非法维持不评估（复查 B1）。
// 区别于消息字段（some/full）——其缺失/null 表示不可观测，由调用方判定。
func numericField(p map[string]any, key string) (float64, bool) {
	v, exists := p[key]
	if !exists {
		return 0, true
	}
	return toFloat(v)
}

// extractField 按指标类型/字段从载荷提取数值（百分比字段由 used/total 计算）。
// 数值标量按 protojson 零值口径（numericField：键缺失按 0）；PSI some/full
// 为消息字段，缺失/null 表示不可观测 → 不评估。
func extractField(metricType, field string, p map[string]any) (float64, bool) {
	switch metricType {
	case store.MetricCPUPressure, store.MetricMemoryPressure, store.MetricIOPressure:
		parts := strings.SplitN(field, "_", 2)
		if len(parts) != 2 {
			return 0, false
		}
		sub, ok := p[parts[0]].(map[string]any)
		if !ok {
			return 0, false
		}
		return numericField(sub, parts[1])
	case store.MetricMemory:
		switch field {
		case "used_bytes":
			return numericField(p, "usedBytes")
		case "available_bytes":
			return numericField(p, "availableBytes")
		case "used_percent":
			return percentFields(p, "usedBytes", "totalBytes")
		}
	case store.MetricStoragePool:
		switch field {
		case "used_bytes":
			return numericField(p, "usedBytes")
		case "used_percent":
			return percentFields(p, "usedBytes", "totalBytes")
		}
	case store.MetricGPU:
		switch field {
		case "memory_used_bytes":
			return numericField(p, "memoryUsedBytes")
		case "memory_used_percent":
			return percentFields(p, "memoryUsedBytes", "memoryTotalBytes")
		}
	}
	return 0, false
}

// percentFields 由 used/total 计算百分比（total≤0 不可计算，不评估）。
// used/total 均按 protojson 零值口径（键缺失按 0）。
func percentFields(p map[string]any, usedKey, totalKey string) (float64, bool) {
	u, ok1 := numericField(p, usedKey)
	t, ok2 := numericField(p, totalKey)
	if !ok1 || !ok2 || t <= 0 {
		return 0, false
	}
	return u / t * 100, true
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}
