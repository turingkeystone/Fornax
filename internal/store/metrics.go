package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供监控指标查询与保留清理（F18，设计 §10.1/§3.3）的存储层。
// metrics_samples 由 F02 迁移 00006 建立（按类型拆分，payload 为子消息 protojson），
// 不改既有迁移。指标上报写入见 channel.go InsertMetricsSamples（F08）。
//
// protojson 口径：uint64 字段编码为字符串（usedBytes/totalBytes/killCount 等），
// double 字段编码为数字（avg10/avg60/avg300）；字段名为 camelCase（poolId/gpuId）。
// 查询原样返回 payload，数值解析由业务层（internal/observ）按此口径执行。

// 指标类型常量（与 F08 nodehub.metricsSamples 拆分一致）。
const (
	MetricCPUPressure    = "cpu_pressure"
	MetricMemoryPressure = "memory_pressure"
	MetricIOPressure     = "io_pressure"
	MetricMemory         = "memory"
	MetricOOM            = "oom"
	MetricStoragePool    = "storage_pool"
	MetricGPU            = "gpu"
)

// MetricsSampleRow 为 metrics_samples 表一行（查询输出）。
type MetricsSampleRow struct {
	ID         int64
	NodeID     uuid.UUID
	MetricType string
	Payload    json.RawMessage
	SampledAt  time.Time
	CreatedAt  time.Time
}

const metricsSampleColumns = `id, node_id, metric_type, payload, sampled_at, created_at`

func scanMetricsSample(row pgx.Row) (*MetricsSampleRow, error) {
	var m MetricsSampleRow
	err := row.Scan(&m.ID, &m.NodeID, &m.MetricType, &m.Payload, &m.SampledAt, &m.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// LatestMetricByType 读取节点某类型最近一条采样；无采样返回 ErrNotFound。
func (s *Store) LatestMetricByType(ctx context.Context, nodeID uuid.UUID, metricType string) (*MetricsSampleRow, error) {
	m, err := scanMetricsSample(s.pool.QueryRow(ctx, `
		SELECT `+metricsSampleColumns+` FROM metrics_samples
		WHERE node_id = $1 AND metric_type = $2
		ORDER BY sampled_at DESC, id DESC LIMIT 1`, nodeID, metricType))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询最近指标: %w", err)
	}
	return m, nil
}

// LatestMetricsByNode 读取节点每类型最近一条采样（DISTINCT ON metric_type）。
// 含节点级与资源级类型；资源级（storage_pool/gpu）仅返回任意最近一条，
// 逐资源最近采样用 LatestResourceMetrics。
func (s *Store) LatestMetricsByNode(ctx context.Context, nodeID uuid.UUID) ([]MetricsSampleRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (metric_type) `+metricsSampleColumns+` FROM metrics_samples
		WHERE node_id = $1
		ORDER BY metric_type, sampled_at DESC, id DESC`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点最近指标: %w", err)
	}
	defer rows.Close()
	out := make([]MetricsSampleRow, 0)
	for rows.Next() {
		m, err := scanMetricsSample(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描指标: %w", err)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历指标: %w", err)
	}
	return out, nil
}

// LatestResourceMetrics 读取节点某资源级类型（storage_pool/gpu）逐资源最近一条
// 采样。jsonKey 为 payload 中资源标识字段（poolId/gpuId）；按该字段 DISTINCT ON。
// 资源标识缺失（空串）的采样归为一组（节点侧未填充标识时的兜底）。
func (s *Store) LatestResourceMetrics(ctx context.Context, nodeID uuid.UUID, metricType, jsonKey string) ([]MetricsSampleRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (payload->>$3) `+metricsSampleColumns+` FROM metrics_samples
		WHERE node_id = $1 AND metric_type = $2
		ORDER BY payload->>$3, sampled_at DESC, id DESC`, nodeID, metricType, jsonKey)
	if err != nil {
		return nil, fmt.Errorf("store: 查询资源最近指标: %w", err)
	}
	defer rows.Close()
	out := make([]MetricsSampleRow, 0)
	for rows.Next() {
		m, err := scanMetricsSample(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描资源指标: %w", err)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历资源指标: %w", err)
	}
	return out, nil
}

// PreviousOOMSample 读取节点次新 OOM 采样（供告警评估计算 kill_count 增量）。
// 无次新采样返回 ErrNotFound（首次采样增量按 0 处理）。
func (s *Store) PreviousOOMSample(ctx context.Context, nodeID uuid.UUID) (*MetricsSampleRow, error) {
	m, err := scanMetricsSample(s.pool.QueryRow(ctx, `
		SELECT `+metricsSampleColumns+` FROM metrics_samples
		WHERE node_id = $1 AND metric_type = $2
		ORDER BY sampled_at DESC, id DESC LIMIT 1 OFFSET 1`, nodeID, MetricOOM))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询次新 OOM 采样: %w", err)
	}
	return m, nil
}

// DeleteMetricsSamplesBefore 删除采样时刻早于 cutoff 的指标采样（保留清理，
// 设计 §10.1 采样保留策略）。返回删除行数。周期任务调用（internal/observ）。
func (s *Store) DeleteMetricsSamplesBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM metrics_samples WHERE sampled_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("store: 清理过期指标采样: %w", err)
	}
	return tag.RowsAffected(), nil
}
