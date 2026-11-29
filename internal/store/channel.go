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

// 本文件提供管理通道（F08，设计 §3.3/§3.4）的存储层：连接代次与连接状态、
// 心跳观测、指标采样、SSH 应用状态、资源事件/对账报告落库。
// 表结构：nodes/job_receipts/ssh_snapshots/metrics_samples/drift_records 由
// F02 迁移建立；node_resource_events 由 F08 迁移 00011 追加。不改既有迁移。

// NodeConnected 登记管理流建立（Hello）：连接代次单调递增，连接状态置
// online、同步状态置 syncing（重连先对账再恢复管理写入，设计 §3.3/§3.4），
// 更新能力与最近观测时间。健康摘要清空（F09 复查 M5）：上一代次心跳摘要
// 不得在本连接首个心跳到达前作为写入判定依据（组件健康缺失 fail-closed，
// F09 规格 §3）。返回本连接分配到的代次。节点不存在返回 ErrNotFound。
// 节点启用状态由门控（enroll.Gate）在 Hello 前核验；禁用/撤销经事件钩子关断。
func (s *Store) NodeConnected(ctx context.Context, nodeID uuid.UUID, capabilities json.RawMessage) (int64, error) {
	var gen int64
	err := s.pool.QueryRow(ctx, `
		UPDATE nodes SET
			connection_generation = connection_generation + 1,
			connection_status = 'online',
			sync_status = 'syncing',
			reconcile_status = 'receipts',
			capabilities = CASE WHEN $2::jsonb = '{}'::jsonb THEN capabilities ELSE $2::jsonb END,
			health_summary = '{}'::jsonb,
			last_seen_at = now(),
			updated_at = now()
		WHERE id = $1
		RETURNING connection_generation`, nodeID, rawJSONOrEmpty(capabilities)).Scan(&gen)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: 登记节点连接: %w", err)
	}
	return gen, nil
}

// SetNodeArchitecture 把节点主架构合并进 capabilities（库存上报富化，设计
// §5.2/§7.1 镜像架构适配前置）。jsonb_set 仅写 architecture 键，保留其余能力；
// 空架构不写。节点不存在不报错（连接代次门控已保证节点存在，幂等无害）。
func (s *Store) SetNodeArchitecture(ctx context.Context, nodeID uuid.UUID, arch string) error {
	if arch == "" {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE nodes SET
			capabilities = jsonb_set(coalesce(capabilities, '{}'::jsonb), '{architecture}', to_jsonb($2::text)),
			updated_at = now()
		WHERE id = $1`, nodeID, arch); err != nil {
		return fmt.Errorf("store: 登记节点架构: %w", err)
	}
	return nil
}

// NodeDisconnected 把节点连接状态置 offline（流结束/心跳超时/禁用关断）。
// 仅当库内代次仍等于本连接代次时生效，避免旧连接的清理覆盖新连接状态。
func (s *Store) NodeDisconnected(ctx context.Context, nodeID uuid.UUID, generation int64) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE nodes SET connection_status = 'offline', reconcile_status = 'idle', updated_at = now()
		WHERE id = $1 AND connection_generation = $2 AND connection_status <> 'offline'`,
		nodeID, generation)
	if err != nil {
		return fmt.Errorf("store: 登记节点断连: %w", err)
	}
	return nil
}

// NodeHeartbeat 记录应用心跳：最近观测时间、健康摘要与同步状态。
// 仅当库内代次仍等于本连接代次时生效；代次不符返回 false（过期心跳忽略）。
// syncStatus 取值须为 unknown/syncing/synced/failed（nodes 表 CHECK 约束）。
func (s *Store) NodeHeartbeat(ctx context.Context, nodeID uuid.UUID, generation int64, healthSummary json.RawMessage, syncStatus string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes SET
			last_seen_at = now(), health_summary = $3, sync_status = $4, updated_at = now()
		WHERE id = $1 AND connection_generation = $2`,
		nodeID, generation, rawJSONOrEmpty(healthSummary), syncStatus)
	if err != nil {
		return false, fmt.Errorf("store: 记录节点心跳: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// NodeObserved 更新节点最近观测时间（指标上报/对账报告，设计 §10.1）。
func (s *Store) NodeObserved(ctx context.Context, nodeID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE nodes SET last_observed_at = now(), updated_at = now() WHERE id = $1`, nodeID)
	if err != nil {
		return fmt.Errorf("store: 更新节点观测时间: %w", err)
	}
	return nil
}

// NodeReconciled 记录对账报告：同步状态与最近观测时间（ReconcileReport）。
// 仅当库内代次仍等于本连接代次时生效；代次不符返回 false。
func (s *Store) NodeReconciled(ctx context.Context, nodeID uuid.UUID, generation int64, syncStatus string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes SET sync_status = $3, last_observed_at = now(), updated_at = now()
		WHERE id = $1 AND connection_generation = $2`,
		nodeID, generation, syncStatus)
	if err != nil {
		return false, fmt.Errorf("store: 记录节点对账: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// MetricsSample 为一条指标采样（metrics_samples 表）。
type MetricsSample struct {
	MetricType string
	Payload    json.RawMessage
	SampledAt  time.Time
}

// InsertMetricsSamples 在单个事务内写入一批指标采样（一次 unary 上报）。
func (s *Store) InsertMetricsSamples(ctx context.Context, nodeID uuid.UUID, samples []MetricsSample) error {
	return s.RecordMetricsReport(ctx, nodeID, samples, nil)
}

// InstanceObservationUpdate 为一条实例观测写入输入（F18-fix：节点侧
// InstanceObservation 的 protojson 摘要 → instances.observed_state/observed_at）。
type InstanceObservationUpdate struct {
	InstanceID uuid.UUID
	State      json.RawMessage
	ObservedAt time.Time
}

// RecordMetricsReport 在单个事务内写入指标采样与实例观测（F18-fix，一次
// unary 上报的确认事务）：采样按类型拆分入库；实例观测更新 observed_state/
// observed_at，仅限本节点未删除实例（标识不符/未知/已删除静默跳过，不创建
// 登记行——实例登记由任务受理负责）。空输入无操作。
func (s *Store) RecordMetricsReport(ctx context.Context, nodeID uuid.UUID, samples []MetricsSample, observations []InstanceObservationUpdate) error {
	if len(samples) == 0 && len(observations) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启指标写入事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, m := range samples {
		if _, err := tx.Exec(ctx, `
			INSERT INTO metrics_samples (node_id, metric_type, payload, sampled_at)
			VALUES ($1, $2, $3, $4)`,
			nodeID, m.MetricType, rawJSONOrEmpty(m.Payload), m.SampledAt); err != nil {
			return fmt.Errorf("store: 写入指标采样: %w", err)
		}
	}
	for _, o := range observations {
		if o.InstanceID == uuid.Nil {
			continue
		}
		if _, err := tx.Exec(ctx, `
			UPDATE instances SET observed_state = $3, observed_at = $4, updated_at = now()
			WHERE id = $1 AND node_id = $2 AND lifecycle_state <> 'deleted'`,
			o.InstanceID, nodeID, rawJSONOrEmpty(o.State), o.ObservedAt); err != nil {
			return fmt.Errorf("store: 写入实例观测: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交指标写入事务: %w", err)
	}
	return nil
}

// UpdateSSHApplyStatus 记录节点 SSH 配置应用状态（SSHApplyStatus 回执）：
// 已应用版本与最后有效版本。ssh_snapshots 行不存在时按默认期望版本 0 创建
// （期望快照内容由 F14 同步生成）；存在时只推进应用状态，不改期望快照。
func (s *Store) UpdateSSHApplyStatus(ctx context.Context, nodeID uuid.UUID, appliedVersion, lastValidVersion int64) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO ssh_snapshots (node_id, applied_version, last_valid_version)
		VALUES ($1, $2, $3)
		ON CONFLICT (node_id) DO UPDATE SET
			applied_version = EXCLUDED.applied_version,
			last_valid_version = EXCLUDED.last_valid_version,
			updated_at = now()`,
		nodeID, appliedVersion, lastValidVersion)
	if err != nil {
		return fmt.Errorf("store: 记录 SSH 应用状态: %w", err)
	}
	return nil
}

// SSHSnapshot 读取节点期望 SSH 快照（版本与完整内容），供 SSHApply 下发。
// 无登记返回 ErrNotFound。
func (s *Store) SSHSnapshot(ctx context.Context, nodeID uuid.UUID) (int64, json.RawMessage, error) {
	var version int64
	var snapshot json.RawMessage
	err := s.pool.QueryRow(ctx, `
		SELECT version, snapshot FROM ssh_snapshots WHERE node_id = $1`, nodeID).
		Scan(&version, &snapshot)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, ErrNotFound
	}
	if err != nil {
		return 0, nil, fmt.Errorf("store: 读取 SSH 快照: %w", err)
	}
	return version, snapshot, nil
}

// DriftRecordParams 为一条漂移登记输入（drift_records 表，status=open，
// 裁定由管理员经 F09 流程处置，设计 §4.2）。
type DriftRecordParams struct {
	ResourceKind    string
	ResourceID      uuid.UUID
	DesiredSnapshot json.RawMessage
	ActualSnapshot  json.RawMessage
}

// ResourceEventParams 为节点报告落库输入（node_resource_events 流水 +
// 漂移登记）。Kind ∈ resource/reconcile/ssh_status；Payload 为报告完整 JSON。
type ResourceEventParams struct {
	NodeID     uuid.UUID
	Generation int64
	Kind       string
	Payload    json.RawMessage
	ReceivedAt time.Time
	Drifts     []DriftRecordParams
}

// InsertResourceEvent 在单个事务内写入报告流水与漂移登记（ResourceEvent
// 的漂移摘要进入 drift_records 供裁定；库存变化与对账/SSH 报告留流水）。
func (s *Store) InsertResourceEvent(ctx context.Context, p ResourceEventParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启资源事件事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO node_resource_events (node_id, connection_generation, event_kind, payload, received_at)
		VALUES ($1, $2, $3, $4, $5)`,
		p.NodeID, p.Generation, p.Kind, rawJSONOrEmpty(p.Payload), p.ReceivedAt); err != nil {
		return fmt.Errorf("store: 写入节点报告: %w", err)
	}
	for _, d := range p.Drifts {
		if _, err := tx.Exec(ctx, `
			INSERT INTO drift_records (node_id, resource_kind, resource_id, desired_snapshot, actual_snapshot)
			VALUES ($1, $2, $3, $4, $5)`,
			p.NodeID, d.ResourceKind, d.ResourceID, d.DesiredSnapshot, d.ActualSnapshot); err != nil {
			return fmt.Errorf("store: 登记漂移: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交资源事件事务: %w", err)
	}
	return nil
}

// DeleteResourceEventsBefore 删除接收时刻早于 cutoff 的节点报告流水
// （node_resource_events 保留清理，复查 R6：reconcile/resource/ssh_status
// 流水每节点每天约 1440+ 行，无清理则存储无界增长）。返回删除行数。
// 周期任务调用（internal/observ RetentionCleaner）；received_at 为服务端
// 落库时刻，不受上报时间戳影响。
func (s *Store) DeleteResourceEventsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM node_resource_events WHERE received_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("store: 清理过期节点报告流水: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ResourceConfigVersion 读取目标资源的期望配置版本（instances/volumes 的
// config_version），供 TaskDispatch 携带。目标无版本化配置（如 GPU）或不存在
// 时返回 0（节点侧按实际配置校验，设计 §4.3）。
func (s *Store) ResourceConfigVersion(ctx context.Context, targetKind string, targetID uuid.UUID) (int64, error) {
	var table string
	switch targetKind {
	case "instance":
		table = "instances"
	case "volume":
		table = "volumes"
	default:
		return 0, nil
	}
	var version int64
	err := s.pool.QueryRow(ctx, `SELECT config_version FROM `+table+` WHERE id = $1`, targetID).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("store: 读取资源配置版本: %w", err)
	}
	return version, nil
}
