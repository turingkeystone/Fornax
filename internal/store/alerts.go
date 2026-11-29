package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供压力告警（F18，设计 §10.1）的阈值配置与告警记录存储层。
// alert_thresholds/alerts 由 F18 迁移 00016 建立。告警状态机：
// firing（触发）→ acknowledged（管理员确认）→ resolved（恢复/处置）；
// firing/acknowledged 条件清除自动 resolved；resolved 条件再满足新建 firing 行。
// 同一条件（节点×指标×字段×资源）至多一条未恢复告警（部分唯一索引兜底）。

// 告警状态取值（alerts.status CHECK 约束）。
const (
	AlertFiring       = "firing"
	AlertAcknowledged = "acknowledged"
	AlertResolved     = "resolved"
)

// AlertThreshold 为 alert_thresholds 表一行。NodeID 空表示全局阈值；
// 节点级阈值覆盖同 (metric_type, metric_field) 的全局阈值。
type AlertThreshold struct {
	ID             uuid.UUID
	NodeID         *uuid.UUID
	MetricType     string
	MetricField    string
	Comparator     string // gt / gte / lt / lte
	ThresholdValue float64
	Enabled        bool
	CreatedBy      *uuid.UUID
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

const alertThresholdColumns = `id, node_id, metric_type, metric_field, comparator,
	threshold_value, enabled, created_by, created_at, updated_at`

func scanAlertThreshold(row pgx.Row) (*AlertThreshold, error) {
	var t AlertThreshold
	err := row.Scan(&t.ID, &t.NodeID, &t.MetricType, &t.MetricField, &t.Comparator,
		&t.ThresholdValue, &t.Enabled, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// AlertThresholdParams 为阈值配置输入（管理员）。NodeID 空表示全局。
type AlertThresholdParams struct {
	NodeID         *uuid.UUID
	MetricType     string
	MetricField    string
	Comparator     string
	ThresholdValue float64
	Enabled        bool
	CreatedBy      *uuid.UUID
}

// UpsertAlertThreshold 按 (node_id, metric_type, metric_field) 幂等配置阈值
// （存在则更新 comparator/threshold_value/enabled）。返回配置后的记录。
func (s *Store) UpsertAlertThreshold(ctx context.Context, p AlertThresholdParams) (*AlertThreshold, error) {
	t, err := scanAlertThreshold(s.pool.QueryRow(ctx, `
		INSERT INTO alert_thresholds (node_id, metric_type, metric_field, comparator, threshold_value, enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (node_id, metric_type, metric_field) DO UPDATE SET
			comparator = EXCLUDED.comparator, threshold_value = EXCLUDED.threshold_value,
			enabled = EXCLUDED.enabled, updated_at = now()
		RETURNING `+alertThresholdColumns,
		p.NodeID, p.MetricType, p.MetricField, p.Comparator, p.ThresholdValue, p.Enabled, p.CreatedBy))
	if err != nil {
		return nil, fmt.Errorf("store: 配置告警阈值: %w", err)
	}
	return t, nil
}

// AlertThresholdByID 读取阈值；不存在返回 ErrNotFound。
func (s *Store) AlertThresholdByID(ctx context.Context, id uuid.UUID) (*AlertThreshold, error) {
	t, err := scanAlertThreshold(s.pool.QueryRow(ctx,
		`SELECT `+alertThresholdColumns+` FROM alert_thresholds WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询告警阈值: %w", err)
	}
	return t, nil
}

// ListAlertThresholds 列出阈值（按 node_id NULLS FIRST, metric_type, metric_field）。
// nodeID 非空时返回全局 + 该节点阈值；nil 返回全部（管理员配置视图）。
func (s *Store) ListAlertThresholds(ctx context.Context, nodeID *uuid.UUID) ([]AlertThreshold, error) {
	q := `SELECT ` + alertThresholdColumns + ` FROM alert_thresholds`
	var args []any
	if nodeID != nil {
		q += ` WHERE node_id IS NULL OR node_id = $1`
		args = append(args, *nodeID)
	}
	q += ` ORDER BY node_id NULLS FIRST, metric_type, metric_field`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列出告警阈值: %w", err)
	}
	defer rows.Close()
	out := make([]AlertThreshold, 0)
	for rows.Next() {
		t, err := scanAlertThreshold(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描告警阈值: %w", err)
		}
		out = append(out, *t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历告警阈值: %w", err)
	}
	return out, nil
}

// DeleteAlertThreshold 删除阈值配置；不存在返回 ErrNotFound。
func (s *Store) DeleteAlertThreshold(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM alert_thresholds WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("store: 删除告警阈值: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Alert 为 alerts 表一行。ResourceID 空表示节点级指标告警；非空为池/GPU 资源告警。
type Alert struct {
	ID             uuid.UUID
	NodeID         uuid.UUID
	ThresholdID    *uuid.UUID
	MetricType     string
	MetricField    string
	ResourceID     *uuid.UUID
	Status         string // firing / acknowledged / resolved
	Comparator     string
	Value          float64
	ThresholdValue float64
	Message        string
	Details        json.RawMessage
	FiredAt        time.Time
	ResolvedAt     *time.Time
	AcknowledgedAt *time.Time
	AcknowledgedBy *uuid.UUID
	ResolutionNote *string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

const alertColumns = `id, node_id, threshold_id, metric_type, metric_field, resource_id,
	status, comparator, value, threshold_value, message, details, fired_at, resolved_at,
	acknowledged_at, acknowledged_by, resolution_note, created_at, updated_at`

func scanAlert(row pgx.Row) (*Alert, error) {
	var a Alert
	var note *string
	err := row.Scan(&a.ID, &a.NodeID, &a.ThresholdID, &a.MetricType, &a.MetricField, &a.ResourceID,
		&a.Status, &a.Comparator, &a.Value, &a.ThresholdValue, &a.Message, &a.Details, &a.FiredAt,
		&a.ResolvedAt, &a.AcknowledgedAt, &a.AcknowledgedBy, &note, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return nil, err
	}
	a.ResolutionNote = note
	return &a, nil
}

// FireAlertParams 为告警触发输入（评估器）。
type FireAlertParams struct {
	NodeID         uuid.UUID
	ThresholdID    *uuid.UUID
	MetricType     string
	MetricField    string
	ResourceID     *uuid.UUID
	Comparator     string
	Value          float64
	ThresholdValue float64
	Message        string
	Details        json.RawMessage
}

// FireAlert 触发/更新条件告警：同一条件存在未恢复告警时更新观测值（保留状态与
// 首次触发时间），否则新建 firing 行。部分唯一索引兜底并发（冲突时整体重试由
// 调用方评估器串行保证）。返回当前告警记录。
func (s *Store) FireAlert(ctx context.Context, p FireAlertParams) (*Alert, error) {
	a, err := scanAlert(s.pool.QueryRow(ctx, `
		INSERT INTO alerts (node_id, threshold_id, metric_type, metric_field, resource_id,
			status, comparator, value, threshold_value, message, details, fired_at)
		VALUES ($1, $2, $3, $4, $5, 'firing', $6, $7, $8, $9, $10, now())
		ON CONFLICT (node_id, metric_type, metric_field, resource_id) WHERE status <> 'resolved'
		DO UPDATE SET
			value = EXCLUDED.value, threshold_value = EXCLUDED.threshold_value,
			comparator = EXCLUDED.comparator, message = EXCLUDED.message,
			details = EXCLUDED.details, threshold_id = EXCLUDED.threshold_id, updated_at = now()
		RETURNING `+alertColumns,
		p.NodeID, p.ThresholdID, p.MetricType, p.MetricField, p.ResourceID,
		p.Comparator, p.Value, p.ThresholdValue, p.Message, rawJSONOrEmpty(p.Details)))
	if err != nil {
		return nil, fmt.Errorf("store: 触发告警: %w", err)
	}
	return a, nil
}

// ActiveAlertByCondition 读取条件的未恢复告警（firing/acknowledged）；无返回 ErrNotFound。
func (s *Store) ActiveAlertByCondition(ctx context.Context, nodeID uuid.UUID, metricType, metricField string, resourceID *uuid.UUID) (*Alert, error) {
	a, err := scanAlert(s.pool.QueryRow(ctx, `
		SELECT `+alertColumns+` FROM alerts
		WHERE node_id = $1 AND metric_type = $2 AND metric_field = $3
			AND resource_id IS NOT DISTINCT FROM $4 AND status <> 'resolved'
		ORDER BY fired_at DESC, id DESC LIMIT 1`, nodeID, metricType, metricField, resourceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询活动告警: %w", err)
	}
	return a, nil
}

// AlertByID 读取告警；不存在返回 ErrNotFound。
func (s *Store) AlertByID(ctx context.Context, id uuid.UUID) (*Alert, error) {
	a, err := scanAlert(s.pool.QueryRow(ctx, `SELECT `+alertColumns+` FROM alerts WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询告警: %w", err)
	}
	return a, nil
}

// ResolveAlert 把告警置 resolved（恢复/处置）。note/by 用于管理员处置备注；
// 自动恢复传空 note 与 nil by。已 resolved 幂等返回 nil。不存在返回 ErrNotFound。
func (s *Store) ResolveAlert(ctx context.Context, id uuid.UUID, note string, by *uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE alerts SET status = 'resolved', resolved_at = now(), resolution_note = $2,
			acknowledged_by = COALESCE(acknowledged_by, $3), updated_at = now()
		WHERE id = $1 AND status <> 'resolved'`, id, nullableString(note), by)
	if err != nil {
		return fmt.Errorf("store: 恢复告警: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.AlertByID(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// AckAlert 确认告警（管理员）：firing → acknowledged。已 acknowledged 幂等；
// resolved 返回 ErrInvalidTransition；不存在返回 ErrNotFound。
func (s *Store) AckAlert(ctx context.Context, id, by uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE alerts SET status = 'acknowledged', acknowledged_at = now(), acknowledged_by = $2, updated_at = now()
		WHERE id = $1 AND status = 'firing'`, id, by)
	if err != nil {
		return fmt.Errorf("store: 确认告警: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	a, err := s.AlertByID(ctx, id)
	if err != nil {
		return err
	}
	if a.Status == AlertAcknowledged {
		return nil
	}
	return ErrInvalidTransition
}

// AlertFilter 为告警列表过滤条件。Status 空表示全部；Limit 默认 50，上限 200。
type AlertFilter struct {
	NodeID     *uuid.UUID
	Status     string
	MetricType string
	Limit      int
	Offset     int
}

// ListAlerts 按过滤条件列出告警（按 fired_at DESC, id DESC）。
func (s *Store) ListAlerts(ctx context.Context, f AlertFilter) ([]Alert, error) {
	limit, offset := normalizePage(f.Limit, f.Offset)
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.NodeID != nil {
		conds = append(conds, "node_id = "+arg(*f.NodeID))
	}
	if f.Status != "" {
		conds = append(conds, "status = "+arg(f.Status))
	}
	if f.MetricType != "" {
		conds = append(conds, "metric_type = "+arg(f.MetricType))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+alertColumns+` FROM alerts`+where+`
		ORDER BY fired_at DESC, id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列出告警: %w", err)
	}
	defer rows.Close()
	out := make([]Alert, 0)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描告警: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历告警: %w", err)
	}
	return out, nil
}
