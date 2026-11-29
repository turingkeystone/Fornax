-- F18 可观测性与管理操作审计（设计 §10.1）：压力告警阈值配置与告警记录。
-- 审计事件复用 audit_events（00006），指标采样复用 metrics_samples（00006），
-- 漂移复用 drift_records（00006）；本迁移仅追加告警相关新表，不改既有迁移。
-- 阈值支持全局（node_id 为空）与节点级（节点级覆盖同字段全局阈值）。
-- +goose Up
CREATE TABLE alert_thresholds (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid REFERENCES nodes (id) ON DELETE CASCADE,
    metric_type text NOT NULL,
    metric_field text NOT NULL,
    comparator text NOT NULL CHECK (comparator IN ('gt', 'gte', 'lt', 'lte')),
    threshold_value double precision NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_alert_thresholds_scope UNIQUE NULLS NOT DISTINCT (node_id, metric_type, metric_field)
);

CREATE INDEX idx_alert_thresholds_node ON alert_thresholds (node_id);

CREATE TABLE alerts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    threshold_id uuid REFERENCES alert_thresholds (id) ON DELETE SET NULL,
    metric_type text NOT NULL,
    metric_field text NOT NULL,
    resource_id uuid,
    status text NOT NULL DEFAULT 'firing' CHECK (status IN ('firing', 'acknowledged', 'resolved')),
    comparator text NOT NULL CHECK (comparator IN ('gt', 'gte', 'lt', 'lte')),
    value double precision NOT NULL,
    threshold_value double precision NOT NULL,
    message text NOT NULL DEFAULT '',
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    fired_at timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz,
    acknowledged_at timestamptz,
    acknowledged_by uuid REFERENCES users (id) ON DELETE SET NULL,
    resolution_note text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_alerts_resolved CHECK (status <> 'resolved' OR resolved_at IS NOT NULL),
    CONSTRAINT ck_alerts_acknowledged CHECK (status <> 'acknowledged' OR acknowledged_at IS NOT NULL)
);

-- 同一条件（节点×指标×字段×资源）至多一条未恢复告警；恢复后再触发新建行（保留历史）。
-- resource_id 可空（节点级指标），NULLS NOT DISTINCT 使空资源标识视为同一条件（PG15+）。
CREATE UNIQUE INDEX uq_alerts_active_condition ON alerts (node_id, metric_type, metric_field, resource_id)
    NULLS NOT DISTINCT WHERE status <> 'resolved';

CREATE INDEX idx_alerts_node_status ON alerts (node_id, status);
CREATE INDEX idx_alerts_status_fired ON alerts (status, fired_at);

-- +goose Down
DROP TABLE alerts;
DROP TABLE alert_thresholds;
