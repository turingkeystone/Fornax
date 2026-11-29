-- F02 审计、漂移与监控采样（设计 §4.2/§10.1）
-- +goose Up
CREATE TABLE audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id uuid REFERENCES users (id) ON DELETE SET NULL,
    node_id uuid REFERENCES nodes (id) ON DELETE SET NULL,
    target_kind text NOT NULL DEFAULT '',
    target_id uuid,
    action text NOT NULL,
    authorization_result text
        CHECK (authorization_result IN ('allowed', 'denied', 'not_applicable')),
    job_id uuid REFERENCES jobs (id) ON DELETE SET NULL,
    job_result text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_events_created ON audit_events (created_at);
CREATE INDEX idx_audit_events_actor ON audit_events (actor_id, created_at);
CREATE INDEX idx_audit_events_node ON audit_events (node_id, created_at);
CREATE INDEX idx_audit_events_target ON audit_events (target_kind, target_id);

CREATE TABLE drift_records (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    resource_kind text NOT NULL,
    resource_id uuid NOT NULL,
    desired_snapshot jsonb,
    actual_snapshot jsonb,
    detected_at timestamptz NOT NULL DEFAULT now(),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    resolution text CHECK (resolution IN ('adopt_actual', 'restore_desired')),
    resolved_by uuid REFERENCES users (id) ON DELETE SET NULL,
    resolved_at timestamptz,
    CONSTRAINT ck_drift_resolution CHECK (
        status <> 'resolved' OR (resolution IS NOT NULL AND resolved_at IS NOT NULL)
    )
);

CREATE INDEX idx_drift_records_node_status ON drift_records (node_id, status);
CREATE INDEX idx_drift_records_resource ON drift_records (resource_kind, resource_id);

-- 保留策略在 F18 落实。
CREATE TABLE metrics_samples (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    metric_type text NOT NULL,
    payload jsonb NOT NULL,
    sampled_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_metrics_samples_node_type_time ON metrics_samples (node_id, metric_type, sampled_at);

-- +goose Down
DROP TABLE metrics_samples;
DROP TABLE drift_records;
DROP TABLE audit_events;
