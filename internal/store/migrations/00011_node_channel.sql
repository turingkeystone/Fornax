-- F08 管理通道：节点资源事件/对账/SSH 状态报告落库（设计 §3.3/§4.2）。
-- 节点连接状态/代次复用 nodes（00001），回执复用 job_receipts（00003），
-- 漂移裁定复用 drift_records（00006），SSH 版本复用 ssh_snapshots（00005），
-- 指标复用 metrics_samples（00006）；本迁移仅追加报告流水表，不改既有迁移。
-- +goose Up
CREATE TABLE node_resource_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    connection_generation bigint NOT NULL,
    event_kind text NOT NULL
        CHECK (event_kind IN ('resource', 'reconcile', 'ssh_status')),
    payload jsonb NOT NULL,
    received_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_node_resource_events_node_time ON node_resource_events (node_id, received_at);

-- +goose Down
DROP TABLE node_resource_events;
