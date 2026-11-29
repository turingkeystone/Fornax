-- F02 异步任务与冲突控制（设计 §2.4/§3.4/§4.3）
-- +goose Up
CREATE TABLE jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL,
    node_id uuid REFERENCES nodes (id) ON DELETE SET NULL,
    target_kind text NOT NULL DEFAULT '',
    target_id uuid,
    actor_id uuid REFERENCES users (id) ON DELETE SET NULL,
    params jsonb NOT NULL DEFAULT '{}'::jsonb,
    desired_changes jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'claimed', 'dispatched', 'running',
                          'succeeded', 'failed', 'cancelled', 'pending_verification')),
    idempotency_key text,
    claimed_by text,
    lease_expires_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    result jsonb,
    error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    CONSTRAINT uq_jobs_idempotency UNIQUE (idempotency_key)
);

-- 领取路径：queued 按创建时间排序，FOR UPDATE SKIP LOCKED。
CREATE INDEX idx_jobs_queued ON jobs (created_at, id) WHERE status = 'queued';
CREATE INDEX idx_jobs_node_status ON jobs (node_id, status);
CREATE INDEX idx_jobs_actor_created ON jobs (actor_id, created_at);
CREATE INDEX idx_jobs_status_updated ON jobs (status, updated_at);
-- 租约到期回收路径（F05 使用）。
CREATE INDEX idx_jobs_lease ON jobs (lease_expires_at)
    WHERE status IN ('claimed', 'dispatched', 'running');

CREATE TABLE job_resource_locks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    resource_key text NOT NULL,
    job_id uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    acquired_at timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz
);

-- 同一资源键同时至多一个未决持有者。
CREATE UNIQUE INDEX uq_job_resource_locks_pending ON job_resource_locks (resource_key)
    WHERE released_at IS NULL;
CREATE INDEX idx_job_resource_locks_job ON job_resource_locks (job_id);

CREATE TABLE job_receipts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    connection_generation bigint NOT NULL,
    payload jsonb NOT NULL,
    received_at timestamptz NOT NULL,
    persisted_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_job_receipts_job ON job_receipts (job_id);
CREATE INDEX idx_job_receipts_node ON job_receipts (node_id);

-- +goose Down
DROP TABLE job_receipts;
DROP TABLE job_resource_locks;
DROP TABLE jobs;
