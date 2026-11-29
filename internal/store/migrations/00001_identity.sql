-- F02 身份与节点（设计 §2.1/§2.3/§3.3）
-- +goose Up
CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    zitadel_issuer text NOT NULL,
    zitadel_subject text NOT NULL,
    username text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_users_identity UNIQUE (zitadel_issuer, zitadel_subject)
);

CREATE TABLE nodes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    state text NOT NULL DEFAULT 'enabled'
        CHECK (state IN ('enabled', 'disabled')),
    capabilities jsonb NOT NULL DEFAULT '{}'::jsonb,
    connection_status text NOT NULL DEFAULT 'offline'
        CHECK (connection_status IN ('offline', 'connecting', 'online')),
    sync_status text NOT NULL DEFAULT 'unknown'
        CHECK (sync_status IN ('unknown', 'syncing', 'synced', 'failed')),
    health_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
    connection_generation bigint NOT NULL DEFAULT 0,
    last_seen_at timestamptz,
    last_observed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_nodes_name UNIQUE (name)
);

CREATE INDEX idx_nodes_state ON nodes (state);

-- +goose Down
DROP TABLE nodes;
DROP TABLE users;
