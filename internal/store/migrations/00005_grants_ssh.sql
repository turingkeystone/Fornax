-- F02 授权与 SSH 材料登记（设计 §2.2/§7.2/§9）
-- +goose Up
CREATE TABLE grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope IN ('platform', 'project', 'instance')),
    target_id uuid,
    permission text NOT NULL
        CHECK (permission IN ('view', 'ssh', 'power', 'resize',
                              'instance_create', 'instance_delete',
                              'volume_manage', 'platform_admin')),
    granted_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- PG15+ 语法（测试 PG18 与生产 PG19 均支持）：平台作用域 target_id 为 NULL 时也参与唯一比较。
    CONSTRAINT uq_grants UNIQUE NULLS NOT DISTINCT (user_id, scope, target_id, permission),
    CONSTRAINT ck_grants_platform_target CHECK (scope <> 'platform' OR target_id IS NULL),
    CONSTRAINT ck_grants_scoped_target CHECK (scope = 'platform' OR target_id IS NOT NULL),
    CONSTRAINT ck_grants_scope_permission CHECK (
        (scope = 'platform' AND permission = 'platform_admin')
        OR (scope = 'project' AND permission IN ('view', 'instance_create', 'instance_delete', 'volume_manage'))
        OR (scope = 'instance' AND permission IN ('view', 'ssh', 'power', 'resize'))
    )
);

CREATE INDEX idx_grants_user ON grants (user_id);
CREATE INDEX idx_grants_target ON grants (scope, target_id);

CREATE TABLE user_ssh_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    public_key text NOT NULL,
    fingerprint_sha256 text NOT NULL,
    comment text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT uq_user_ssh_keys_fingerprint UNIQUE (fingerprint_sha256)
);

CREATE INDEX idx_user_ssh_keys_user ON user_ssh_keys (user_id);

-- 节点 SSH 材料只登记公钥；私钥仅由节点保管（设计 §9.1）。
CREATE TABLE node_ssh_material (
    node_id uuid PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    client_public_key text NOT NULL,
    client_key_fingerprint text NOT NULL DEFAULT '',
    host_public_key text NOT NULL,
    host_key_fingerprint text NOT NULL DEFAULT '',
    registered_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE instance_host_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id uuid NOT NULL REFERENCES instances (id) ON DELETE CASCADE,
    algorithm text NOT NULL,
    public_key text NOT NULL,
    fingerprint_sha256 text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    registered_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT uq_instance_host_keys_fingerprint UNIQUE (instance_id, fingerprint_sha256)
);

CREATE UNIQUE INDEX uq_instance_host_keys_active ON instance_host_keys (instance_id, algorithm)
    WHERE status = 'active';
CREATE INDEX idx_instance_host_keys_instance ON instance_host_keys (instance_id);

-- 每节点期望 SSH 快照（设计 §9.2）：version 为期望版本，applied_version 为节点已应用版本，
-- last_valid_* 为最后一次核验成功的快照。
CREATE TABLE ssh_snapshots (
    node_id uuid PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    generated_at timestamptz NOT NULL DEFAULT now(),
    applied_version bigint,
    last_valid_version bigint,
    last_valid_snapshot jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE ssh_snapshots;
DROP TABLE instance_host_keys;
DROP TABLE node_ssh_material;
DROP TABLE user_ssh_keys;
DROP TABLE grants;
