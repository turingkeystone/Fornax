-- F02 凭据登记（设计 §3.1/§3.2）
-- 加密字段仅定义列与密钥版本占位，加密实现在 F06；不得写入明文密钥。
-- +goose Up
CREATE TABLE ca_material (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    certificate_pem text NOT NULL,
    encrypted_private_key bytea NOT NULL,
    encryption_key_version text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE node_jwt_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    key_version integer NOT NULL CHECK (key_version > 0),
    encrypted_key bytea NOT NULL,
    encryption_key_version text NOT NULL,
    status text NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'revoked', 'superseded')),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT uq_node_jwt_keys_version UNIQUE (node_id, key_version)
);

CREATE UNIQUE INDEX uq_node_jwt_keys_active ON node_jwt_keys (node_id)
    WHERE status = 'active';
CREATE INDEX idx_node_jwt_keys_node ON node_jwt_keys (node_id);

CREATE TABLE certificates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('ca', 'controller_server', 'gateway_client')),
    serial_number text NOT NULL,
    fingerprint_sha256 text NOT NULL,
    subject text NOT NULL DEFAULT '',
    node_id uuid REFERENCES nodes (id) ON DELETE SET NULL,
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    pem text NOT NULL,
    status text NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'revoked', 'superseded', 'expired')),
    revocation_reason text,
    revoked_at timestamptz,
    issued_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_certificates_serial UNIQUE (serial_number),
    CONSTRAINT uq_certificates_fingerprint UNIQUE (fingerprint_sha256),
    CONSTRAINT ck_certificates_validity CHECK (not_after > not_before),
    CONSTRAINT ck_certificates_gateway_node CHECK (kind <> 'gateway_client' OR node_id IS NOT NULL)
);

CREATE INDEX idx_certificates_node ON certificates (node_id);
CREATE INDEX idx_certificates_status_not_after ON certificates (status, not_after);

CREATE TABLE jwt_consumptions (
    jti text PRIMARY KEY,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('register', 'recover')),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_jwt_consumptions_node ON jwt_consumptions (node_id);
CREATE INDEX idx_jwt_consumptions_expires ON jwt_consumptions (expires_at);

-- +goose Down
DROP TABLE jwt_consumptions;
DROP TABLE certificates;
DROP TABLE node_jwt_keys;
DROP TABLE ca_material;
