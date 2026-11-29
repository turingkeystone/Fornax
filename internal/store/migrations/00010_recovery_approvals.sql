-- F07 节点恢复批准（设计 §3.2：凭据丢失且旧证书仍有效时，由管理员批准恢复，
-- 签发时撤销旧证书）。批准记录一次性：恢复请求在签发事务内消费，消费后失效。
-- 过期自动恢复无需批准记录（internal/enroll 判定）。
-- +goose Up
CREATE TABLE node_recovery_approvals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    approved_by uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    consumed_at timestamptz,
    consumed_jti text
);

-- 待消费批准按节点定位（恢复请求消费最早一条未消费记录）。
CREATE INDEX idx_node_recovery_approvals_pending
    ON node_recovery_approvals (node_id, created_at)
    WHERE consumed_at IS NULL;

-- +goose Down
DROP TABLE node_recovery_approvals;
