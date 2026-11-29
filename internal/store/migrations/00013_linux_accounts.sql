-- F12-fix Linux 账户映射中央持久化（设计 §7.1/§2.3/§6.3）
-- 每节点每用户一条稳定映射：(node_id, user_id) 唯一；username 为分配时
-- ZITADEL 原始用户名（改名不自动迁移，管理员单独处理）；uid=gid，数字 ID
-- 段每节点 10000–60000（普通账户范围，避开系统账户；Executor 复核 1000–60000）。
-- +goose Up
CREATE TABLE linux_accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    username text NOT NULL,
    uid integer NOT NULL CHECK (uid BETWEEN 10000 AND 60000),
    gid integer NOT NULL CHECK (gid BETWEEN 10000 AND 60000),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_linux_accounts_uid_gid CHECK (uid = gid),
    CONSTRAINT uq_linux_accounts_node_user UNIQUE (node_id, user_id),
    CONSTRAINT uq_linux_accounts_node_uid UNIQUE (node_id, uid),
    CONSTRAINT uq_linux_accounts_node_username UNIQUE (node_id, username)
);

CREATE INDEX idx_linux_accounts_user ON linux_accounts (user_id);

-- +goose Down
DROP TABLE linux_accounts;
