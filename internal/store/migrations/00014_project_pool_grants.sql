-- F13 Project 获准池清单（设计 §6.1；F05 解释项 J3 裁定，本功能建模）
-- 每行授予一个 Project 使用一个存储池的权限；(project_id, pool_id) 唯一。
-- 未配置任何行时默认允许本节点全部已登记池（语义见 docs/specs/F13-storage-resources.md）。
-- 池归属节点须与 Project 归属节点一致（受理/配置层校验）；外键级联随 Project/池删除。
-- +goose Up
CREATE TABLE project_pool_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    pool_id uuid NOT NULL REFERENCES storage_pools (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_project_pool_grants UNIQUE (project_id, pool_id)
);

CREATE INDEX idx_project_pool_grants_project ON project_pool_grants (project_id);
CREATE INDEX idx_project_pool_grants_pool ON project_pool_grants (pool_id);

-- +goose Down
DROP TABLE project_pool_grants;
