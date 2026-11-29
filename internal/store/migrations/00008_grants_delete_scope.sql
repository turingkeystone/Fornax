-- F04-fix 授权作用域设计对齐（设计 §2.2）：删除列在实例作用域，
-- instance_delete 由 Project 作用域（F02 迁移 00005）调整为实例作用域。
-- +goose Up
-- 既有数据处理假设：当前仅测试库、无生产数据。Project 作用域的 instance_delete
-- 旧授权直接删除（fail-closed：不自动展开为实例级授权，避免扩大授权面），
-- 需要时按实例重新单独授予。
DELETE FROM grants WHERE scope = 'project' AND permission = 'instance_delete';

ALTER TABLE grants DROP CONSTRAINT ck_grants_scope_permission;
ALTER TABLE grants ADD CONSTRAINT ck_grants_scope_permission CHECK (
    (scope = 'platform' AND permission = 'platform_admin')
    OR (scope = 'project' AND permission IN ('view', 'instance_create', 'volume_manage'))
    OR (scope = 'instance' AND permission IN ('view', 'ssh', 'power', 'resize', 'instance_delete'))
);

-- +goose Down
-- 回滚同样假设无生产数据：实例作用域的 instance_delete 记录删除后恢复旧约束。
DELETE FROM grants WHERE scope = 'instance' AND permission = 'instance_delete';

ALTER TABLE grants DROP CONSTRAINT ck_grants_scope_permission;
ALTER TABLE grants ADD CONSTRAINT ck_grants_scope_permission CHECK (
    (scope = 'platform' AND permission = 'platform_admin')
    OR (scope = 'project' AND permission IN ('view', 'instance_create', 'instance_delete', 'volume_manage'))
    OR (scope = 'instance' AND permission IN ('view', 'ssh', 'power', 'resize'))
);
