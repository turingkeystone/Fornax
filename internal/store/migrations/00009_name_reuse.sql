-- F05-fix 名称复用：平台以稳定内部标识（id）定位资源，名称仅为 Project 内显示标识。
-- 00004 的 (project_id, name) 唯一约束包含已删除记录，导致删除后同名重建被拒；
-- 改为部分唯一索引，仅约束未删除状态（deleted 之外的状态，枚举见 00004）。
-- 索引名沿用原约束名：受理路径按约束名识别唯一冲突（internal/store/jobs.go
-- isUniqueViolation），活跃重名仍映射为资源冲突，无需改动。
-- +goose Up
ALTER TABLE instances DROP CONSTRAINT uq_instances_project_name;
CREATE UNIQUE INDEX uq_instances_project_name ON instances (project_id, name)
    WHERE lifecycle_state <> 'deleted';

ALTER TABLE volumes DROP CONSTRAINT uq_volumes_project_name;
CREATE UNIQUE INDEX uq_volumes_project_name ON volumes (project_id, name)
    WHERE state <> 'deleted';

-- +goose Down
-- 回滚恢复全量唯一约束：若已积累同名已删除记录，须先清理重复名称，否则恢复失败。
DROP INDEX uq_instances_project_name;
ALTER TABLE instances ADD CONSTRAINT uq_instances_project_name UNIQUE (project_id, name);

DROP INDEX uq_volumes_project_name;
ALTER TABLE volumes ADD CONSTRAINT uq_volumes_project_name UNIQUE (project_id, name);
