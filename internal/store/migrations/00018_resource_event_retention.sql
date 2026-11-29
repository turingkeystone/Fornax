-- F08-fix：节点报告流水保留清理索引（复查 R6）。
-- node_resource_events 按 received_at 截止周期清理（internal/observ
-- RetentionCleaner）；既有 (node_id, received_at) 复合索引无法服务全局
-- 时间截止删除，追加单列索引。仅追加新文件，不改既有迁移。
-- +goose Up
CREATE INDEX idx_node_resource_events_received_at ON node_resource_events (received_at);

-- +goose Down
DROP INDEX idx_node_resource_events_received_at;
