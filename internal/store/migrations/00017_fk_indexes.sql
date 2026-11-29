-- F02-fix 复查应修项 2：补齐外键列前导索引（规格 §2“外键均建索引”）。
-- 涉及 projects.user_id（CASCADE）、grants.granted_by（SET NULL）、
-- audit_events.job_id（SET NULL）、drift_records.resolved_by（SET NULL）；
-- 仅追加新迁移，不修改已应用的 00001–00016。
-- +goose Up
CREATE INDEX idx_projects_user ON projects (user_id);
CREATE INDEX idx_grants_granted_by ON grants (granted_by);
CREATE INDEX idx_audit_events_job ON audit_events (job_id);
CREATE INDEX idx_drift_records_resolved_by ON drift_records (resolved_by);

-- +goose Down
DROP INDEX idx_drift_records_resolved_by;
DROP INDEX idx_audit_events_job;
DROP INDEX idx_grants_granted_by;
DROP INDEX idx_projects_user;
