-- F09 节点管理：对账编排阶段（nodes.reconcile_status）与漂移处置任务关联
-- （drift_records.resolution_job_id）。设计 §3.3/§3.4/§4.2。
-- 连接/同步/健康字段复用 nodes（00001），漂移登记复用 drift_records（00006），
-- 恢复任务复用 jobs（00003）；本迁移仅追加列，不改既有迁移。
-- +goose Up
ALTER TABLE nodes ADD COLUMN reconcile_status text NOT NULL DEFAULT 'idle'
    CHECK (reconcile_status IN ('idle', 'receipts', 'verify', 'ssh_apply', 'ready', 'failed'));

ALTER TABLE drift_records ADD COLUMN resolution_job_id uuid REFERENCES jobs (id) ON DELETE SET NULL;

-- +goose Down
ALTER TABLE drift_records DROP COLUMN resolution_job_id;
ALTER TABLE nodes DROP COLUMN reconcile_status;