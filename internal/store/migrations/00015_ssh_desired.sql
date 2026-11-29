-- F15 SSH 期望配置与就绪（设计 §7.2/§9.2）：节点 Warpgate SSH 入口地址
-- （部署配置选择，管理员登记）与实例 LXC SSH 地址（创建/启动结果登记）。
-- 公钥/Host Key/快照表复用 00005（user_ssh_keys/instance_host_keys/
-- node_ssh_material/ssh_snapshots），账户映射复用 00013（linux_accounts）；
-- 本迁移仅追加列，不改既有迁移。
-- +goose Up
ALTER TABLE nodes ADD COLUMN warpgate_host text NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN warpgate_port integer CHECK (warpgate_port BETWEEN 1 AND 65535);

ALTER TABLE instances ADD COLUMN ssh_address text;

-- +goose Down
ALTER TABLE instances DROP COLUMN ssh_address;
ALTER TABLE nodes DROP COLUMN warpgate_port;
ALTER TABLE nodes DROP COLUMN warpgate_host;
