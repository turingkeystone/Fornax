# 升级回滚 Runbook

关联：[运维备份恢复](ops-recovery.md) · [CA 信任根轮换](ca-rotation.md)。

## 0. 版本机制

- 自研四镜像（fornax-controller/fornax-gateway-agent/fornax-incus-executor/
  fornax-ssh-policy-adapter）经 `${IMAGE_REGISTRY}/fornax-<服务>:${IMAGE_TAG}` 引用；
  compose 用 `${IMAGE_TAG:?…}` 强制显式设置（无缺省，不用滚动 latest）。
  IMAGE_TAG = 发布 semver（git tag v0.1.0 → 0.1.0）；sha tag 供调试钉定。
  面板静态资源内嵌 fornax-controller 镜像，随该镜像版本升级（无独立 web 镜像）。
- worker 复用 fornax-controller 镜像（双二进制，换入口）；控制面升级 = .env 改
  IMAGE_TAG；节点升级 = node.env 改 IMAGE_TAG。
- 上游镜像锁定精确版本（平台库 postgres 19.0、warpgate 0.30.4，即本仓库
  Compose 直接引用的镜像）；**上游版本变更属独立升级**，兼容范围须先核实
  （Warpgate 版本变更自带 DB 迁移，见 §4）。外部反代由部署者自行选版与升级，
  不在平台版本机制内。
- ZITADEL 为外部依赖，不随控制面 Compose 部署，其升级与 PostgreSQL 兼容
  范围由部署者负责（见 [ZITADEL 部署指引](zitadel.md)）。

## 1. 升级前（强制）

1. 中央备份：`ops/backup.sh --quiesce --encrypt-passphrase-file …`（记录基线
   CA serial/主密钥指纹/IMAGE_TAG）。
2. 各节点备份：`deploy/node/ops/backup.sh --encrypt-passphrase-file …`。
3. 核对目标版本发布说明：是否新增平台迁移（internal/store/migrations 新文件）、
   proto 变更、配置项变更（.env.example/node.env.example diff）。
4. 在途任务处置：面板核对 pending/running 任务；升级窗口尽量选任务空闲期
   （Worker 领取短事务，重启不丢已受理任务；回执按任务受理与对账语义核对）。

## 2. 控制面升级

```bash
cd deploy/control-plane
# .env：IMAGE_TAG=<新版本>（IMAGE_REGISTRY 不变）
docker compose pull
docker compose up -d
```

- controller 启动自动 goose Up（新增迁移即应用）；Bootstrap 重载 CA（不变）。
- 启动顺序由 depends_on 保证（库 → controller → worker）。
- 核验：controller/worker 健康、面板登录、节点在线（管理通道 proto 加性兼容，
  节点旧版本在升级窗口内保持接入）、任务分发可用。
- 节点随后滚动升级（§3）；控制面先行（管理通道服务端兼容旧节点）。

## 3. 节点升级（逐节点滚动）

```bash
cd deploy/node
# node.env：IMAGE_TAG=<新版本>
docker compose --env-file node.env pull
docker compose --env-file node.env up -d
```

- run/ 持久化保留（身份/凭据/SQLite/Warpgate 数据）；deploy.sh 复跑亦幂等。
- Agent 重启后直接连接或续期（凭据有效）；Executor/Adapter 启动时重建本机 Unix Socket。
- 核验：节点 online、组件健康、实例 SSH 登录抽查、Incus 库存对账无漂移。
- 节点 SQLite 迁移由各服务启动时自行应用（加性）；**降级前须确认新版本
  是否改了本地 schema**（改了则回滚需节点备份恢复）。

## 4. 迁移 Down 风险（引用既有迁移注释）

平台迁移 Down 段为**破坏性**（goose 标准 Down，运维路径不暴露）：

| 迁移 | Down 行为（原文） | 风险 |
| --- | --- | --- |
| 00002_credentials | `DROP TABLE jwt_consumptions; DROP TABLE certificates; DROP TABLE node_jwt_keys; DROP TABLE ca_material;` | **信任根与全部凭据登记丢失**，节点全部失联 |
| 00010_recovery_approvals | `DROP TABLE node_recovery_approvals;` | 恢复批准记录丢失 |
| 00013_linux_accounts | `DROP TABLE linux_accounts;` | 账户映射丢失，SSH 快照 fail-closed 不就绪 |
| 00015_ssh_desired | `ALTER TABLE instances DROP COLUMN ssh_address; ALTER TABLE nodes DROP COLUMN warpgate_port; ALTER TABLE nodes DROP COLUMN warpgate_host;` | SSH 地址/入口登记丢失 |
| 00016_observability_alerts | `DROP TABLE alerts; DROP TABLE alert_thresholds;` | 告警状态/阈值丢失 |

**跨迁移回滚不执行 goose Down**（cmd 无 down 入口，数据不可逆丢失）。
跨迁移回滚 = 恢复升级前中央备份（同基线，[ops-recovery.md](ops-recovery.md) §2）。
Warpgate 上游版本变更：`connect_to_db_and_migrate` 启动即迁移其 SQLite
（v0.30.4 源码核对），**不可逆**。变更前必须节点备份；回滚 Warpgate
版本 = 恢复节点备份（含旧库）。

## 5. 回滚决策与步骤

```
新版本是否新增平台迁移/本地 schema 变更？
├─ 否 → 直接镜像回退（数据兼容：旧代码忽略新增列/表）
│        .env/node.env IMAGE_TAG=<旧版本> → pull → up -d → 核验
└─ 是 → 优先向前修复（hotfix 版本）；必须回退时：
         恢复升级前中央备份（ops/restore.sh，主密钥同基线）
         + 受影响节点恢复升级前节点备份
         + 核验节点接入/SSH/任务对账
```

直接镜像回退步骤（无新迁移）：
1. 确认在途任务已收敛或可核对（回退后 Worker 重新领取）。
2. .env IMAGE_TAG 回旧值 → `docker compose pull && docker compose up -d`。
3. controller 启动 goose Up 幂等（旧版本迁移集是新版子集，**不执行 Down**）。
4. 节点同法回退（node.env）；核验全链路。

数据兼容注意：
- 旧代码读新库：仅忽略新增列/表（加性迁移约定，各迁移仅追加）；
  若新版本写了旧代码不理解的新枚举/状态值，回退后相关行按旧逻辑处置
  （升级前核对发布说明的状态机变更）。
- 恢复备份回滚：恢复点之后的业务变更丢失（RPO 语义）；恢复后核对 pending
  任务与节点对账，SSH 授权以中央期望快照重放收敛。
- 主密钥/CA 不变是镜像回退前提；若窗口内做过 CA 轮换，回退须连备份基线
  一起恢复（见 ca-rotation.md §6）。

## 6. 演练（目标环境）

1. 无新迁移升级 → 镜像回退：全链路可用，数据无损。
2. 有新迁移升级 → 备份恢复回滚：同基线核验、节点接入、RTO 记录。
3. 在途任务升级：任务不丢、回执核对正确。
4. Warpgate 版本变更回滚（节点备份恢复）：Host Key/授权保留。
