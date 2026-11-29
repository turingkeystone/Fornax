# 运维备份恢复与密钥轮换 Runbook

关联 runbook：[CA 信任根轮换](ca-rotation.md) · [升级回滚](upgrade-rollback.md)。
脚本：`deploy/control-plane/ops/`（backup/restore/rotate-ca）、`deploy/node/ops/`
（backup/rotate-ssh-key/refresh-ca）。

> 备份、恢复与轮换均在目标部署环境执行。
> 频率/保留期/RTO/RPO 为初值，按演练实测修订。

## 0. 备份介质与凭据保管（强制）

1. **主密钥与数据库分别保管**：`FNX_CREDENTIAL_MASTER_KEY`、
   各口令/PAT（.env、secrets/、node.env）**绝不写入
   备份归档**。备份脚本只在 manifest 记录主密钥 SHA-256 指纹前 16 hex 供恢复核对。
   外部 ZITADEL 的 masterkey 与其数据库凭据由部署者备份保管（见
   [ZITADEL 部署指引](zitadel.md)），不在平台归档内。
2. .env / secrets/ / node.env 的备份：复制到**加密离线介质**（如 age/gpg/
   openssl enc 加密后落盘），与数据库归档分开存放、分别授权访问。
3. 数据库/节点归档含业务数据、凭据密文或私钥：转存前必须加密
   （脚本 `--encrypt-passphrase-file`，openssl AES-256-CBC + PBKDF2 600000 次；
   口令文件本身按主密钥同级保管）。备份目录已 gitignore，不入仓库。
4. 归档权限 0600、目录 0700；保留期到期安全销毁（含口令文件）。
5. 恢复演练必须包含「主密钥指纹不符 → 拒绝恢复」的 fail-closed 验证。

## 1. 中央备份（控制面主机）

```bash
cd deploy/control-plane
# 在线备份（pg_dump 一致性快照，不中断服务）
ops/backup.sh --encrypt-passphrase-file /secure/backup.pass
# 静默基线（停 controller/worker 数秒~分钟，结束自动恢复）
ops/backup.sh --quiesce --encrypt-passphrase-file /secure/backup.pass
```

产物 `backups/fornax-control-plane-backup-<UTC>.tar.gz.enc`：platform.dump（平台库
单快照 = 信任根 + 证书登记 + 数据库同基线）、ca-cert.pem（公共
便利副本）、certificates.csv、manifest.json、SHA256SUMS。

要点：
- 归档只覆盖平台库与信任根；外部 ZITADEL（含其数据库与 masterkey）的备份与
  恢复由部署者负责（见 [ZITADEL 部署指引](zitadel.md)），其恢复点与平台归档
  的偏斜计入 RPO。
- 变更前强制备份：升级、CA 轮换、恢复演练前（见各 runbook）。
- 建议频率：每日 1 次（占位）；保留：日 7 / 周 4 / 月 3（占位）。
- 备份后核对输出：CA serial、密钥版本、主密钥指纹；记录归档位置与口令存放处。

## 2. 中央恢复（破坏性，两次确认）

前置：恢复与备份**同基线的 .env**（主密钥指纹一致；异机恢复先复制 .env 与
secrets/，外部域名 FNX_PUBLIC_URL、可信反代网段等按新环境调整；面板证书由
外部反代管理，不在平台恢复范围）。

```bash
cd deploy/control-plane
ops/restore.sh backups/fornax-control-plane-backup-<UTC>.tar.gz.enc \
  --encrypt-passphrase-file /secure/backup.pass
```

流程：解包校验和 → 主密钥指纹核对（不符/缺失即拒绝）→
两次确认（RESTORE + yes）→ 停 controller/worker（**stop 失败立即中止**，
不得在写入方仍运行时覆盖）并终止平台库残留连接 → pg_restore --clean
--if-exists 覆盖平台库（--no-owner --no-privileges）→ SQL 核验 CA 材料 ↔
登记 ↔ 密钥版本 → 起全部服务 → controller 健康（Bootstrap 重载核验）。
外部 ZITADEL 不在恢复范围，其恢复由部署者按自身备份处置（见
[ZITADEL 部署指引](zitadel.md)）。

恢复后节点接入核验（演练清单）：
1. 面板节点页：各节点 online、组件健康（证书与登记同基线，mTLS 直接可用；
   节点退避 1–60s 自动重连，等待 ≥2min 再判定）。
2. **外部 ZITADEL 登录可用**：面板经外部 ZITADEL 完成一次真实登录
   （ZITADEL 与其数据库不在平台备份范围，其备份与恢复由部署者负责，见
   [ZITADEL 部署指引](zitadel.md)；登录失败先查外部 ZITADEL 可用性与
   .env 的 FNX_ZITADEL_ISSUER 指向）。
3. 未重连节点：查节点侧 agent 日志；凭据受损/过期按注册恢复路径处置（JWT 自动恢复；
   旧证书仍有效时管理员批准：面板节点恢复批准 / POST /api/nodes/{id}/recovery-approvals）。
4. 抽查实例 SSH 就绪与 Warpgate 登录（节点状态不受中央恢复影响）。
5. 核对恢复点之后的任务/回执丢失（RPO 语义）：pending 任务按待核对处置。

失败处置：restore.sh 失败即停（服务保持停止）；检查错误后重跑，或按
[升级回滚](upgrade-rollback.md) 恢复备份前状态。**不要在半恢复状态起服务。**

## 3. 节点备份（每台节点，root）

```bash
cd deploy/node
ops/backup.sh --encrypt-passphrase-file /secure/node-backup.pass
```

产物 `backups/fornax-node-backup-<node_id>-<UTC>.tar.gz.enc`：run/ 文件树
（warpgate-keys 私钥/Host Key 文件、certs/ca.crt、warpgate.yaml、管理 TLS）
+ node.env + 四个 SQLite 在线一致性快照（Warpgate/Agent/Executor/
Adapter；python3 sqlite3 backup API，WAL 安全，无需停服）+ manifest
（Warpgate 库 integrity_check、SSH 公钥指纹）。

- 归档含私钥/JWT Key/管理 Token：**默认强制加密**；`--allow-plaintext` 仅限
  隔离演练环境（用后即毁）。
- 若部署设置了 `WARPGATE_ENCRYPTION_KEY`（可选加固，缺省未设置）：
  该键是库内密文解密前提，与 node.env 同级另行加密备份；恢复环境注入同一键
  （旧键过渡用 `WARPGATE_ENCRYPTION_KEY_OLD`，v0.30.4 encryption.rs）。
- 建议频率：每周 1 次 + 节点变更前（占位）；保留 4 份（占位）。

## 4. 节点恢复

1. 停节点 Compose：`docker compose --env-file node.env stop`（Warpgate/Agent/
   Executor/Adapter）。
2. 解包归档到临时目录，核对 SHA256SUMS 与 manifest（node_id 匹配）。
3. 覆盖 `run/` 与 `node.env`（保留属主 1000:1000、状态目录 0700、私钥 0600；
   归档 tar 已含属主，root 解包即保留）。
4. 若设置了 WARPGATE_ENCRYPTION_KEY：确认恢复环境注入同一键。
5. 复跑 `deploy.sh`（幂等核验：Incus/网桥/存储保留，Compose 收敛）。
6. 核验：节点在线（中央未变则 mTLS 直接接入）、Warpgate Host Key 不变
   （用户 known_hosts 不告警）、获授权实例 SSH 登录可用、本地授权与中央
   期望快照对账一致（重连对账）。

注意：节点备份与中央备份基线可能不同期。节点恢复后以中央当前期望快照对账
收敛（SSH 授权/目标），本地任务记录与中央回执按任务受理与回执语义核对。

## 5. 节点 SSH Client Key 轮换（正常轮换）

前置：节点 Compose 健康、Controller 可达、root；建议先节点备份。
窗口：单节点占位 ≤10min；**切换窗口秒级不断连**（实例先追加新公钥）。

```bash
cd deploy/node
ops/rotate-ssh-key.sh                 # 四阶段轮换（注入→切换→核验→清理）
ops/rotate-ssh-key.sh --keep-old      # 保留旧私钥副本（人工保管/销毁）
ops/rotate-ssh-key.sh --skip-warpgate-check  # 跳过 Warpgate 后端核验（不推荐）
```

阶段与语义：
1. 生成新 ed25519 对；运行中实例 authorized_keys **追加**新公钥（旧保留）；
   全部受管实例留档更新；停机实例置 init_state=pending。
2. Warpgate own-keys：导入新 → 置新默认 → 取消旧默认（目标用默认集，即切换）。
3. 原子替换 client-ed25519 文件 + 重启 Agent → 新公钥幂等登记 Controller。
4. 核验：宿主机直连每个运行中实例（新私钥 + 严格 Host Key）；Warpgate
   check-host-key 后端路径。**切换（阶段 2）之后任一失败自动回滚**（旧默认 +
   旧文件 + 重启 Agent + 实例留档回滚）；Warpgate API 传输故障不阻断回滚的
   文件恢复与重启（API 部分失败输出人工核对清单）。
5. 清理：实例 authorized_keys 收敛仅新公钥；DELETE 旧 own-key；销毁旧私钥副本。

轮换后人工验收：
- 经 Warpgate SSH 入口以获授权用户登录任一实例（端到端，用户密钥不变）。
- 面板实例 SSH 就绪；`run/ops-ssh-rotation.log` 记录旧新指纹。
- 停机实例：**经平台启动**（面板/任务）触发补做初始化注入新公钥；
  不要直接 `incus start`（绕过平台不触发补做初始化）。
- 刷新节点备份固化新基线。

离线/异常处置：
- Controller 不可达：阶段 3 Agent 不就绪 → 自动回滚，不产生半轮换状态。
- 注入阶段（阶段 1）失败：中止并回滚已处理实例留档（Warpgate 未切换，旧密钥
  不受影响）；运行中实例 authorized_keys 可能残留新公钥行（无对应私钥，不可用）。
- 回滚语义：恢复 Warpgate 旧默认 + 旧密钥文件 + 重启 Agent + **已处理实例
  user.fornax.node_ssh_pubkey/init_state 留档回到注入前原值**（防停机实例下次平台
  启动补做初始化覆盖写仅新公钥的 authorized_keys 致旧密钥断连）。运行中实例
  authorized_keys 保留旧+新公钥行（旧密钥可用）；排查后重跑（幂等：同材料
  导入 409 复用）。回滚结束按输出的人工核对清单逐项复核（Warpgate 默认集、
  密钥文件、实例留档、Controller 登记）。
- 停机实例残留旧公钥行：旧私钥已毁则不可用；下次平台启动清除。
- 紧急访问（轮换失败且回滚失败）：宿主机运维通道 `incus exec` 进入实例
  人工修复 authorized_keys。

## 6. 演练清单（目标环境验收）

按下列八项演练执行并记录实测 RTO/RPO：
中央同机恢复 / 中央异机恢复 / 节点恢复 / SSH 轮换（含回滚）/ CA 轮换 /
升级回滚两路 / 离线节点恢复 / 介质加密与主密钥分离。
演练后把频率/保留期/RTO/RPO 初值修订为定值，并刷新备份。
