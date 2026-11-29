# CA 信任根轮换 Runbook

工具：`deploy/control-plane/ops/rotate-ca.sh`（编排 controller `-ca-rotate`
一次性模式）+ `deploy/node/ops/refresh-ca.sh`（节点 CA 更新与重新注册）。
关联：[运维备份恢复](ops-recovery.md) · [升级回滚](upgrade-rollback.md)。

## 0. 语义与缺口（先读）

- 平台为**单层单 CA**：Controller 信任池只含当前 CA。轮换 = 生成新 CA
  原子替换信任根与登记；旧 CA 登记 superseded 留档，**全部节点客户端证书撤销**
  （旧信任根签发的链不再被接受），Controller 服务端证书重启后自动重签。
- **维护窗口 cutover**：切换后每节点须重新注册才恢复在线。节点侧可用
  新旧 CA **bundle** 过渡（Agent 信任池支持多证书 PEM），保证切换前后都能
  核验 Controller 服务端；但旧客户端证书在切换后即不被接受，每节点存在
  「切换 → 重新注册」的中断窗口（窗口内滚动，逐节点秒级~分钟级）。
- **零中断在线双 CA（新旧客户端证书过渡期均被接受）未实现**：需要多 CA
  信任、签发与登记扩展，属后续功能。
- 节点重新注册使用 **register 路径**：删除客户端凭据文件 → Agent 以 node.env
  节点 JWT Key 自签注册 JWT（jti 一次性消费）→ 新 CA 签发新证书。该路径不需要
  管理员批准，配置包也不需要重发（JWT Key 不变）；旧证书已由轮换工具撤销，登记连贯。
- 主密钥（FNX_CREDENTIAL_MASTER_KEY）**不变**：轮换只换信任根，不换加密主密钥
  （主密钥轮换须对全部凭据重加密，属后续功能）。

## 1. 前置

1. 中央备份：`deploy/control-plane/ops/backup.sh --quiesce --encrypt-passphrase-file …`。
2. 各节点备份：`deploy/node/ops/backup.sh --encrypt-passphrase-file …`。
3. 通知维护窗口；确认全部节点 JWT Key active、节点 enabled（面板核对）。
4. 记录当前 CA serial（备份 manifest / 面板证书登记），供回退核对。

## 2. 过渡准备（可选，推荐多节点环境）

向每台节点分发新 CA 公共证书前，先完成中央轮换产出（步骤 3）；若希望节点
提前持有双 CA 信任，可在步骤 3 之后、步骤 4 之前执行：

```bash
# 节点侧（root）：安装 bundle（新 CA 在前 + 旧 CA），暂不重新注册
deploy/node/ops/refresh-ca.sh /path/ca-new.crt --bundle
```

bundle 仅影响节点对 Controller 服务端的信任；此时旧客户端证书仍可用
（中央尚未切换时），切换后须步骤 4 重新注册。

## 3. 中央轮换（控制面主机，两次确认）

```bash
cd deploy/control-plane
ops/rotate-ca.sh
```

行为：确认 → `docker compose run --rm controller -ca-rotate -ca-rotate-out …`
（单事务：ca_material 更新 + 旧 CA superseded + 新 CA 登记 + 全部 active
客户端证书 revoked + 服务端证书 superseded）→ 重启 controller/worker（新 CA
重签服务端证书）→ 产出 `backups/ca-rotation-<UTC>/ca-new.crt`（新 CA 公共证书）。

核验：controller 健康；面板/日志新 CA serial；证书登记旧客户端证书全部 revoked。
**此刻起全部节点管理连接中断**（预期内），进入步骤 4 滚动恢复。

失败处置（区分两类失败，勿混淆）：
- **事务失败**：`-ca-rotate` 单事务整体回滚，数据库未变更（脚本断言「数据库
  未变更或已回滚」）；排查后重跑。
- **已提交但产出失败**：轮换事务提交后输出文件写入失败（如容器 uid 1000 对
  挂载目录不可写）：controller 摘要已先输出「CA 信任根已轮换（新 serial）」，
  脚本比对 active CA serial 变化后断言「事务已提交」。**勿再次轮换、勿恢复
  备份**：从平台库导出新 CA 公共证书（`ca_material.certificate_pem`），修复
  输出目录权限后继续重启 controller/worker 与节点分发步骤。
- controller 重启不健康时查看日志，必要时按 [运维备份恢复](ops-recovery.md) §2
  恢复备份。

## 4. 节点重新注册（逐节点滚动，root）

将 `ca-new.crt` 安全分发到每台节点（scp/加密介质；公共证书非机密，但须
核验指纹与中央产出一致：`openssl x509 -in ca-new.crt -noout -fingerprint -sha256`）。

```bash
# 节点侧：bundle 过渡 + 删除旧凭据 + 重启 Agent 后重新注册
deploy/node/ops/refresh-ca.sh /path/ca-new.crt --bundle --re-enroll
```

行为：安装 CA（同步 node.env FNX_CA_CERT 源文件为**实际生效内容**：bundle
过渡期同步 bundle、收敛后同步仅新 CA，deploy.sh 复跑不会回退该文件，也不会
破坏过渡期信任；旧文件备份 .pre-<UTC>）→ 删除 run/agent-state/client.crt/key → 重启 gateway-agent →
注册（JWT Key 自签）→ 新证书签发 → 就绪（含 SSH 公钥幂等重新登记）。

核验：节点面板 online、组件健康；新客户端证书登记为新 CA 签发（面板证书页）；
实例 SSH 就绪不受影响（节点 SSH 信任域独立）。

异常：
- Agent 不就绪：查日志并核对 Controller 是否可达、节点是否 enabled、JWT Key 是否
  active、ca.crt 是否与中央当前 CA 匹配。注册被拒（jti 重放/节点禁用）按注册错误码处置。
- 节点 JWT Key 已撤销/轮换：先经面板重新生成配置包（jwt_key_b64）更新 node.env，
  再重跑 refresh-ca.sh --re-enroll。
- 凭据文件删除后注册失败：Agent 重启循环重试（compose restart: unless-stopped），
  修复前置后自动收敛；无半接入状态。

## 5. 收敛与固化

1. 全部节点在线后，各节点复跑 `refresh-ca.sh /path/ca-new.crt`（不带 --bundle、
   不带 --re-enroll）收敛为仅新 CA，并重启 Agent 生效（`docker compose
   --env-file node.env restart gateway-agent`；此时旧证书已撤销，直连仍用新证书）。
   注：仅更新 CA 文件不删除凭据时，Agent 重启后直接连接（新证书有效）。
2. 刷新中央备份（backup.sh）固化新基线；旧 CA 登记 superseded 留档可审计。
3. 旧 CA 公共证书文件（节点 .pre-* 备份）按保留期销毁。
4. 演练记录：每节点中断时长与全部节点的切换窗口，据此修订保留期与恢复目标。

## 6. 回退

轮换后如需回退到旧 CA：**无在线回退路径**。ca_material 单行已被新值覆盖，
旧 CA 私钥密文不保留（仅旧证书登记 superseded 留档）。回退 = 恢复轮换前
中央备份（ops-recovery.md §2，同基线含旧 CA）+ 各节点恢复旧 ca.crt 与旧客户端
凭据（节点备份或重新注册）。**因此步骤 1 备份为强制前置。**
