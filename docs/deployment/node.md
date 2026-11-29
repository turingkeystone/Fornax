# 计算节点部署手册

部署文件：`deploy/node/`（incus.yaml / init-incus.sh / deploy.sh / docker-compose.yml /
warpgate.yaml / node.env.example / network/ / ops/）。

节点部署由三部分组成：`incus.yaml`（Incus 初始化配置）、入口脚本（探测/安装 Incus、
初始化、拉起服务）、Docker Compose（四个服务容器）。一般部署使用发布镜像
与部署包，不需要仓库源码，也不执行 make。

控制面部署见 [control-plane.md](control-plane.md)；ZFS 池准备见 [zfs.md](zfs.md)。

> 本手册操作在**目标计算节点**执行，需 root、Docker 与 Incus 安装权限。脚本
> 自带语法与 YAML 校验；真实安装、初始化、接入与 SSH 端到端须在目标环境核验。

## 1. 宿主机准备（部署者负责）

- **操作系统/内核**：Linux（cgroup v2、CONFIG_PSI）；按需加载并持久化
  `overlay`/`br_netfilter`/`veth`（脚本只提示，不代为 modprobe）。
- **Docker 与 Compose v2**：部署者自行安装，本手册不覆盖安装步骤。
- **ZFS 专用池**：按 [zfs.md](zfs.md) 安装工具并创建专用 zpool 或 dataset，
  把来源填入 `FNX_ZFS_SOURCE`。脚本只核验存在并注册到 Incus，不创建池。
- **IPv4 转发**：把 `network/99-fornax-forwarding.conf` 安装到 `/etc/sysctl.d/`
  并 `systemctl restart systemd-sysctl`（Docker 启动前启用，避免 FORWARD 策略 drop）。
- **工具**：openssl、curl（deploy.sh 前置检查）。
- **Incus**：由 `init-incus.sh` 探测；缺失或版本低于 7.0 LTS 时按发行版包安装（见 §3）。
  也可以自行预装，脚本核验版本后沿用。

## 2. 登记节点取配置包（控制面）

管理员经面板/管理 API 登记节点：`POST /api/nodes {"name":"<节点名>"}` → `201 {node, config}`。
节点 JWT Key 在登记时生成并加密落库，明文只在配置包中出现一次。
**一次性配置包** `config` 含：`node_id`、`controller_addr`（管理 mTLS 入口 host:port）、
`ca_cert_pem`、`jwt_key_b64`。另需注册入口地址（控制面部署输出，缺省 `<host>:8444`）
与服务端证书核验名（控制面证书 DNS SAN 缺省由 `FNX_CONTROLLER_ADDR` 的 host 推导，
见控制面手册 §3.1/§4）。

```bash
cd deploy/node
cp node.env.example node.env && chmod 600 node.env
# 编辑 node.env：
#   FNX_NODE_ID=<config.node_id>
#   FNX_CONTROLLER_ADDR=<config.controller_addr>     （如 controller.example.com:9443）
#   FNX_ENROLLMENT_ADDR=<注册入口>                    （如 controller.example.com:8444）
#   FNX_TLS_SERVER_NAME=<Controller 证书 SAN>        （如 controller.example.com）
#   FNX_JWT_KEY_B64=<config.jwt_key_b64>
#   FNX_CA_CERT=./ca.crt                             （把 config.ca_cert_pem 写入 ca.crt）
#   FNX_BRIDGE_IPV4 / FNX_ZFS_SOURCE / 容器网段 等按节点实际填写
printf '%s' '<config.ca_cert_pem>' > ca.crt
```

`node.env`/`ca.crt`/`run/` 含凭据与私钥，已由 `.gitignore` 排除，不入仓库。

### 2.1 配置项（node.env）

`node.env.example` 为无注释的 KEY=VALUE 示例：复制为 `node.env`（0600，不入仓库）按下表
填写。deploy.sh 与 `docker compose --env-file node.env` 读取，仅解析 KEY=VALUE（不 source）。
取值仅为示例；凭据（JWT Key/管理 Token）由控制面配置包提供或 deploy.sh 生成，绝不提交真实
凭据。自研三服务镜像经 `IMAGE_REGISTRY`/`IMAGE_TAG` 引用；Warpgate 锁定
`ghcr.io/warp-tech/warpgate:0.30.4`（tag 无 `v` 前缀）。

| 配置项 | 含义 | 缺省或示例 | 必填性 |
| --- | --- | --- | --- |
| `IMAGE_REGISTRY` | 镜像仓库前缀（`ghcr.io/<owner>`，与 release.yml 推送目标一致） | `ghcr.io/your-org`；本地构建可设 `localhost/fornax` | 必填 |
| `IMAGE_TAG` | 发布版本 tag（semver `X.Y.Z`，去 `v` 前缀；另有 `sha-<短commit>`）。compose 中无缺省值，未设置即报错；部署引用对应发布版本，验收须用 Actions 成功发布的同一版本镜像 | `0.1.0`；本地构建可设 `dev` | 必填 |
| `FNX_NODE_ID` | 节点稳定标识 UUID（配置包 `config.node_id`，登记响应一次性返回） | 示例全零占位须替换 | 必填 |
| `FNX_CONTROLLER_ADDR` | Controller 管理 mTLS 入口 host:port（配置包 `config.controller_addr`；控制面缺省 `<host>:9443`） | `controller.example.com:9443` | 必填 |
| `FNX_ENROLLMENT_ADDR` | 注册/恢复 enrollment TLS 入口 host:port（控制面部署输出，缺省 `<host>:8444`） | `controller.example.com:8444` | 必填 |
| `FNX_TLS_SERVER_NAME` | Controller 服务端证书核验名（须与服务端证书 SAN 一致；控制面缺省由 `FNX_CONTROLLER_ADDR` 的 host 推导） | `controller.example.com` | 可选（compose 缺省 `localhost`） |
| `FNX_JWT_KEY_B64` | 节点 JWT Key（配置包 `config.jwt_key_b64`，32 字节标准 base64；一次性配置包，保密） | 占位须替换 | 必填 |
| `FNX_CA_CERT` | 私有 CA 公共证书 PEM 文件路径（配置包 `config.ca_cert_pem` 落盘，写法见 §2；deploy.sh 复制到 `run/certs/ca.crt`） | `./ca.crt` | 必填 |
| `FNX_BRIDGE_NAME` | 受管网桥名（须与 incus-executor `FNX_EX_NETWORK_BRIDGE` 一致） | `incusbr0` | 可选 |
| `FNX_BRIDGE_IPV4` | 网桥 IPv4 网段 CIDR（首版仅 IPv4） | `10.20.0.1/24` | 必填 |
| `FNX_BRIDGE_DHCP_RANGE` | DHCP 地址池 FIRST-LAST（留空则用网段内除网关外全部） | `10.20.0.100-10.20.0.200` | 可选 |
| `FNX_BRIDGE_DHCP_EXPIRY` | DHCP 租约有效期 | `1h` | 可选 |
| `FNX_BRIDGE_DNS_DOMAIN` | Incus 受管 DNS 域 | `incus` | 可选 |
| `FNX_STORAGE_POOL` | Incus 存储池名（注册到 Incus 的逻辑名） | `local` | 可选 |
| `FNX_ZFS_SOURCE` | 部署者已创建的 ZFS 源（zpool 名或 dataset）；创建步骤见 [zfs.md](zfs.md)，脚本只核验存在并注册到 Incus，不代为创建 | `tank/incus` | 必填 |
| `FNX_INCUS_APT_CHANNEL` | Incus 安装渠道（init-incus.sh 探测到缺失或版本低于 7.0 LTS 时使用）：`distro` 发行版原生包（Debian 13 / Ubuntu 24.04+ 自带，多为 6.0 LTS）；`zabbly-lts-7.0` Incus 官方安装文档列出的 Zabbly 仓库 lts-7.0 频道（脚本先核验签名密钥指纹再添加该仓库；第三方源，显式选用）。其他发行版按[官方安装文档](https://linuxcontainers.org/incus/docs/main/installing/)手工安装后重跑 | `distro` | 可选 |
| `FNX_INCUS_SOCKET` | 宿主机 Incus 管理 Unix Socket 路径（Executor 唯一宿主机运行时接口挂载） | `/var/lib/incus/unix.socket` | 可选 |
| `FNX_INCUS_SOCKET_GID` | Incus Socket 属组 gid（deploy.sh 自动探测覆盖；Executor `group_add` 以访问） | `999` | 可选（自动探测） |
| `FNX_WARPGATE_SSH_BIND` | Warpgate SSH 宿主机绑定地址（按节点公网/内网入口选择） | `0.0.0.0` | 可选 |
| `FNX_WARPGATE_SSH_PORT` | Warpgate SSH 宿主机发布端口（容器内恒 2222） | `2222` | 可选 |
| `FNX_WARPGATE_ADMIN_TOKEN` | Warpgate 管理 API Token（deploy.sh 随机生成并写入；注入 Warpgate 与 Adapter，保密） | 空（自动生成） | 可选（自动生成） |
| `FNX_WARPGATE_CIDR` | Warpgate 专用 ssh-net 网段（SSH 发布与后端到 LXC 出站） | `172.20.0.0/24` | 可选 |
| `FNX_MGMT_CIDR` | Adapter↔Warpgate 管理 mgmt-net 网段（内部网络，无出站，不发布） | `172.22.0.0/24` | 可选 |
| `FNX_AGENT_CIDR` | Agent 出站 agent-net 网段（接入 Controller） | `172.21.0.0/24` | 可选 |

状态目录属主与权限：deploy.sh 创建 `run/` 绑定目录并置属主 1000:1000；各服务状态目录
（`agent-state`/`executor-state`/`adapter-state`/`warpgate-data`）与 `warpgate-keys` 为 0700，
CA 证书 644，Warpgate TLS 私钥 600。

## 3. 一条命令部署

```bash
cd deploy/node
sudo ./deploy.sh
```

脚本阶段：

1. **前置检查**：root、docker、compose v2、openssl、curl；`node.env` 缺则从示例生成并退出提示；
   校验配置包字段非占位、CA 文件存在。
2. **凭据与目录**：Warpgate 管理 Token 缺则随机生成；准备 `run/` 下状态目录（属主 1000、0700）；
   CA 复制到 `run/certs/ca.crt`；生成或沿用 Warpgate 管理接口自签证书；探测 Incus Socket 属组
   写入 `FNX_INCUS_SOCKET_GID`（Executor `group_add` 据此访问）。
3. **Incus 探测/安装与初始化**（`init-incus.sh`）：
   - 已安装且服务端版本 ≥ 7.0 → 沿用；daemon 不可达 → `systemctl enable --now incus.service` 后等待就绪。
   - 未安装 → 按 `FNX_INCUS_APT_CHANNEL` 安装：`distro`（缺省，发行版原生包）或
     `zabbly-lts-7.0`（Incus 官方安装文档列出的 Zabbly 仓库 lts-7.0 频道；脚本先核验签名密钥
     指纹 `4EFC590696CB15B87C73A3AD82CC8797C838DCFD` 再添加该仓库）。仅支持 Debian/Ubuntu 系
     自动安装，其他发行版按 [官方安装文档](https://linuxcontainers.org/incus/docs/main/installing/)
     手工安装后重跑。
   - 发行版原生包版本低于 7.0（多为 6.0 LTS）时报错退出，提示改用 `zabbly-lts-7.0` 渠道或
     自行启用 backports，不静默降级基线。
   - 渲染 `incus.yaml`（占位符按 `node.env` 替换，输出 `run/incus-rendered.yaml`，模板不改动）→
     网桥不存在时 `incus admin init --preseed`；已存在则核验 `ipv4.address`/`ipv6.address`，
     漂移报错不覆盖；存储池核验 driver=zfs，未注册则注册。
4. **分阶段起 Compose**：先起 gateway-agent 并等健康（引导凭据、置备节点 SSH Client Key、
   向控制面登记公钥，就绪标记 `run/agent-state/ready`）；再起 Warpgate / Incus Executor /
   SSH Policy Adapter 并逐个等健康。Warpgate 等 Agent 健康后才启动，首启导入既有 Client Key。
5. **关闭 Warpgate 附加功能**：经管理 API 设 `web_clients_enabled=false`、
   `recordings_enable=false`、`ssh_host_key_verification=auto_reject`。
6. **输出**：节点标识、管理入口、SSH 入口与后续步骤。

完成后：

- 面板确认节点 `connection_status=online`、组件健康（executor/ssh-adapter/warpgate）。
- 管理员登记节点 Warpgate SSH 入口：
  `PUT /api/nodes/<node_id>/ssh-endpoint {"host":"<节点公网地址>","port":<FNX_WARPGATE_SSH_PORT>}`。

## 4. 重复部署核验（幂等）

复跑 `sudo ./deploy.sh`：

- Incus 已安装且版本满足基线 → 不重复安装；`node.env` 管理 Token、Warpgate TLS 证书沿用。
- 网桥已存在 → 核验配置不覆盖（漂移报错由管理员处置）；存储池核验 driver=zfs；Incus 数据保留。
- 节点 SSH Client Key 复用既有 `run/warpgate-keys/client-ed25519`，公钥幂等重新登记。
- Warpgate Host Key/DB、各服务 SQLite（`run/` 绑定目录）保留；节点身份与凭据保留。

节点持久化状态使用部署目录下 `run/` 绑定目录（Executor 需要访问宿主机 Incus Socket，
状态目录属主 1000、权限 0700）；控制面侧的持久化默认使用具名卷，见控制面手册 §5。

## 5. 验收清单（目标环境实机）

| 项 | 操作 | 通过标准 |
| --- | --- | --- |
| Incus 安装与版本 | `incus version` | 服务端 ≥ 7.0 LTS，daemon 可达 |
| Incus 初始化 | `incus network show <bridge>`、`incus storage show <pool>` | 网桥存在（ipv4.address 与配置一致、ipv6 none）、池 driver=zfs |
| 节点在线 | 面板节点详情 | connection_status=online，三组件健康 |
| SSH Client Key | `docker compose --env-file node.env exec warpgate /usr/local/bin/warpgate client-keys`；控制面 node_ssh_material | 默认 Client Key 公钥与登记一致 |
| 浏览器/录制关闭 | Warpgate 管理 API GET /parameters | web_clients_enabled=false、recordings_enable=false |
| **SSH 端到端** | 建卷→建实例→授 SSH 权限→标准 SSH 客户端连 `<节点地址>:<FNX_WARPGATE_SSH_PORT>` 选目标 | 登录获授权 LXC（普通账户），SFTP/转发按授权 |
| 重复部署 | 复跑 deploy.sh | 节点身份/数据保持，核验通过 |

## 6. 运维

- **凭据保管与备份**：node.env（JWT Key/管理 Token，0600）、run/warpgate-keys（节点 SSH Client 私钥）、
  run/warpgate-data（Warpgate DB/Host Key）、run/agent-state（客户端证书）经 `ops/backup.sh` 备份
  （SQLite 在线一致性快照；归档默认强制加密）。runbook：[ops-recovery.md](ops-recovery.md)。
- **人工 Warpgate 管理**：日常授权经平台面板 + Adapter；如需人工 admin 用户，
  `docker compose --env-file node.env run --rm warpgate create-user <name> --role warpgate:admin`
  （口令经 `WARPGATE_NEW_USER_PASSWORD`），或 `recover-access` 恢复。
- **GPU 节点**：Executor GPU 指标（nvidia-smi）缺省降级；GPU 节点须配置 NVIDIA 容器运行时与
  设备挂载、容器内 nvidia-smi 可用。
- **日志**：`docker compose --env-file node.env logs -f <服务>`；凭据不入日志。
- **节点 SSH 密钥轮换**：`ops/rotate-ssh-key.sh`（注入新公钥→切换 Warpgate 默认→核验→清理，
  失败自动回滚）；CA 轮换节点侧 `ops/refresh-ca.sh`；升级回滚见 [upgrade-rollback.md](upgrade-rollback.md)。
