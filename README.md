# Fornax

Fornax 是一个面向团队的多节点 Incus 容器管理平台，由一个控制面管理多台服务器上的 Incus。

管理员登记节点、分配资源与权限；成员在获授权的 Project 里创建容器，凭上传的公钥 SSH 登录。

控制面失联时，容器继续运行，已生效的 SSH 授权继续可用。

项目处于开发阶段，接口与部署形态仍可能调整。

## 能力

- **分权自助**：权限分平台、Project、实例三级，角色分查看、运维、管理。成员只在自己获授权的
  范围里创建和管理容器，写操作逐项校验。
- **节点接入**：登记节点时返回一次性配置包，节点密钥只在该次响应中出现。节点撤销后连接立即断开。
- **容器生命周期**：按 Project 创建实例，初始化账户并注入 SSH 公钥，支持启停、重建和失败清理。
- **存储与算力**：登记存储池，创建卷并设置配额。CPU 和内存可在线调整，磁盘调整需要停机；
  GPU 按共享或独占分配。
- **SSH 接入**：每台节点运行 Warpgate，作为成员登录容器的 SSH 入口。可登录范围由控制面按权限
  下发，权限变更后节点侧的可登录范围随之更新。
- **任务**：写操作先受理为任务，返回任务标识供查看进度与结果，失败可重试。
- **观测与审计**：采集节点压力和实例用量，按阈值产生告警；管理操作写入审计记录。
- **运维**：备份恢复、SSH 密钥与 CA 轮换、升级回滚都有脚本和步骤。

## 架构

```mermaid
flowchart TB
  Proxy[外部反向代理<br/>部署者提供，终止 TLS]
  subgraph CP[中央控制面]
    Controller[Controller<br/>面板静态资源 + 管理 API]
    Controller --> Worker[Worker<br/>异步任务]
    Controller --> PG[(PostgreSQL)]
  end
  Zitadel[ZITADEL<br/>外部身份平台]
  Controller --> Zitadel
  subgraph Node[计算节点]
    Agent[Gateway Agent] --> Executor[Incus Executor]
    Agent --> Adapter[SSH Policy Adapter]
    Adapter --> Warpgate[Warpgate]
    Executor --> Incus[Incus Daemon]
  end
  Member([团队成员]) --> Proxy
  Proxy --> Controller
  Member --> Warpgate
  Agent <-->|管理流| Controller
```

## 部署

发布产物是 ghcr.io 上的镜像和附在该版本 Release 的部署包 `fornax-deploy-<version>.tar.gz`，
部署手册随包提供。

外部反向代理、ZITADEL、节点 ZFS 池由部署者自行准备：ZITADEL 配置见
[ZITADEL 指引](docs/deployment/zitadel.md)，ZFS 池创建见 [ZFS 指引](docs/deployment/zfs.md)。

**控制面**：Linux 主机。面板 TLS 由部署者自备的外部反向代理终止。

1. 解开部署包，准备面板域名与外部反向代理，部署外部 ZITADEL 并配好应用与服务用户凭据。
2. 执行 `deploy.sh`。首次生成 `.env`（随机密钥）并提示核对；填好外部公开基址、节点接入地址
   （`FNX_CONTROLLER_ADDR`，host:port）、ZITADEL issuer 与应用凭据后复跑。
3. 脚本启动平台数据库与控制面服务并等待健康，首次启动时由 Controller 完成初始化。
4. 配置外部反代转发到面板端口，并按反代来源网段填写可信反代网段；示例见
   [控制面部署](docs/deployment/control-plane.md)。

```sh
cd deploy/control-plane
./deploy.sh
```

**计算节点**：Docker、部署者创建的专用 ZFS 池；Incus 7.0 LTS 由脚本探测，缺失或版本不足时
按发行版包安装。

1. 启用 IPv4 转发，按 [ZFS 指引](docs/deployment/zfs.md) 创建专用 zpool 或 dataset。
2. 管理员在面板登记节点，取得一次性配置包。
3. 把配置包写入 `deploy/node/node.env` 和 `ca.crt`，执行 `sudo ./deploy.sh`。脚本探测/安装 Incus、
   初始化网桥与存储池，再启动节点服务并接入控制面。

```sh
cd deploy/node
sudo ./deploy.sh
```

配置项、端口、前置检查与验收步骤见 [控制面部署](docs/deployment/control-plane.md) 和
[节点部署](docs/deployment/node.md)。

## 文档

| 文档 | 说明 |
| --- | --- |
| [控制面部署](docs/deployment/control-plane.md) | Compose 部署与配置校验 |
| [节点部署](docs/deployment/node.md) | Incus 探测安装、初始化与服务编排 |
| [ZITADEL 指引](docs/deployment/zitadel.md) | 外部身份平台的应用与服务用户配置 |
| [ZFS 指引](docs/deployment/zfs.md) | 节点专用存储池创建 |
| [运维恢复](docs/deployment/ops-recovery.md) | 备份恢复与密钥轮换 |
| [升级回滚](docs/deployment/upgrade-rollback.md) | 升级与回滚步骤 |

## 许可证

[MIT](LICENSE)，版权 2026 turingkeystone。