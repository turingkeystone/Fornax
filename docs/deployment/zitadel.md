# 外部 ZITADEL 配置指引

ZITADEL 由部署者自行部署与运维，平台控制面 Compose 不包含它。
本文说明平台需要 ZITADEL 提供什么，以及怎样把配置交回平台。控制面部署见
[control-plane.md](control-plane.md)。

官方文档：

- [自托管部署总览](https://zitadel.com/docs/self-hosting/deploy/overview)
- [Docker Compose 部署](https://zitadel.com/docs/self-hosting/deploy/compose)
- [Linux 部署](https://zitadel.com/docs/self-hosting/deploy/linux)
- [Kubernetes 部署](https://zitadel.com/docs/self-hosting/deploy/kubernetes)
- [生产配置](https://zitadel.com/docs/self-hosting/manage/production)

平台按 ZITADEL v4.20.5 的 v2 API 与 OIDC 行为核对。部署者可以
使用其他版本，但须保持本文列出的 OIDC 应用形态与用户读取接口可用。

## 1. 部署者负责的部分

- ZITADEL 自身的数据库（PostgreSQL）、masterkey、域名与 TLS 证书、备份与升级。
- 用户、组织与登录策略（口令策略、多因素、邀请方式）按团队需要配置。
- issuer 地址对浏览器与 controller 容器都可达，且证书被 controller 信任（见 §4）。

平台的备份脚本只覆盖平台库与信任根，不含 ZITADEL 数据（[ops-recovery.md](ops-recovery.md)）。

## 2. 平台需要的资源

| 资源 | 要求 |
| --- | --- |
| OIDC 项目 | 一个项目即可，名称不限（脚本引导时用 `fornax-panel`） |
| OIDC 应用 | 公开客户端（Application type `User Agent`，Auth method `None`），启用 PKCE；Grant type `Authorization Code`；Response type `Code`；Redirect URI `<FNX_PUBLIC_URL>/api/auth/callback`（控制面 `.env` 的 `FNX_ZITADEL_REDIRECT_URL` 留空时按外部公开基址 `FNX_PUBLIC_URL` 自动推导，显式设置时以显式值为准；基址含非默认端口时带端口）；登录界面用 login v1 |
| 应用 scope | `openid profile email`（平台缺省请求这三个） |
| 服务用户 | 一个 machine 用户，组织级只读角色 `ORG_OWNER_VIEWER`（含 `user.read`），供 Controller 同步用户名 |
| 服务用户 PAT | 该 machine 用户的 Personal Access Token，长期有效，写入平台凭据文件 |

不需要给平台 IAM_OWNER 或组织管理权限。日常用户管理在 ZITADEL 侧完成，平台只读取身份与用户名。

## 3. 两种配置方式

### 3.1 控制台手工配置

1. 登录 ZITADEL 控制台，创建项目与 OIDC 应用，按 §2 填写应用形态与 Redirect URI。
2. 记录应用的 Client ID。
3. 创建 machine 用户，授予组织级 `ORG_OWNER_VIEWER`，为其生成 PAT。
4. 把两个值写入控制面部署目录的 `secrets/controller.env`（权限 0600）：

```
FNX_ZITADEL_CLIENT_ID=<应用 Client ID>
FNX_ZITADEL_SERVICE_PAT=<服务用户 PAT>
```

5. 在 `.env` 设置 `FNX_ZITADEL_ISSUER=https://<ZITADEL 域名>`（含端口，如有），
   然后执行 `./deploy.sh`。

### 3.2 可选引导脚本

`deploy/control-plane/bootstrap-zitadel.sh` 对**已部署的** ZITADEL 幂等创建 §2 的项目、
应用、服务用户与授权，并写出 `secrets/controller.env`。它不部署也不启动 ZITADEL。

```bash
cd deploy/control-plane
# 部署者提供一个 IAM_OWNER 权限的 PAT 文件（仅引导期间使用，之后可撤销）
install -m 600 /dev/null secrets/bootstrap.pat
printf '%s' '<IAM_OWNER PAT>' > secrets/bootstrap.pat
./deploy.sh          # 检测到该文件且 client_id 为空时自动调用引导脚本
# 或显式执行：
bash bootstrap-zitadel.sh secrets/bootstrap.pat
```

脚本用固定资源 UUID 与 409 容忍实现幂等，复跑不重复创建；同步 PAT 已记录在
`secrets/bootstrap.json` 时复用，不累积。引导完成后建议撤销该 IAM_OWNER PAT。

## 4. 证书信任

Controller 用系统信任池核验 ZITADEL 服务端证书。公共 CA 签发的证书直接可用。
自签或私有 CA 场景，把 CA 证书交给 controller 容器（Go 的 `SSL_CERT_FILE` 覆盖系统根池），
例如在部署目录放一个 override 文件：

```yaml
# docker-compose.ca.yml（示例，自签 ZITADEL 时使用）
services:
  controller:
    environment:
      SSL_CERT_FILE: /certs/zitadel-ca.crt
    volumes:
      - ./certs/zitadel-ca.crt:/certs/zitadel-ca.crt:ro
```

启动时叠加：`docker compose -f docker-compose.yml -f docker-compose.ca.yml up -d`。
`.env` 的 `FNX_ZITADEL_CA_CERT` 只影响引导脚本与 deploy.sh 的可达性探测，不改变容器信任。

## 5. 核验清单

- [ ] `curl -s https://<issuer>/.well-known/openid-configuration` 返回 discovery 文档，
      `issuer` 字段与 `.env` 的 `FNX_ZITADEL_ISSUER` 完全一致。
- [ ] 应用 Redirect URI 与 `FNX_PUBLIC_URL` 推导的回调（或显式设置的 `FNX_ZITADEL_REDIRECT_URL`）完全一致（含端口），PKCE 启用，Auth method 为 None。
- [ ] `secrets/controller.env` 含 Client ID 与服务用户 PAT，权限 0600。
- [ ] controller 日志无 OIDC discovery 或用户读取失败；面板可完成登录回调。
- [ ] 登录后面板显示的用户名与 ZITADEL 一致（服务用户 PAT 生效）。
- [ ] 首任平台管理员自举按 [control-plane.md](control-plane.md) 完成。
