# 控制面部署手册

部署文件：`deploy/control-plane/`（docker-compose.yml / .env.example / deploy.sh /
bootstrap-zitadel.sh / ops/）。

一般部署使用发布镜像与部署包，不需要仓库源码，也不执行 make。Docker、ZITADEL、外部反向
代理由部署者自行准备：ZITADEL 配置见 [zitadel.md](zitadel.md)，节点部署见 [node.md](node.md)。

> 本手册操作在**目标控制面主机**执行，需 Docker 与部署目录写权限。脚本自带
> 语法与 Compose 引用校验；真实启动与登录端到端须在目标环境核验。

## 1. 交付物与获取方式

发布工作流在版本 tag 上构建四个镜像推送到 ghcr.io，并打包部署包附到该版本 Release：

- 镜像：`fornax-controller`（含 controller 与 worker 两个二进制，内嵌 Vue 面板静态资源）、
  `fornax-gateway-agent`、`fornax-incus-executor`、`fornax-ssh-policy-adapter`。
- 部署包：`fornax-deploy-<version>.tar.gz`（含 `.sha256`），内含控制面与节点部署文件、
  配置示例、入口脚本、`incus.yaml`、运维脚本与本目录手册。包内配置示例已预填
  `IMAGE_REGISTRY=ghcr.io/<owner>` 与 `IMAGE_TAG=<version>`。

```bash
tar -xzf fornax-deploy-<version>.tar.gz
cd fornax-deploy-<version>/deploy/control-plane
```

开发部署使用仓库源码与 Makefile（`make build`、`make web-embed` 等），与本手册的一般部署路径分开。

## 2. 前置条件

- 控制面主机：Linux + Docker Engine 与 Compose v2（部署者自行安装）。
- **外部反向代理（部署者自备）**：面板 TLS 在反代终止，证书由反代管理，平台不读取
  面板证书。反代到 controller 发布的面板端口（明文 HTTP），SPA 与 `/api` 同一上游（§3.3）。
- 宿主机可用端口：8080（面板，缺省只绑环回，供反代访问）、8444（节点注册）、
  9443（节点管理 mTLS）。浏览器访问的 80/443（或自定义端口）由外部反代监听。
- 工具：`curl`、`python3`、`openssl`（deploy.sh 前置检查）。
- 面板域名与解析到反代入口的 DNS 记录。
- 外部 ZITADEL 已部署并按 [zitadel.md](zitadel.md) 配好 OIDC 应用与服务用户 PAT。
- 节点接入用的控制面管理入口地址列表（`FNX_CONTROLLER_ADDR`，逗号/空格分隔，每项
  host:port 或裸 host，可多个 IP/域名）：host 须节点可达（公网/内网）；第一项写入
  配置包通告地址，全部项 host 缺省推导为 Controller 证书 SAN（IP 字面量进 IP SAN、
  域名进 DNS SAN，§3.1/§4）。

## 3. 配置与部署

### 3.1 配置项（.env）

`.env.example` 为无注释的 KEY=VALUE 示例：复制为 `.env` 按下表填写（缺 `.env` 时 deploy.sh
自动从示例生成并填充随机密钥）。`.env` 与 `secrets/` 权限 0600/0700、不入仓库；示例仅含
占位值，无任何真实凭据。

| 配置项 | 缺省 | 必填性 | 说明 |
| --- | --- | --- | --- |
| `IMAGE_REGISTRY` | 无 | 必填 | 镜像仓库前缀（`ghcr.io/<owner>`，与发布工作流推送目标一致）；部署包已预填本次发布坐标 |
| `IMAGE_TAG` | 无 | 必填 | 发布版本 tag：git tag `vX.Y.Z` 去 `v` 前缀（如 `v0.1.0` → `0.1.0`）。compose 中无缺省值，未设置即插值报错，避免隐式拉取不确定版本；一般部署填已发布版本，不需要本地构建 |
| `FNX_PUBLIC_URL` | 无 | 必填 | 浏览器访问的外部公开基址，含 scheme 与非默认端口（如 `https://panel.example.com` 或 `https://panel.example.com:8443`）。TLS 由部署者自备的外部反代终止，平台不读取面板证书。controller 按此校验请求 Host（`/healthz` 豁免），并作为 CSRF 公开来源与 Cookie Secure 判定依据 |
| `FNX_TRUSTED_PROXIES` | 空 | 可选 | 可信反代网段（CIDR，可多个，逗号分隔；裸 IP 按 /32 或 /128 处理）。只有来自这些网段的请求才允许影响 X-Forwarded-* 解析；留空=不信任任何反代头。controller 在容器内时，同机反代经发布端口进来的源地址是 Docker 网桥网关而不是 127.0.0.1：用 `docker network inspect fornax-control-plane_frontend` 取 Gateway 后按 /32 列入（deploy.sh 启动后核对并告警）；示例值 `127.0.0.1/32,::1/128` 适用于 controller 直接在宿主机运行（非容器）。取值指引见 §3.4 |
| `FNX_CONTROLLER_ADDR` | 无 | 必填 | 节点接入用的控制面管理入口地址列表（逗号/空格分隔，每项 host:port 或裸 host，可多个 IP/域名，如 `control.example.com:9443,10.0.0.5:9443`；端口为宿主机发布的管理端口，缺省 9443）。host 须节点可达；**第一项**为写入配置包的通告地址（裸 host 补管理入口端口，IPv6 重新加方括号）；全部项 host 去重保序缺省推导为 Controller 证书 SAN——IP 字面量签入 IP SAN、域名签入 DNS SAN（§4），节点按任一地址接入均可通过核验。deploy.sh 逐项校验列表 |
| `FNX_TLS_DNS_NAMES` | 空 | 可选 | Controller 证书 SAN 显式覆盖（IP 或域名，空格分隔，可多个、可混合；签发时 IP 进 IP SAN、域名进 DNS SAN）；留空由 `FNX_CONTROLLER_ADDR` 列表各项 host 推导（去端口；IPv6 字面量去方括号；去重保序），显式值优先 |
| `FNX_ZITADEL_REDIRECT_URL` | 空 | 可选 | OIDC 回调地址：留空由 `FNX_PUBLIC_URL` 推导 `<base>/api/auth/callback`；需自定义回调路径时才填，显式值优先。须与 ZITADEL 应用登记一致 |
| `FNX_PANEL_BIND` | `127.0.0.1` | 可选 | 面板端口绑定地址。缺省只绑环回（同机反代）；反代在其它主机/容器时须改为可达地址（如 `0.0.0.0`）并自行限制访问（防火墙/安全组） |
| `FNX_PANEL_PORT` | `8080` | 可选 | 面板明文 HTTP 宿主机端口，只给外部反代访问 |
| `FNX_ENROLLMENT_PORT` / `FNX_MANAGEMENT_PORT` | `8444` / `9443` | 可选 | 节点注册/管理 mTLS 宿主机端口（节点接入地址 = `FNX_CONTROLLER_ADDR` 第一项的 host + 这两个端口） |
| `FNX_ZITADEL_ISSUER` | 无 | 必填 | 外部 ZITADEL issuer URL：浏览器与 controller 访问的同一公开地址（含端口，如有）。证书须为 controller 容器信任（公共 CA；自签场景见 [zitadel.md](zitadel.md) §4） |
| `FNX_ZITADEL_CA_CERT` | 空 | 可选 | 自签证书场景下 bootstrap-zitadel.sh 与 deploy.sh 可达性探测校验 ZITADEL TLS 用的 CA 证书路径（公共 CA 留空）；不改变容器内信任（zitadel.md §4） |
| `FNX_BOOTSTRAP_ADMIN_SUBJECTS` | 空 | 可选 | 首任平台管理员自举清单（逗号分隔 ZITADEL subject，可含 issuer 限定 `issuer\|subject` 形式，如 `https://identity.example.com\|<subject>`）；缺省空=不生效。部署期信任根，仅部署管理员可设置；用法与撤销注意事项见 §6 |

应用凭据不在 `.env`：`FNX_ZITADEL_CLIENT_ID` 与 `FNX_ZITADEL_SERVICE_PAT` 写入
`secrets/controller.env`（0600，目录 0700），由部署者按 [zitadel.md](zitadel.md) 填写或
bootstrap-zitadel.sh 产出。

随机密钥（deploy.sh 自动生成；示例中留空，勿把真实值填进入库文件）：

| 配置项 | 用途 | 产生方式 |
| --- | --- | --- |
| `FNX_CREDENTIAL_MASTER_KEY` | 凭据加密主密钥（32 字节 base64）。丢失后已加密的节点凭据不可恢复，须另行备份（与数据库分别保管，§4） | deploy.sh 随机 |
| `FNX_PLATFORM_DB_PASSWORD` | 平台库口令（postgres-platform） | deploy.sh 随机 |
| `FNX_INTERNAL_TOKEN` | 内部 dispatch 共享密钥（controller/worker） | deploy.sh 随机 |

### 3.2 一条命令部署

```bash
./deploy.sh
```

脚本行为：

1. 前置检查：docker、compose v2、curl、python3、openssl。
2. 缺 `.env` 时从 `.env.example` 生成并随机填充凭据主密钥、平台库口令、内部 dispatch
   密钥（0600），提示核对后复跑；已有 `.env` 沿用既有密钥，不重新生成。
3. 校验必填项（`FNX_PUBLIC_URL FNX_CONTROLLER_ADDR FNX_ZITADEL_ISSUER`）；python3 校验
   `FNX_PUBLIC_URL` 为绝对 http(s) URL、`FNX_CONTROLLER_ADDR` 为非空地址列表
   （逗号/空格分隔，逐项校验 host:port 或裸 host）、
   `FNX_TRUSTED_PROXIES` 每项为合法 CIDR/IP（非法即退出并指明配置项）。
   `FNX_ZITADEL_REDIRECT_URL` 为空时按 `FNX_PUBLIC_URL` 生成。
   首次启动前检测宿主机端口（8080/8444/9443）占用。
4. 校验外部 ZITADEL 应用凭据：`secrets/controller.env` 缺文件时生成待填模板（0600）；
   `FNX_ZITADEL_CLIENT_ID` 为空且存在 `secrets/bootstrap.pat` 时调用 `bootstrap-zitadel.sh`
   对既有 ZITADEL 幂等引导；两项凭据任一为空即退出并给出指引。
5. 探测 issuer 的 discovery 端点（宿主视角，失败仅告警）。
6. 阶段 1：起 `postgres-platform` 并等健康。
7. 阶段 2：起 controller / worker，等 controller 健康。
8. 输出外部访问地址（`FNX_PUBLIC_URL`）、本机面板端口（`FNX_PANEL_BIND:FNX_PANEL_PORT`）、
   issuer、节点接入地址（host 取自 `FNX_CONTROLLER_ADDR` 第一项，注册/管理端口分别取
   `FNX_ENROLLMENT_PORT`/`FNX_MANAGEMENT_PORT`）、具名卷清单与后续步骤。

首次运行后核对 `.env`：`FNX_PUBLIC_URL`、`FNX_TRUSTED_PROXIES`、`FNX_CONTROLLER_ADDR`、
`FNX_ZITADEL_ISSUER`、`IMAGE_REGISTRY`/`IMAGE_TAG`。随机密钥由脚本生成，勿把真实值提交入仓库。

### 3.3 外部反代示例

反代到面板端口（下文以同机 `127.0.0.1:8080` 为例；反代在其它主机/容器时改为对应可达
地址，并按 §3.4 配置 trusted proxies）。**SPA 与 `/api` 同一上游**，不按路径分流；
证书由反代管理。

nginx：

```nginx
server {
    listen 443 ssl;
    server_name panel.example.com;

    ssl_certificate     /etc/nginx/certs/panel.crt;
    ssl_certificate_key /etc/nginx/certs/panel.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
    }
}
```

Caddy：

```caddyfile
panel.example.com {
    tls /etc/caddy/certs/panel.crt /etc/caddy/certs/panel.key
    reverse_proxy 127.0.0.1:8080
}
```

（Caddy `reverse_proxy` 默认透传 Host 并设置 X-Forwarded-For/Proto/Host。）

要点：

- 保留 Host（或经 `X-Forwarded-Host` 传递公开域名）：controller 按 `FNX_PUBLIC_URL`
  校验有效 host，不匹配返回 421。
- 设置 `X-Forwarded-Proto https`：登录回调与 Cookie Secure 判定依赖公开 scheme。
- 反代自身监听端口（443 或自定义）写入 `FNX_PUBLIC_URL`（非默认端口时带端口）。
- 节点 enrollment/管理端口（8444/9443）与 ZITADEL **不经该反代**。

### 3.4 trusted proxies 取值指引

`FNX_TRUSTED_PROXIES` 决定哪些来源地址可以代表客户端设置 X-Forwarded-* 头：

- **同机反代**（反代进程在控制面宿主机上）：controller 运行在容器内，经发布端口进来的
  连接源地址是 Docker 网桥网关，不是 `127.0.0.1`。取网关地址：
  `docker network inspect fornax-control-plane_frontend --format '{{(index .IPAM.Config 0).Gateway}}'`，
  按 `/32`（IPv6 `/128`）列入，例如 `172.18.0.1/32`。deploy.sh 启动后会核对该网关是否被
  覆盖并告警。`127.0.0.1/32,::1/128` 适用于 controller 直接在宿主机运行（非容器）的情形。
- **容器反代**（独立容器，经宿主机发布端口访问）：填反代容器来源网段的 CIDR
  （如 Docker 缺省桥接网段 `172.17.0.0/16`，或自定义网络的网段；以 controller 容器
  实际看到的 RemoteAddr 为准）。
- **多层反代**：逐层列入（每一层转发者的来源网段都要可信），controller 从右向左
  跳过可信地址取第一个不可信地址作为客户端 IP。
- **留空**：不信任任何反代，忽略所有 forwarded 头：客户端 IP 取直连地址，有效 scheme 按
  直连是否 TLS 判定，有效 Host 取请求 Host（反代保留 Host 时域名校验仍可通过）。
  Cookie 的 Secure 与 CSRF 允许来源由 `FNX_PUBLIC_URL` 决定，不受本项影响。需要真实
  客户端 IP 与协议时，按上面几条填入反代来源网段。
- 可信网段放得过宽（如 `0.0.0.0/0`）会让任意来源伪造转发头，应按实际反代来源最小化。

## 4. 首次启动初始化

初始化在 controller 进程启动路径内完成，不需要单独命令：

1. 执行数据库迁移（goose 版本表判定进度，已应用的迁移跳过）。
2. 引导私有 CA：`ca_material` 与 CA 登记均不存在时生成 ECDSA P-256 自签 CA（10 年），
   私钥经凭据主密钥加密后与证书同事务落库；已存在则加载并核验证书与私钥匹配、
   与登记一致。
3. 签发 Controller 服务端证书（90 天，有效期过半自动续期）。SAN 缺省取
   `FNX_CONTROLLER_ADDR` 列表各项 host（去端口；IPv6 字面量去方括号；去重保序；
   列表未设置时先回退管理入口监听地址再推导，恰一个）；**IP 字面量签入 IP SAN
   （IPAddresses）、域名签入 DNS SAN（DNSNames）**，节点按任一通告地址接入均可
   通过核验。`FNX_TLS_DNS_NAMES` 显式设置时以显式值为准（IP 或域名，可多个、
   可混合，空格分隔）。任一项地址形式非法时启动失败，错误只列配置项名。
   节点侧 `FNX_TLS_SERVER_NAME` 须与该 SAN 一致。

已初始化的实例复跑部署时直接加载既有信任根，不重新生成。CA 材料缺失或与登记不一致时
启动失败并进入恢复流程（`ErrRecoveryRequired`），不静默重建；处置见
[ops-recovery.md](ops-recovery.md)。worker 启动同样执行迁移，重复执行幂等。

凭据主密钥（`FNX_CREDENTIAL_MASTER_KEY`）与数据库分别保管：丢失后已加密的 CA 私钥与
节点 JWT Key 无法解密。备份要求见 [ops-recovery.md](ops-recovery.md)。

## 5. 存储与持久化

| 内容 | 存放方式 |
| --- | --- |
| 平台库数据（业务数据、CA 材料密文、证书登记、JWT Key 密文） | 具名卷 `platform-db` |
| 凭据（`.env`、`secrets/controller.env`） | 部署目录本地文件，0600；`secrets/` 目录 0700 |

需要持久保存的数据默认全部使用具名卷，不绑定宿主目录；查看用 `docker volume ls`、
`docker volume inspect fornax-control-plane_platform-db`。`docker compose down` 保留卷，
`down -v` 删卷（慎用）。`postgres-platform` 显式固定 `PGDATA=/var/lib/postgresql/data`
于具名卷挂载点：PG18+ 官方镜像数据目录布局变更（缺省 PGDATA 与声明 VOLUME 上移），
该防御性配置使新旧布局下数据均落入具名卷（上游镜像语义待目标环境 `image inspect` 核验）。面板静态资源内嵌于 controller 镜像，无独立持久化；面板证书
由外部反代管理，其备份由部署者负责。外部 ZITADEL 的数据由其自身部署管理。

## 6. 首任平台管理员自举

平台授权存于平台库 `grants` 表；授权管理 API 本身需 `platform_admin`。首任管理员经
配置项 `FNX_BOOTSTRAP_ADMIN_SUBJECTS` 自举，不需要手工 SQL：

1. 首个用户先经面板登录一次（用户按 ZITADEL 身份 upsert 落库）。
2. 取其 ZITADEL subject：平台库 `SELECT zitadel_issuer, zitadel_subject FROM users WHERE username = '<登录用户名>';`，
   或 ZITADEL 控制台用户详情。
3. 在 `.env` 设置 `FNX_BOOTSTRAP_ADMIN_SUBJECTS`（逗号分隔 subject 清单，可含 issuer 限定
   `issuer|subject` 形式，如 `https://identity.example.com|<subject>`；issuer 须与
   controller 的 `FNX_ZITADEL_ISSUER` 完全一致），`docker compose up -d controller` 重启生效。
4. 该用户重新登录：回调在 upsert 后命中清单且尚无 `platform_admin` 授权时，**同事务**授予
   platform_admin（`granted_by` 为 NULL 表示系统自举）并写 `bootstrap_admin` 审计事件。
   刷新面板即具备平台管理权限。
5. 授予完成后建议清空该配置项并重启 controller。

语义与边界：

- **幂等**：已有授权不重复授予、不重复写审计；清单为空（缺省）不生效；配置变更重启生效。
- **部署期信任根**：该配置仅部署管理员可设置（`.env` 权限 0600，与数据库口令同级保管）。
  任何能改此配置的人都能让任意 ZITADEL 身份成为平台管理员。
- **移除不撤销**：授予后从配置移除不影响已授予授权；撤销通过正常授权管理 API
  （`DELETE /api/grants`）。**撤销前须先从清单移除并重启**，否则该身份下次登录会再次自举授予。
- issuer 限定形式建议生产使用；不带 issuer 的条目匹配任意签发方。

### SQL 兜底（自举不可用时）

```bash
docker compose exec -T postgres-platform psql -U fornax -d fornax -c \
  "INSERT INTO grants (user_id, scope, target_id, permission)
   SELECT id, 'platform', NULL, 'platform_admin' FROM users WHERE username = '<登录用户名>'
   ON CONFLICT ON CONSTRAINT uq_grants DO NOTHING;"
```

`<登录用户名>` 为同步落库的 ZITADEL username（`users.username`）。

## 7. 验收清单（目标环境实机）

- [ ] `docker compose config` 解析通过；`docker compose ps` 全部 healthy。
- [ ] 首次启动日志显示迁移应用与「私有 CA 就绪」；复跑后不重新生成 CA。
- [ ] 浏览器经外部反代访问 `FNX_PUBLIC_URL` 加载面板（SPA），经外部 ZITADEL 登录成功；
      登录 Origin/CSRF 校验通过（公开来源 = `FNX_PUBLIC_URL`）。
- [ ] https 公开基址下会话 Cookie 带 `Secure`（HttpOnly/SameSite=Lax）；
      `GET /api/auth/me` 返回用户。
- [ ] SPA 深链刷新（如 `/nodes/<id>` 直接访问/刷新）返回面板页面而非 404。
- [ ] `/assets/` 带哈希产物响应 `Cache-Control: public, max-age=2592000, immutable`；
      index.html 为 `no-cache`；缺失的 `/assets/` 产物返回 404（不 fallback 成 index.html）。
- [ ] `FNX_TRUSTED_PROXIES` 覆盖 controller 实际看到的反代来源地址（容器部署为网桥网关，
      见 §3.4）；deploy.sh 的网关覆盖告警不出现。
- [ ] `curl http://127.0.0.1:<FNX_PANEL_PORT>/healthz` 返回 `{"status":"ok"}`（豁免 Host 校验）。
- [ ] 伪造 `X-Forwarded-Host`（不可信来源直连，或可信网段外的地址）被拒：
      host 不匹配返回 421，不可信来源的转发头被忽略。
- [ ] 按 §6 配置自举清单并重启后重新登录，自动获得 platform_admin
      （`grants` 出现平台授权、`audit_events` 出现 `bootstrap_admin` 事件）。
- [ ] 节点注册（`<FNX_CONTROLLER_ADDR 第一项 host>:8444`）/管理 mTLS
      （`<FNX_CONTROLLER_ADDR 第一项 host>:9443`）端口可达（节点接入联调）。
- [ ] Controller 服务端证书 SAN 覆盖 `FNX_CONTROLLER_ADDR` 全部项 host（或显式
      `FNX_TLS_DNS_NAMES`）：IP 字面量在 IP SAN、域名在 DNS SAN；节点侧
      `FNX_TLS_SERVER_NAME` 按任一接入地址（IP 或域名）核验通过。
- [ ] 复跑 `./deploy.sh`：密钥不变、数据卷保留、不重复初始化。
- [ ] PG19 平台库实机迁移/读写正常。

## 8. 运维

- 日志：`docker compose logs -f <service>`。凭据不入日志。全部服务日志驱动 json-file
  上限 10m×3。启动经 `deploy.sh`，它会先校验外部 ZITADEL 凭据；凭据缺失时直接
  `docker compose up -d` 会让 controller 因配置校验失败而重启循环。
- 重启：`docker compose restart <service>`；停止：`docker compose down`（保留卷）。
- 备份/恢复：`ops/backup.sh` / `ops/restore.sh`（平台库 + CA + 登记同基线；主密钥不入归档，
  另行加密备份）。runbook：[ops-recovery.md](ops-recovery.md)。外部 ZITADEL 与外部反代
  （含证书）的备份由部署者负责。
- CA 信任根轮换：`ops/rotate-ca.sh`（维护窗口 cutover）。runbook：[ca-rotation.md](ca-rotation.md)。
- 升级/回滚：改 `IMAGE_TAG` 后 `docker compose pull && up -d`；跨迁移回滚恢复备份
  （不执行 goose Down）。runbook：[upgrade-rollback.md](upgrade-rollback.md)。