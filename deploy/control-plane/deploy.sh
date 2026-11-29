#!/usr/bin/env bash
# 控制面部署入口（设计 §10.5）。规格见 docs/specs/F19-control-plane-deploy.md §8。
# 一般部署：使用发布部署包与已发布镜像，不需要仓库源码，也不执行 make。
#
# 流程：前置检查 → 缺 .env 生成随机密钥 → 校验外部域名/节点接入地址/可信反代网段
# 与 ZITADEL 配置及应用凭据 → 起平台 PostgreSQL → 起 controller/worker → 等健康 → 输出地址。
# 面板 TLS 由部署者自备的外部反代终止，本脚本不校验面板证书。
# 首次启动的初始化（库迁移、私有 CA 生成、服务端证书签发）由 controller 进程完成，
# 已初始化则跳过；本脚本不执行单独的初始化命令。
#
# 复跑幂等：.env 已存在不重新生成密钥；数据卷保留；应用凭据不重复创建。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

log() { printf '\033[1;32m[deploy]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[deploy]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

# ---- 前置检查 ----
command -v docker >/dev/null 2>&1 || die "未找到 docker（Docker 由部署者自行安装）"
docker compose version >/dev/null 2>&1 || die "需要 Docker Compose v2（docker compose）"
command -v curl >/dev/null 2>&1 || die "未找到 curl（外部 ZITADEL 可达性探测）"
command -v python3 >/dev/null 2>&1 || die "未找到 python3（配置校验）"
command -v openssl >/dev/null 2>&1 || die "未找到 openssl（生成随机密钥）"
log "docker compose $(docker compose version --short 2>/dev/null || echo v2)"

get_env() { sed -n "s/^$1=//p" .env | head -n1; }
set_env() { # set_env KEY VALUE（替换或追加）
  local k="$1" v="$2"
  if grep -q "^$k=" .env; then
    sed -i "s|^$k=.*|$k=$v|" .env
  else
    printf '%s=%s\n' "$k" "$v" >> .env
  fi
}
get_secret() { [[ -f secrets/controller.env ]] && sed -n "s/^$1=//p" secrets/controller.env | head -n1 || true; }

# ---- 生成 .env ----
if [[ ! -f .env ]]; then
  log "缺 .env，从 .env.example 生成随机密钥"
  cp .env.example .env
  chmod 600 .env
  set_env FNX_CREDENTIAL_MASTER_KEY "$(openssl rand -base64 32)"
  set_env FNX_PLATFORM_DB_PASSWORD "$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)"
  set_env FNX_INTERNAL_TOKEN "$(openssl rand -hex 32)"
  log "已生成 .env（0600）。请核对外部域名（FNX_PUBLIC_URL）、节点接入地址（FNX_CONTROLLER_ADDR）、外部 ZITADEL issuer 与镜像版本后复跑。"
else
  log ".env 已存在，沿用既有密钥"
fi
# 沿用既有 .env 也收紧权限（手工 cp .env.example 创建可能为 0644）。
chmod 600 .env

# ---- 配置/端口检查 ----
for k in FNX_PUBLIC_URL FNX_CONTROLLER_ADDR FNX_ZITADEL_ISSUER; do
  v="$(get_env "$k")"; [[ -n "$v" ]] || die "缺少配置 $k"
done
PUBLIC_URL="$(get_env FNX_PUBLIC_URL)"
python3 - "$PUBLIC_URL" <<'PY' || die "FNX_PUBLIC_URL 非法：须为绝对 http(s) URL（scheme://host[:port]，path 只允许空或 /，不得带 query/fragment）"
import sys
from urllib.parse import urlsplit
u = urlsplit(sys.argv[1])
ok = u.scheme in ("http", "https") and bool(u.hostname) and u.path in ("", "/") and not u.query and not u.fragment
sys.exit(0 if ok else 1)
PY
python3 - "$(get_env FNX_TRUSTED_PROXIES)" <<'PY' || die "FNX_TRUSTED_PROXIES 非法：每项须为合法 CIDR 或 IP（逗号/空格分隔；留空=不信任任何反代头）"
import ipaddress, sys
for item in sys.argv[1].replace(",", " ").split():
    try:
        ipaddress.ip_network(item, strict=False)
    except ValueError:
        sys.exit(1)
PY
# 节点接入管理入口：地址列表（逗号/空格分隔，每项 host:port 或裸 host）。
# 第一项为通告地址，全部项 host 缺省推导为 Controller 证书 SAN
# （IP 字面量进 IP SAN、域名进 DNS SAN，F06/F19）。
CONTROLLER_ADDR="$(get_env FNX_CONTROLLER_ADDR)"
python3 - "$CONTROLLER_ADDR" <<'PY' || die "FNX_CONTROLLER_ADDR 非法：须为非空地址列表（逗号/空格分隔，每项 host:port 或裸 host；端口为数字，IPv6 字面量加方括号）"
import ipaddress, re, sys

def valid_host(host):
    if host.startswith("[") and host.endswith("]"):
        try:
            ipaddress.IPv6Address(host[1:-1])
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"[^:\[\]\s/@\\]+", host))

entries = sys.argv[1].replace(",", " ").split()
if not entries:
    sys.exit(1)
for item in entries:
    m = re.fullmatch(r"(\[[^\]]+\]|[^:\[\]\s/@]+):([0-9]{1,5})", item)
    if m:
        if not 1 <= int(m.group(2)) <= 65535 or not valid_host(m.group(1)):
            sys.exit(1)
    elif not valid_host(item):
        sys.exit(1)
sys.exit(0)
PY
CONTROLLER_HOST="$(python3 - "$CONTROLLER_ADDR" <<'PY'
import sys
first = sys.argv[1].replace(",", " ").split()[0]
if first.startswith("["):
    print(first[1:first.index("]")])
elif first.count(":") == 1:
    print(first.rsplit(":", 1)[0])
else:
    print(first)
PY
)"
# 回调地址：FNX_ZITADEL_REDIRECT_URL 为空时按 FNX_PUBLIC_URL 推导（显式值优先）。
if [[ -z "$(get_env FNX_ZITADEL_REDIRECT_URL)" ]]; then
  set_env FNX_ZITADEL_REDIRECT_URL "${PUBLIC_URL%/}/api/auth/callback"
fi
case "$PUBLIC_URL" in *example.com*) err "警告：FNX_PUBLIC_URL 仍为示例域名，请改为真实外部域名";; esac
case "$CONTROLLER_HOST" in *example.com*) err "警告：FNX_CONTROLLER_ADDR 仍为示例域名，请改为节点可达的真实控制面地址";; esac
case "$(get_env FNX_ZITADEL_ISSUER)" in *example.com*) err "警告：FNX_ZITADEL_ISSUER 仍为示例地址，请改为已部署的 ZITADEL issuer";; esac

check_port() { # 宿主机端口占用检测（EACCES 与 EADDRINUSE 区分，非 root 低端口不误判）
  python3 - "$1" <<'PY'
import errno, socket, sys
p = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("0.0.0.0", p))
except OSError as e:
    if e.errno == errno.EACCES:
        # 非 root 绑定低端口被拒（目标主机默认 ip_unprivileged_port_start=1024）：
        # 改查 /proc 监听表（Linux，含 IPv6），仅 LISTEN 判占用；不可读则跳过探测。
        for f in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(f) as fh:
                    lines = fh.read().splitlines()[1:]
            except OSError:
                continue
            for ln in lines:
                parts = ln.split()
                if len(parts) > 3 and parts[3] == "0A" and int(parts[1].split(":")[1], 16) == p:
                    sys.exit(1)
        sys.exit(0)
    sys.exit(1)  # EADDRINUSE 等：占用
finally:
    s.close()
PY
}
for pk in FNX_PANEL_PORT:8080 FNX_ENROLLMENT_PORT:8444 FNX_MANAGEMENT_PORT:9443; do
  k="${pk%%:*}"; d="${pk##*:}"; p="$(get_env "$k")"; p="${p:-$d}"
  # 复跑时端口由本项目既有服务占用，视为正常；仅首次（无运行服务）检测外部占用。
  if [[ -n "$(docker compose ps --status running -q 2>/dev/null | head -n1)" ]]; then
    :
  else
    check_port "$p" || die "宿主机端口 $p（$k）已被占用"
  fi
done
log "前置检查通过"

# ---- 外部 ZITADEL 应用凭据 ----
mkdir -p secrets
chmod 700 secrets
if [[ ! -f secrets/controller.env ]]; then
  # umask 077：首次创建即 0600，凭据不出现全局可读窗口。
  (umask 077; cat > secrets/controller.env <<'EOF'
# 外部 ZITADEL 应用凭据（本文件 0600，不入仓库）。
# 填写方式见 docs/deployment/zitadel.md：
#   FNX_ZITADEL_CLIENT_ID   OIDC 应用客户端 ID（公开客户端 + PKCE，无 secret）
#   FNX_ZITADEL_SERVICE_PAT 用户名同步服务用户 PAT（最小权限 ORG_OWNER_VIEWER）
# 也可把 IAM_OWNER 的 PAT 存为 secrets/bootstrap.pat 后复跑本脚本，
# 由 bootstrap-zitadel.sh 对既有 ZITADEL 幂等创建项目/应用/服务用户并写入本文件。
FNX_ZITADEL_CLIENT_ID=
FNX_ZITADEL_SERVICE_PAT=
EOF
  )
fi
chmod 600 secrets/controller.env

CLIENT_ID="$(get_secret FNX_ZITADEL_CLIENT_ID)"
if [[ -z "$CLIENT_ID" && -s secrets/bootstrap.pat ]]; then
  log "检测到 secrets/bootstrap.pat，对既有 ZITADEL 执行幂等引导"
  bash bootstrap-zitadel.sh secrets/bootstrap.pat
  CLIENT_ID="$(get_secret FNX_ZITADEL_CLIENT_ID)"
fi
[[ -n "$CLIENT_ID" ]] || die "secrets/controller.env 缺 FNX_ZITADEL_CLIENT_ID：按 docs/deployment/zitadel.md 配置外部 ZITADEL 后填写，或提供 secrets/bootstrap.pat 复跑"
[[ -n "$(get_secret FNX_ZITADEL_SERVICE_PAT)" ]] || die "secrets/controller.env 缺 FNX_ZITADEL_SERVICE_PAT（用户名同步服务用户 PAT，见 docs/deployment/zitadel.md）"

# issuer 可达性探测（宿主视角；容器内信任与网络可能不同，失败仅告警不阻断）。
ISSUER="$(get_env FNX_ZITADEL_ISSUER)"
ZCA="$(get_env FNX_ZITADEL_CA_CERT)"
curl_args=(-sf --max-time 10 -o /dev/null)
[[ -n "$ZCA" && -f "$ZCA" ]] && curl_args+=(--cacert "$ZCA")
if curl "${curl_args[@]}" "${ISSUER%/}/.well-known/openid-configuration"; then
  log "外部 ZITADEL issuer 可达：$ISSUER"
else
  err "警告：宿主未能读取 ${ISSUER%/}/.well-known/openid-configuration（网络或证书信任）；controller 启动后会自行核验，失败见其日志"
fi

wait_healthy() {
  local svc="$1" tries="${2:-90}" cid status
  for ((i = 0; i < tries; i++)); do
    cid="$(docker compose ps -q "$svc" 2>/dev/null || true)"
    if [[ -n "$cid" ]]; then
      status="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo none)"
      [[ "$status" == "healthy" ]] && { log "$svc 健康"; return 0; }
    fi
    sleep 3
  done
  err "$svc 未在预期时间内健康"; docker compose logs --tail 30 "$svc" >&2 || true
  return 1
}

# ---- 阶段 1：平台 PostgreSQL ----
log "阶段 1：启动 postgres-platform（数据在具名卷 platform-db）"
docker compose up -d postgres-platform
wait_healthy postgres-platform

# ---- 阶段 2：本仓库服务 ----
# controller 首次启动执行初始化：库迁移 → 私有 CA 生成 → 服务端证书签发；
# 已初始化（迁移版本表与 CA 材料存在）则跳过生成直接加载。
log "阶段 2：启动 controller / worker"
docker compose up -d
wait_healthy controller 120

# 可信反代网段覆盖核对（容器视角）：controller 在容器内，同机反代经发布端口进来的
# 连接源地址是 Docker 网桥网关，不是 127.0.0.1。未覆盖时转发头被忽略（客户端 IP 与
# 协议取直连值），故只告警不阻断。
FRONTEND_GW="$(docker network inspect fornax-control-plane_frontend \
  --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || true)"
if [[ -n "$FRONTEND_GW" ]]; then
  python3 - "$FRONTEND_GW" "$(get_env FNX_TRUSTED_PROXIES)" <<'PY' || err "警告：FNX_TRUSTED_PROXIES 未覆盖容器网桥网关 ${FRONTEND_GW}（同机反代经发布端口访问时的来源地址）；请把它按 /32 或 /128 列入后 docker compose up -d controller，否则 X-Forwarded-* 一律被忽略"
import ipaddress, sys
gw = ipaddress.ip_address(sys.argv[1])
nets = [ipaddress.ip_network(x, strict=False) for x in sys.argv[2].replace(",", " ").split()]
sys.exit(0 if any(gw in n for n in nets) else 1)
PY
fi

# ---- 输出 ----
log "部署完成。"
PANEL_BIND="$(get_env FNX_PANEL_BIND)"; PANEL_BIND="${PANEL_BIND:-127.0.0.1}"
PANEL_PORT="$(get_env FNX_PANEL_PORT)"; PANEL_PORT="${PANEL_PORT:-8080}"
cat <<EOF

  外部访问地址：${PUBLIC_URL}
  本机面板端口：${PANEL_BIND}:${PANEL_PORT}（明文 HTTP，只给外部反代访问）
  外部 ZITADEL：${ISSUER}
  节点接入：enrollment=${CONTROLLER_HOST}:$(get_env FNX_ENROLLMENT_PORT)  管理=${CONTROLLER_HOST}:$(get_env FNX_MANAGEMENT_PORT)
  持久化：具名卷 platform-db（docker volume ls）

  后续步骤：
    1. 按 docs/deployment/control-plane.md 配置外部反代与 trusted proxies：
       TLS 在反代终止，反代到 ${PANEL_BIND}:${PANEL_PORT}（SPA 与 /api 同一上游）。
    2. 浏览器访问面板，经外部 ZITADEL 登录（首个用户）。
    3. 首任 platform_admin 自举：取登录身份的 ZITADEL subject（平台库 users.zitadel_subject
       或 ZITADEL 控制台），填 .env FNX_BOOTSTRAP_ADMIN_SUBJECTS 后 docker compose up -d controller，
       重新登录即自动授予；详见 docs/deployment/control-plane.md（含 SQL 兜底）。
    4. 登记节点取得配置包，在计算节点执行节点部署入口（docs/deployment/node.md）。
  重复部署：复跑本脚本沿用既有密钥与数据卷，不重复初始化。
EOF
