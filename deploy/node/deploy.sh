#!/usr/bin/env bash
# 节点部署入口（设计 docs/design-v0.16.md §10.5）。
# 规格见 docs/specs/F20-node-deploy.md；手册见 docs/deployment/node.md。
# 一般部署使用发布部署包与已发布镜像，不需要仓库源码，也不执行 make。
#
# 一条命令完成：Incus 探测/安装与初始化 + Gateway 启动 + 节点接入。
# 流程：前置检查 → 读 node.env（缺则从 example 生成并提示填写配置包）→
# 生成管理 Token/Warpgate TLS/准备 run/ 目录 → init-incus.sh（探测/安装 Incus +
# incus.yaml 初始化）→ 分阶段起 Compose
# （Agent 先置备 SSH Client Key → Warpgate/Executor/Adapter）→ 关闭 Warpgate
# 浏览器客户端/录制 → 输出节点接入与 SSH 入口。
# ZFS 池由部署者创建（docs/deployment/zfs.md），Docker 由部署者安装。
#
# 复跑幂等：node.env 既有 Token 沿用；TLS 证书既有沿用；init-incus 核验不覆盖；
# Warpgate 导入既有 Client Key（不重新生成）；run/ 持久化数据保留。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

log() { printf '\033[1;32m[deploy-node]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[deploy-node]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

ENV_FILE="node.env"
get_env() { sed -n "s/^$1=//p" "$ENV_FILE" | head -n1; }
set_env() { # set_env KEY VALUE（替换或追加）
  local k="$1" v="$2"
  if grep -q "^$k=" "$ENV_FILE"; then
    sed -i "s|^$k=.*|$k=$v|" "$ENV_FILE"
  else
    printf '%s=%s\n' "$k" "$v" >> "$ENV_FILE"
  fi
}

# ---- 前置检查 ----
[[ "$(id -u)" -eq 0 ]] || die "须以 root 运行（Incus 初始化/目录属主）"
command -v docker >/dev/null 2>&1 || die "未找到 docker"
docker compose version >/dev/null 2>&1 || die "需要 Docker Compose v2（docker compose）"
command -v openssl >/dev/null 2>&1 || die "未找到 openssl（生成管理 Token/TLS）"
command -v curl >/dev/null 2>&1 || die "未找到 curl（Warpgate 参数配置）"
log "docker compose $(docker compose version --short 2>/dev/null || echo v2)"

# ---- node.env ----
if [[ ! -f "$ENV_FILE" ]]; then
  cp node.env.example "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  die "已生成 node.env（0600）。请填入控制面配置包（FNX_NODE_ID/FNX_CONTROLLER_ADDR/FNX_ENROLLMENT_ADDR/FNX_JWT_KEY_B64/FNX_CA_CERT）与节点网段/存储后复跑。"
fi
chmod 600 "$ENV_FILE"

for k in FNX_NODE_ID FNX_CONTROLLER_ADDR FNX_ENROLLMENT_ADDR FNX_JWT_KEY_B64 FNX_CA_CERT FNX_BRIDGE_IPV4 FNX_ZFS_SOURCE; do
  v="$(get_env "$k")"; [[ -n "$v" ]] || die "缺少配置 $k"
done
case "$(get_env FNX_NODE_ID)" in
  00000000-0000-0000-0000-000000000000) die "FNX_NODE_ID 仍为示例值，请填控制面登记返回的 node_id";;
esac
[[ "$(get_env FNX_JWT_KEY_B64)" != "REPLACE_WITH_NODE_JWT_KEY_B64" ]] || die "FNX_JWT_KEY_B64 仍为占位，请填配置包 jwt_key_b64"
CA_SRC="$(get_env FNX_CA_CERT)"
[[ -f "$CA_SRC" ]] || die "CA 证书文件不存在：FNX_CA_CERT=$CA_SRC"

# 管理 Token（缺则随机生成；注入 Warpgate 与 Adapter）。
if [[ -z "$(get_env FNX_WARPGATE_ADMIN_TOKEN)" ]]; then
  set_env FNX_WARPGATE_ADMIN_TOKEN "$(openssl rand -hex 32)"
  log "已生成 Warpgate 管理 Token（写入 node.env）"
fi
WG_TOKEN="$(get_env FNX_WARPGATE_ADMIN_TOKEN)"

# ---- run/ 持久化目录（属主 1000:1000，状态目录 0700）----
mkdir -p run/certs run/warpgate-keys run/executor-sock run/adapter-sock
for d in agent-state executor-state adapter-state warpgate-data; do
  mkdir -p "run/$d"
  chown 1000:1000 "run/$d"
  chmod 700 "run/$d"
done
chown 1000:1000 run/warpgate-keys run/executor-sock run/adapter-sock run/certs
chmod 700 run/warpgate-keys

# CA 证书（配置包）→ run/certs/ca.crt（Agent 核验 Controller 服务端身份）。
cp "$CA_SRC" run/certs/ca.crt
chown 1000:1000 run/certs/ca.crt
chmod 644 run/certs/ca.crt

# Warpgate 配置模板 → run/warpgate.yaml。
cp warpgate.yaml run/warpgate.yaml
chown 1000:1000 run/warpgate.yaml

# Warpgate 管理 TLS 自签证书（SAN=warpgate；Adapter 经 SSL_CERT_FILE 信任）。
# 既有沿用（复跑不重新生成，避免 Adapter 信任失配）。
if [[ ! -f run/warpgate-tls.crt || ! -f run/warpgate-tls.key ]]; then
  log "生成 Warpgate 管理 TLS 自签证书（SAN=warpgate）"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout run/warpgate-tls.key -out run/warpgate-tls.crt \
    -subj "/CN=warpgate" \
    -addext "subjectAltName=DNS:warpgate,DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
fi
chown 1000:1000 run/warpgate-tls.crt run/warpgate-tls.key
chmod 644 run/warpgate-tls.crt
chmod 600 run/warpgate-tls.key

compose() { docker compose --env-file "$ENV_FILE" "$@"; }

# ---- Incus Socket 属组探测（Executor group_add 访问管理 Socket）----
INCUS_SOCKET="$(get_env FNX_INCUS_SOCKET)"; INCUS_SOCKET="${INCUS_SOCKET:-/var/lib/incus/unix.socket}"
if [[ -S "$INCUS_SOCKET" ]]; then
  SOCK_GID="$(stat -c '%g' "$INCUS_SOCKET")"
  set_env FNX_INCUS_SOCKET_GID "$SOCK_GID"
  log "Incus Socket 属组 gid=$SOCK_GID（Executor group_add）"
else
  err "提示：Incus Socket $INCUS_SOCKET 尚不存在（init-incus 后由 incus.service 创建）；沿用 FNX_INCUS_SOCKET_GID=$(get_env FNX_INCUS_SOCKET_GID)"
fi

# ---- Incus 初始化（幂等核验）----
log "阶段 1：Incus 初始化/核验"
bash init-incus.sh "$ENV_FILE"

# ---- 分阶段启动 Compose ----
wait_healthy() {
  local svc="$1" tries="${2:-90}" cid status
  for ((i = 0; i < tries; i++)); do
    cid="$(compose ps -q "$svc" 2>/dev/null || true)"
    if [[ -n "$cid" ]]; then
      status="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo none)"
      [[ "$status" == "healthy" ]] && { log "$svc 健康"; return 0; }
    fi
    sleep 3
  done
  err "$svc 未在预期时间内健康"; compose logs --tail 30 "$svc" >&2 || true
  return 1
}

log "阶段 2：启动 Gateway Agent（引导凭据 + 置备节点 SSH Client Key + 登记公钥）"
compose up -d gateway-agent
wait_healthy gateway-agent 120

log "阶段 3：启动 Warpgate / Incus Executor / SSH Policy Adapter"
compose up -d
wait_healthy warpgate 120
wait_healthy incus-executor
wait_healthy ssh-policy-adapter

# ---- 关闭 Warpgate 浏览器客户端/录制（数据库参数，v0.30.4 parameters.rs）----
# 管理 API 仅 mgmt-net（内部）；经 Warpgate ssh-net 容器 IP 访问（0.0.0.0:8888
# 全接口监听），--resolve 使证书 SAN=warpgate 核验通过。
log "阶段 4：关闭 Warpgate 浏览器客户端与会话录制"
WG_CID="$(compose ps -q warpgate)"
WG_IP="$(docker inspect --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "$WG_CID" | tr ' ' '\n' | sed -n 's/.*ssh-net=//p' | head -n1)"
[[ -n "$WG_IP" ]] || die "无法取得 Warpgate ssh-net 容器 IP"
curl -sf --resolve "warpgate:8888:$WG_IP" --cacert run/warpgate-tls.crt \
  -X PUT "https://warpgate:8888/@warpgate/admin/api/parameters" \
  -H "X-Warpgate-Token: $WG_TOKEN" -H "Content-Type: application/json" \
  -d '{"web_clients_enabled":false,"recordings_enable":false,"ssh_host_key_verification":"auto_reject"}' \
  >/dev/null || die "Warpgate 参数配置失败（浏览器客户端/录制关闭）"
log "Warpgate 浏览器客户端/录制已关闭，Host Key 验证 auto_reject"

# ---- 输出 ----
SSH_BIND="$(get_env FNX_WARPGATE_SSH_BIND)"; SSH_BIND="${SSH_BIND:-0.0.0.0}"
SSH_PORT="$(get_env FNX_WARPGATE_SSH_PORT)"; SSH_PORT="${SSH_PORT:-2222}"
log "部署完成。"
cat <<EOF

  节点标识：$(get_env FNX_NODE_ID)
  Controller 管理入口：$(get_env FNX_CONTROLLER_ADDR)
  Warpgate SSH 入口：${SSH_BIND}:${SSH_PORT}（用户标准 SSH 客户端连接此处）

  后续步骤：
    1. 控制面登记节点 Warpgate SSH 入口（管理员）：
       PUT /api/nodes/$(get_env FNX_NODE_ID)/ssh-endpoint  {"host":"<节点公网地址>","port":${SSH_PORT}}
    2. 面板确认节点在线（connection_status=online、组件健康）。
    3. 创建卷/实例并授予 SSH 权限，经 Warpgate SSH 登录获授权 LXC 验收。
  重复部署：复跑本脚本核验既有配置，保留节点身份与数据。
EOF