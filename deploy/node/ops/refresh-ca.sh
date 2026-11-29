#!/usr/bin/env bash
# F22 节点 CA 信任根更新与重新注册（设计 §3.1/§3.2/§10.2，CA 轮换的节点侧步骤）。
# runbook 见 docs/deployment/ca-rotation.md；规格见 docs/specs/F22-ops-recovery.md。
#
# 行为：
#   1. 安装新 CA 公共证书到 run/certs/ca.crt，并同步 node.env FNX_CA_CERT 指向
#      的源文件（deploy.sh 复跑不覆盖回旧 CA）。
#   2. --bundle：新 CA 在前 + 既有 CA 在后拼接为 PEM bundle（过渡期信任双 CA；
#      Agent 信任池 AppendCertsFromPEM 支持多证书，cmd/gateway-agent 自检只核验
#      第一块须为 CA——新 CA 置首）。仅解决「节点核验 Controller 服务端」的
#      过渡信任；Controller 侧单 CA 核验客户端证书，旧客户端证书仍须重新注册。
#   3. --re-enroll：删除 run/agent-state/client.crt 与 client.key → 重启
#      gateway-agent → 引导走注册路径（F07：凭据文件缺失 → register；注册 JWT
#      由 node.env 节点 JWT Key 自签，jti 一次性消费，无需管理员批准；旧证书
#      已由中央轮换工具撤销）。等待就绪（含 SSH 公钥幂等重新登记）。
#
# 用法（root）：refresh-ca.sh <new-ca.crt> [--bundle] [--re-enroll]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$NODE_DIR"

log() { printf '\033[1;32m[refresh-ca]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[refresh-ca]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

NEW_CA=""
BUNDLE=0
REENROLL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle) BUNDLE=1; shift;;
    --re-enroll) REENROLL=1; shift;;
    -*) die "未知参数：$1";;
    *) [[ -z "$NEW_CA" ]] || die "只能指定一个新 CA 文件"; NEW_CA="$1"; shift;;
  esac
done
[[ -n "$NEW_CA" && -f "$NEW_CA" ]] || die "用法：refresh-ca.sh <new-ca.crt> [--bundle] [--re-enroll]"
[[ "$(id -u)" -eq 0 ]] || die "须以 root 运行"
command -v openssl >/dev/null 2>&1 || die "未找到 openssl"
[[ -f node.env ]] || die "缺少 node.env"
[[ -d run/certs ]] || die "缺少 run/certs（节点未部署？）"
get_env() { sed -n "s/^$1=//p" node.env | head -n1; }
compose() { docker compose --env-file node.env "$@"; }

openssl x509 -in "$NEW_CA" -noout >/dev/null 2>&1 || die "新 CA 文件不是合法证书 PEM"
openssl x509 -in "$NEW_CA" -noout -text | grep -q "CA:TRUE" || die "新 CA 证书缺少 CA 基本约束"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
TMP="$(mktemp run/certs/.ca-XXXXXX)"
if [[ "$BUNDLE" == 1 && -f run/certs/ca.crt ]]; then
  cat "$NEW_CA" run/certs/ca.crt > "$TMP"
  log "过渡期 bundle：新 CA + 既有 CA（收敛后复跑不带 --bundle）"
else
  cat "$NEW_CA" > "$TMP"
fi
if [[ -f run/certs/ca.crt ]]; then
  cp run/certs/ca.crt "run/certs/ca.crt.pre-$TS"
fi
install -m 0644 -o 1000 -g 1000 "$TMP" run/certs/ca.crt
rm -f "$TMP"

# 同步配置包源文件（deploy.sh 复跑从 FNX_CA_CERT 复制，避免覆盖回旧 CA）。
# 复查应修-8：同步实际生效内容（bundle 时同步 bundle）——只同步新 CA 会在
# 过渡期被 deploy.sh 复跑收敛为仅新 CA，击穿双 CA 过渡信任；收敛阶段自然
# 同步仅新 CA。
CA_SRC="$(get_env FNX_CA_CERT)"
if [[ -n "$CA_SRC" && -f "$CA_SRC" ]]; then
  cp "$CA_SRC" "$CA_SRC.pre-$TS"
  install -m 0644 run/certs/ca.crt "$CA_SRC"
  log "已同步 FNX_CA_CERT 源文件（旧文件备份 $CA_SRC.pre-$TS）"
else
  err "警告：FNX_CA_CERT 源文件不存在（$CA_SRC），deploy.sh 复跑会失败，请手动更新配置包"
fi

if [[ "$REENROLL" != 1 ]]; then
  log "CA 文件已更新。注意：Agent 启动时加载 CA 信任池，须重启生效；"
  err "旧客户端证书由旧 CA 签发，Controller 轮换后不再信任——请执行 --re-enroll 重新注册。"
  exit 0
fi

log "删除旧客户端凭据，重启 Agent 走注册路径（JWT Key 自签，无需批准）"
rm -f run/agent-state/client.crt run/agent-state/client.key run/agent-state/ready
compose restart gateway-agent >/dev/null
for ((i = 0; i < 120; i++)); do
  cid="$(compose ps -q gateway-agent 2>/dev/null || true)"
  if [[ -n "$cid" && "$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null)" == "healthy" ]]; then
    log "节点重新注册完成（新 CA 下客户端证书已签发，SSH 公钥已重新登记）"
    exit 0
  fi
  sleep 3
done
compose logs --tail 30 gateway-agent >&2 || true
die "Agent 未在预期时间内就绪（核对 Controller 可达/节点 enabled/JWT Key active/CA 匹配）"
