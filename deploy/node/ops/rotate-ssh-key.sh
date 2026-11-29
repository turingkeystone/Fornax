#!/usr/bin/env bash
# F22 节点 SSH Client Key 正常轮换（设计 docs/design-v0.16.md §10.2/§9.1）：
#   先向受管实例注入新公钥 → 切换 Warpgate 使用的私钥 → 连接核验 → 清理旧凭据。
# 规格见 docs/specs/F22-ops-recovery.md；runbook 见 docs/deployment/ops-recovery.md。
#
# 编排的既有能力（核查结论见 F22 规格 §5）：
#   - 实例注入/留档：宿主机运维通道 incus file push / config set（设计 §3.4
#     宿主机运维通道；平台无「对既有实例批量重注入」RPC，缺口说明见规格）。
#     运行中实例 authorized_keys 追加新公钥（旧公钥保留，切换窗口不断连）；
#     全部受管实例元数据 user.fornax.node_ssh_pubkey 更新为新公钥；停机实例另置
#     user.fornax.init_state=pending → 下次平台启动经 F12 补做初始化注入新公钥。
#   - Warpgate 私钥切换：v0.30.4 管理 API /ssh/own-keys（import → 设新默认 →
#     旧默认取消；源码 warpgate-admin/src/api/ssh_keys.rs 核对）。目标认证
#     key_id 空用默认集（F14 §2），切换默认即切换 Warpgate 使用的私钥。
#   - 公钥重新登记：替换 run/warpgate-keys/client-ed25519 后重启 gateway-agent，
#     F20 provisionSSHClientKey 读取新文件并经管理 mTLS 幂等登记 Controller
#     （node_ssh_material upsert）。文件与 Warpgate 库保持一致。
#   - 核验：宿主机直连 LXC（新私钥 + 实例 Host Key 严格核验）验证注入与密钥对；
#     Warpgate /ssh/check-host-key 验证后端路径与 Host Key 信任。端到端用户
#     登录（经 Warpgate）列入 runbook 人工验收。
#   - 清理：运行中实例 authorized_keys 收敛为仅新公钥；DELETE 旧 own-key；
#     销毁旧私钥副本（--keep-old 保留）。停机实例旧公钥行在下次启动补做初始化
#     时清除（旧私钥已毁，残留行不可用）。
#
# 失败回滚：核验失败（或切换后任一失败）自动恢复 Warpgate 旧默认 + 旧密钥
# 文件 + 重启 Agent + 已处理实例留档（user.fornax.node_ssh_pubkey/init_state
# 回到注入前原值，防补做初始化覆盖写新公钥致旧密钥断连）；运行中实例
# authorized_keys 保留旧+新公钥（旧密钥继续可用）。注入阶段失败中止并
# 回滚已处理实例留档（Warpgate 未切换）。
#
# 用法（root，节点 Compose 运行中，Controller 可达）：
#   rotate-ssh-key.sh [--keep-old] [--skip-warpgate-check]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$NODE_DIR"

log() { printf '\033[1;32m[rotate-ssh]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[rotate-ssh]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

KEEP_OLD=0
SKIP_WG_CHECK=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep-old) KEEP_OLD=1; shift;;
    --skip-warpgate-check) SKIP_WG_CHECK=1; shift;;
    *) die "未知参数：$1";;
  esac
done

# ---- 前置检查 ----
[[ "$(id -u)" -eq 0 ]] || die "须以 root 运行（incus 管理 Socket/目录属主）"
command -v docker >/dev/null 2>&1 || die "未找到 docker"
docker compose version >/dev/null 2>&1 || die "需要 Docker Compose v2"
command -v incus >/dev/null 2>&1 || die "未找到 incus CLI"
command -v ssh-keygen >/dev/null 2>&1 || die "未找到 ssh-keygen"
command -v ssh >/dev/null 2>&1 || die "未找到 ssh 客户端（连接核验）"
command -v curl >/dev/null 2>&1 || die "未找到 curl"
command -v python3 >/dev/null 2>&1 || die "未找到 python3"
[[ -f node.env ]] || die "缺少 node.env"
get_env() { sed -n "s/^$1=//p" node.env | head -n1; }
compose() { docker compose --env-file node.env "$@"; }
WG_TOKEN="$(get_env FNX_WARPGATE_ADMIN_TOKEN)"
[[ -n "$WG_TOKEN" ]] || die "node.env 缺少 FNX_WARPGATE_ADMIN_TOKEN"
KEY_FILE="run/warpgate-keys/client-ed25519"
[[ -f "$KEY_FILE" ]] || die "缺少节点 SSH Client 私钥文件（$KEY_FILE）"
incus info >/dev/null 2>&1 || die "Incus 守护进程不可达"

wait_healthy() {
  local svc="$1" tries="${2:-90}" cid status
  for ((i = 0; i < tries; i++)); do
    cid="$(compose ps -q "$svc" 2>/dev/null || true)"
    if [[ -n "$cid" ]]; then
      status="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo none)"
      [[ "$status" == "healthy" ]] && return 0
    fi
    sleep 3
  done
  return 1
}
wait_healthy warpgate 30 || die "warpgate 不健康（先恢复节点服务）"
wait_healthy gateway-agent 30 || die "gateway-agent 不健康（先恢复节点服务）"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
STAGING="$(mktemp -d "$NODE_DIR/run/.ops-ssh-rotation-XXXXXX")"
chmod 700 "$STAGING"
KEEP_STAGING=0
cleanup() { [[ "$KEEP_STAGING" == 1 ]] || rm -rf "$STAGING"; }
trap cleanup EXIT
# SWITCHED：Warpgate 新默认已生效（此后任一失败路径统一走回滚，复查应修-6）。
# IN_ROLLBACK：回滚进行中（API 传输失败仅告警不终止，保证文件恢复/重启必然执行，复查应修-7）。
SWITCHED=0
IN_ROLLBACK=0

# ---- Warpgate 管理 API（mgmt-net 内部；经 ssh-net 容器 IP + --resolve，同 deploy.sh）----
WG_CID="$(compose ps -q warpgate)"
WG_IP="$(docker inspect --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "$WG_CID" | tr ' ' '\n' | sed -n 's/.*ssh-net=//p' | head -n1)"
[[ -n "$WG_IP" ]] || die "无法取得 Warpgate ssh-net 容器 IP"
WG_STATUS=""
wg_api() { # wg_api METHOD PATH [BODY_FILE]；响应体到 stdout，状态码 WG_STATUS
  local method="$1" path="$2" body="${3:-}" out="$STAGING/wg-response.json"
  local args=(-sS --resolve "warpgate:8888:$WG_IP" --cacert run/warpgate-tls.crt
    -X "$method" "https://warpgate:8888/@warpgate/admin/api$path"
    -H "X-Warpgate-Token: $WG_TOKEN" -o "$out" -w '%{http_code}')
  if [[ -n "$body" ]]; then
    args+=(-H "Content-Type: application/json" --data-binary "@$body")
  fi
  if ! WG_STATUS="$(curl "${args[@]}")"; then
    WG_STATUS=""
    if [[ "$IN_ROLLBACK" == 1 ]]; then
      err "Warpgate API 请求失败（回滚中，继续文件恢复/重启）：$method $path"
      return 1
    fi
    if [[ "$SWITCHED" == 1 ]]; then
      err "Warpgate API 请求失败（新默认已生效，自动回滚）：$method $path"
      KEEP_STAGING=1
      rollback
      exit 1
    fi
    die "Warpgate API 请求失败：$method $path"
  fi
  cat "$out"
}

# ---- 阶段 0：生成新密钥对，读取旧公钥 ----
log "阶段 0：生成新 ed25519 密钥对"
ssh-keygen -t ed25519 -N "" -C "fornax-node-ssh-client" -f "$STAGING/client-ed25519" >/dev/null
chmod 600 "$STAGING/client-ed25519"
NEW_PUB="$(awk '{print $1" "$2}' "$STAGING/client-ed25519.pub")"
OLD_PUB="$(ssh-keygen -yf "$KEY_FILE" | awk '{print $1" "$2}')"
[[ -n "$NEW_PUB" && -n "$OLD_PUB" ]] || die "公钥导出失败"
OLD_FP="$(ssh-keygen -lf "$KEY_FILE" | awk '{print $2}')"
NEW_FP="$(ssh-keygen -lf "$STAGING/client-ed25519" | awk '{print $2}')"
log "旧 $OLD_FP → 新 $NEW_FP"

wg_api GET /ssh/own-keys > "$STAGING/own-keys.json"
[[ "$WG_STATUS" == 200 ]] || die "读取 Warpgate Client Key 列表失败（HTTP $WG_STATUS）"
OLD_ID="$(python3 -I -c 'import json,sys
for k in json.load(open(sys.argv[1])):
    if k["public_key"] == sys.argv[2]:
        print(k["id"]); break' "$STAGING/own-keys.json" "$OLD_PUB")"
[[ -n "$OLD_ID" ]] || die "Warpgate 默认 Client Key 与密钥文件公钥失配（先核对节点状态）"
OLD_LABEL="$(python3 -I -c 'import json,sys
for k in json.load(open(sys.argv[1])):
    if k["id"] == sys.argv[2]:
        print(k["label"]); break' "$STAGING/own-keys.json" "$OLD_ID")"

# ---- 阶段 1：枚举受管实例（user.fornax.account 留档 = 平台托管）----
log "阶段 1：枚举受管实例并注入新公钥（旧公钥保留）"
incus list --all-projects --format json > "$STAGING/instances.json"
python3 -I - "$STAGING/instances.json" > "$STAGING/managed.tsv" <<'PY'
import json, sys
for inst in json.load(open(sys.argv[1])):
    cfg = inst.get("config") or {}
    acct = cfg.get("user.fornax.account", "")
    parts = acct.split(":")
    if len(parts) != 3:
        continue
    addr = ""
    for nic in ((inst.get("state") or {}).get("network") or {}).values():
        for a in nic.get("addresses") or []:
            if a.get("family") == "inet" and a.get("scope") == "global":
                addr = a["address"]
                break
        if addr:
            break
    # 末两列：注入前留档原值（回滚恢复用，复查阻断-3/应修-5）。
    # 空字段以 "-" 占位：tab 属 IFS 空白，read 会折叠连续空字段致列错位。
    print("\t".join([inst.get("project", "default"), inst["name"], inst.get("status", ""),
                     parts[0], parts[1], parts[2], addr or "-",
                     cfg.get("user.fornax.node_ssh_pubkey", "") or "-",
                     cfg.get("user.fornax.init_state", "") or "-"]))
PY
MANAGED_COUNT="$(wc -l < "$STAGING/managed.tsv")"
log "受管实例：$MANAGED_COUNT"

inject_running() { # project name username uid gid
  local proj="$1" name="$2" user="$3" uid="$4" gid="$5"
  local ak="/home/$user/.ssh/authorized_keys"
  if incus file pull --project "$proj" "$name$ak" "$STAGING/ak-current" 2>/dev/null; then
    grep -qxF "$NEW_PUB" "$STAGING/ak-current" || printf '%s\n' "$NEW_PUB" >> "$STAGING/ak-current"
  else
    # 读取失败（漂移/缺失）：以留档旧公钥 + 新公钥收敛重建。
    printf '%s\n%s\n' "$OLD_PUB" "$NEW_PUB" > "$STAGING/ak-current"
  fi
  incus file push --project "$proj" --uid "$uid" --gid "$gid" --mode 0600 \
    "$STAGING/ak-current" "$name$ak" >/dev/null
}

restore_metadata() { # 尽力恢复已处理实例留档（公钥 + init_state 回到注入前原值）。
  local proj name orig
  if [[ -f "$STAGING/processed.tsv" ]]; then
    while IFS=$'\t' read -r proj name orig; do
      [[ -n "$name" && -n "$orig" ]] || continue
      incus config set --project "$proj" "$name" user.fornax.node_ssh_pubkey "$orig" \
        || err "实例 $proj/$name 留档公钥恢复失败（手动 incus config set user.fornax.node_ssh_pubkey 恢复原值）"
    done < "$STAGING/processed.tsv"
  fi
  if [[ -f "$STAGING/processed-pending.tsv" ]]; then
    while IFS=$'\t' read -r proj name orig; do
      [[ -n "$name" ]] || continue
      if [[ -n "$orig" ]]; then
        incus config set --project "$proj" "$name" user.fornax.init_state "$orig" \
          || err "实例 $proj/$name init_state 恢复失败（手动恢复为 $orig）"
      else
        incus config unset --project "$proj" "$name" user.fornax.init_state \
          || err "实例 $proj/$name init_state 清除失败（手动 incus config unset user.fornax.init_state）"
      fi
    done < "$STAGING/processed-pending.tsv"
  fi
}

while IFS=$'\t' read -r proj name status user uid gid addr opub oinit; do
  [[ -n "$name" ]] || continue
  [[ "$opub" == "-" ]] && opub=""
  [[ "$oinit" == "-" ]] && oinit=""
  if [[ "$status" == "Running" ]]; then
    inject_running "$proj" "$name" "$user" "$uid" "$gid" \
      || { restore_metadata; die "实例 $proj/$name 注入失败（Warpgate 未切换，旧密钥不受影响；已处理实例留档已回滚）"; }
  fi
  # 留档更新：重建/补做初始化用新公钥（F12 accountFromMeta）。
  # 先登记已处理清单（恢复原值幂等），失败路径据此回滚留档。
  printf '%s\t%s\t%s\n' "$proj" "$name" "$opub" >> "$STAGING/processed.tsv"
  incus config set --project "$proj" "$name" user.fornax.node_ssh_pubkey "$NEW_PUB" \
    || { restore_metadata; die "实例 $proj/$name 元数据更新失败（已处理实例留档已回滚）"; }
  if [[ "$status" != "Running" ]]; then
    # 停机实例：下次平台启动补做初始化注入新公钥（F12 §7.4 路径）。
    incus config set --project "$proj" "$name" user.fornax.init_state pending \
      || { restore_metadata; die "实例 $proj/$name init_state 置 pending 失败（已处理实例留档已回滚）"; }
    printf '%s\t%s\t%s\n' "$proj" "$name" "$oinit" >> "$STAGING/processed-pending.tsv"
  fi
done < "$STAGING/managed.tsv"
log "注入完成（运行中实例旧+新公钥并存；停机实例待启动补做初始化）"

# ---- 阶段 2：切换 Warpgate 默认 Client Key ----
log "阶段 2：Warpgate 导入新密钥并切换默认"
NEW_LABEL="client-ed25519-$TS"
python3 -I - "$STAGING/client-ed25519" "$NEW_LABEL" > "$STAGING/import.json" <<'PY'
import json, sys
print(json.dumps({"label": sys.argv[2], "secret_key": open(sys.argv[1], encoding="utf-8").read(),
                  "is_default": False}))
PY
wg_api POST /ssh/own-keys "$STAGING/import.json" > "$STAGING/import-resp.json"
case "$WG_STATUS" in
  201) NEW_ID="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$STAGING/import-resp.json")";;
  409) # 同材料已导入（重跑）：按公钥取既有 id。
    wg_api GET /ssh/own-keys > "$STAGING/own-keys.json"
    NEW_ID="$(python3 -I -c 'import json,sys
for k in json.load(open(sys.argv[1])):
    if k["public_key"] == sys.argv[2]:
        print(k["id"]); break' "$STAGING/own-keys.json" "$NEW_PUB")"
    [[ -n "$NEW_ID" ]] || die "409 但未按公钥找到既有密钥";;
  *) die "Warpgate 导入新密钥失败（HTTP $WG_STATUS）";;
esac
wg_put_default() { # id label is_default；失败返回非零（调用方决定致命/尽力）
  python3 -I -c 'import json,sys; print(json.dumps({"label": sys.argv[1], "is_default": sys.argv[2] == "true"}))' \
    "$2" "$3" > "$STAGING/put.json"
  wg_api PUT "/ssh/own-keys/$1" "$STAGING/put.json" >/dev/null
  [[ "$WG_STATUS" == 200 ]] || return 1
}

# ---- 回滚（切换后任一失败；尽力恢复旧密钥服务，API 故障不阻断文件恢复）----
rollback() {
  IN_ROLLBACK=1
  err "回滚：恢复 Warpgate 旧默认、旧密钥文件与实例留档"
  if [[ -n "${OLD_ID:-}" && -n "${NEW_ID:-}" ]]; then
    wg_put_default "$OLD_ID" "$OLD_LABEL" true || err "回滚旧默认失败（手动 PUT /ssh/own-keys/$OLD_ID is_default=true）"
    wg_put_default "$NEW_ID" "$NEW_LABEL" false || err "回滚新默认取消失败（手动 PUT /ssh/own-keys/$NEW_ID is_default=false）"
  fi
  restore_metadata
  if [[ -f "$STAGING/client-ed25519.old" ]]; then
    if install -m 0600 -o 1000 -g 1000 "$STAGING/client-ed25519.old" "$KEY_FILE.new" \
      && mv -f "$KEY_FILE.new" "$KEY_FILE"; then
      rm -f run/agent-state/ready
      compose restart gateway-agent >/dev/null || err "gateway-agent 重启失败（手动 docker compose restart gateway-agent）"
    else
      err "旧密钥文件恢复失败（手动 cp $STAGING/client-ed25519.old $KEY_FILE 并重启 gateway-agent）"
    fi
  fi
  err "实例留档已回滚；运行中实例 authorized_keys 保留旧+新公钥行，旧密钥继续可用"
  err "密钥材料保留在 $STAGING（人工处置）"
  err "人工核对清单：1) Warpgate /ssh/own-keys 旧密钥为默认；2) $KEY_FILE 为旧私钥；3) 实例 user.fornax.node_ssh_pubkey/init_state 为原值；4) gateway-agent 健康且 Controller 登记为旧公钥（Controller 暂不可达时恢复后复核）"
}

wg_put_default "$NEW_ID" "$NEW_LABEL" true || die "Warpgate 置新默认失败（未切换，旧密钥不受影响）"
SWITCHED=1
wg_put_default "$OLD_ID" "$OLD_LABEL" false || { KEEP_STAGING=1; rollback; exit 1; }
log "Warpgate 默认 Client Key 已切换（旧密钥保留待清理）"

# ---- 阶段 3：替换密钥文件 + 重启 Agent 重新登记公钥 ----
log "阶段 3：更新密钥文件并重启 gateway-agent（重新登记 Controller）"
cp "$KEY_FILE" "$STAGING/client-ed25519.old" || { KEEP_STAGING=1; rollback; exit 1; }
chmod 600 "$STAGING/client-ed25519.old" || { KEEP_STAGING=1; rollback; exit 1; }
install -m 0600 -o 1000 -g 1000 "$STAGING/client-ed25519" "$KEY_FILE.new" || { KEEP_STAGING=1; rollback; exit 1; }
mv -f "$KEY_FILE.new" "$KEY_FILE" || { KEEP_STAGING=1; rollback; exit 1; }
rm -f run/agent-state/ready || { KEEP_STAGING=1; rollback; exit 1; }
compose restart gateway-agent >/dev/null || { KEEP_STAGING=1; rollback; exit 1; }
if ! wait_healthy gateway-agent 120; then
  err "gateway-agent 重启后不就绪（Controller 不可达/登记失败？）"
  KEEP_STAGING=1
  rollback
  exit 1
fi
log "Agent 就绪（新公钥已登记 Controller）"

# ---- 阶段 4：连接核验 ----
log "阶段 4：连接核验（宿主机直连 LXC + Warpgate 后端路径）"
VERIFY_FAIL=0
if [[ "$SKIP_WG_CHECK" != 1 ]]; then
  wg_api GET /targets > "$STAGING/targets.json"
  if [[ "$WG_STATUS" != 200 ]]; then
    err "读取 Warpgate 目标失败（HTTP $WG_STATUS）：后端核验不可用，按核验失败回滚"
    VERIFY_FAIL=1
    SKIP_WG_CHECK=1
  fi
fi
while IFS=$'\t' read -r proj name status user uid gid addr _ _; do
  [[ -n "$name" && "$status" == "Running" ]] || continue
  if [[ -z "$addr" || "$addr" == "-" ]]; then
    err "实例 $proj/$name 无 IPv4 地址，跳过直连核验（启动刷新后复核）"
    continue
  fi
  # 实例 Host Key（可信本地读取）→ 严格 known_hosts。
  if ! incus file pull --project "$proj" "$name/etc/ssh/ssh_host_ed25519_key.pub" "$STAGING/hk.pub" 2>/dev/null; then
    incus file pull --project "$proj" "$name/etc/ssh/ssh_host_rsa_key.pub" "$STAGING/hk.pub" 2>/dev/null \
      || { err "实例 $proj/$name Host Key 读取失败"; VERIFY_FAIL=1; continue; }
  fi
  printf '%s %s\n' "$addr" "$(cat "$STAGING/hk.pub")" > "$STAGING/known_hosts"
  if ! ssh -i "$STAGING/client-ed25519" \
      -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$STAGING/known_hosts" \
      -o PasswordAuthentication=no -o ConnectTimeout=10 \
      "$user@$addr" true 2>"$STAGING/ssh-err.log"; then
    err "实例 $proj/$name 新密钥直连核验失败：$(tail -n1 "$STAGING/ssh-err.log")"
    VERIFY_FAIL=1
    continue
  fi
  if [[ "$SKIP_WG_CHECK" != 1 ]]; then
    TARGET_ID="$(python3 -I -c 'import json,sys
for t in json.load(open(sys.argv[1])):
    o = t.get("options") or {}
    if o.get("kind") == "Ssh" and o.get("host") == sys.argv[2] and int(o.get("port", 0)) == 22:
        print(t["id"]); break' "$STAGING/targets.json" "$addr")"
    if [[ -n "$TARGET_ID" ]]; then
      printf '{"target_id":"%s"}' "$TARGET_ID" > "$STAGING/check.json"
      wg_api POST /ssh/check-host-key "$STAGING/check.json" >/dev/null
      if [[ "$WG_STATUS" != 200 ]]; then
        err "实例 $proj/$name Warpgate 后端核验失败（HTTP $WG_STATUS）"
        VERIFY_FAIL=1
      fi
    fi
  fi
done < "$STAGING/managed.tsv"
if [[ "$VERIFY_FAIL" == 1 ]]; then
  KEEP_STAGING=1
  rollback
  die "核验失败已回滚（旧密钥恢复使用）；排查后重跑"
fi
log "核验通过"

# ---- 阶段 5：清理旧凭据 ----
log "阶段 5：清理旧凭据"
while IFS=$'\t' read -r proj name status user uid gid addr _ _; do
  [[ -n "$name" && "$status" == "Running" ]] || continue
  printf '%s\n' "$NEW_PUB" > "$STAGING/ak-new"
  incus file push --project "$proj" --uid "$uid" --gid "$gid" --mode 0600 \
    "$STAGING/ak-new" "$name/home/$user/.ssh/authorized_keys" >/dev/null \
    || err "实例 $proj/$name 旧公钥清理失败（残留旧+新；手动收敛）"
done < "$STAGING/managed.tsv"
wg_api DELETE "/ssh/own-keys/$OLD_ID" >/dev/null
case "$WG_STATUS" in
  204) log "Warpgate 旧 Client Key 已删除";;
  400) err "Warpgate 拒绝删除旧密钥（至少保留一把？手动核对 /ssh/own-keys）";;
  *) err "Warpgate 旧密钥删除失败（HTTP $WG_STATUS，手动 DELETE /ssh/own-keys/$OLD_ID）";;
esac
printf '%s\t%s\t%s\t%s\n' "$TS" "$(get_env FNX_NODE_ID)" "$OLD_FP" "$NEW_FP" >> run/ops-ssh-rotation.log
if [[ "$KEEP_OLD" == 1 ]]; then
  KEEP_STAGING=1
  log "旧私钥副本保留：$STAGING/client-ed25519.old（人工保管/销毁）"
else
  log "旧私钥副本随临时目录销毁（文件系统安全删除为尽力而为，敏感介质按 runbook 处置）"
fi

log "轮换完成：$OLD_FP → $NEW_FP"
cat <<'EOF'
  后续（runbook）：
    1. 经 Warpgate SSH 入口以获授权用户登录任一实例，端到端验收。
    2. 停机实例下次平台启动自动补做初始化注入新公钥（勿直接 incus start 绕过平台）。
    3. 面板核对实例 SSH 就绪；节点备份（ops/backup.sh）刷新基线。
EOF
