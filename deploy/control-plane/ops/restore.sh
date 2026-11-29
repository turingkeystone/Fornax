#!/usr/bin/env bash
# F22 中央运维恢复（设计 docs/design-v0.16.md §10.2：信任根、证书登记和数据库
# 恢复到同一基线，验证节点正常接入与恢复）。规格见 docs/specs/F22-ops-recovery.md；
# runbook 见 docs/deployment/ops-recovery.md。
#
# 破坏性操作：覆盖平台库现有数据。执行前两次交互确认；
# 恢复前核对主密钥指纹与备份基线一致（fail-closed）。
#
# 用法：
#   restore.sh <backup.tar.gz|backup.tar.gz.enc> [--encrypt-passphrase-file FILE]
# 外部 ZITADEL 不在本 Compose 内，其恢复由部署者按自身备份处置
# （docs/deployment/zitadel.md）；本脚本只恢复平台库与信任根基线。
#
# 恢复基线一致性：平台库 dump 单快照即含 CA 材料（密文）+ 证书登记 + 业务数据，
# pg_restore 后三者天然同基线；Controller 启动 Bootstrap 重载核验（F06）。
# 当前 .env 的 FNX_CREDENTIAL_MASTER_KEY 必须与备份 manifest 指纹一致，否则
# CA 私钥/JWT Key 无法解密（先恢复对应 .env 再执行本脚本）。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$CP_DIR"

log() { printf '\033[1;32m[ops-restore]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ops-restore]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

ARCHIVE=""
PASS_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --encrypt-passphrase-file) PASS_FILE="$2"; shift 2;;
    -*) die "未知参数：$1";;
    *) [[ -z "$ARCHIVE" ]] || die "只能指定一个备份归档"; ARCHIVE="$1"; shift;;
  esac
done
[[ -n "$ARCHIVE" && -f "$ARCHIVE" ]] || die "用法：restore.sh <backup.tar.gz|.enc> [--encrypt-passphrase-file FILE]"

command -v docker >/dev/null 2>&1 || die "未找到 docker"
docker compose version >/dev/null 2>&1 || die "需要 Docker Compose v2"
command -v python3 >/dev/null 2>&1 || die "未找到 python3"
[[ -f .env ]] || die "缺少 .env（须先恢复与备份同基线的 .env，含主密钥）"
get_env() { sed -n "s/^$1=//p" .env | head -n1; }
compose() { docker compose "$@"; }
[[ -n "$(compose ps --status running -q postgres-platform 2>/dev/null)" ]] || die "postgres-platform 未在运行"

STAGING="$(mktemp -d "/tmp/fornax-restore-XXXXXX")"
cleanup() { rm -rf "$STAGING"; }
trap cleanup EXIT

# ---- 解包 ----
case "$ARCHIVE" in
  *.enc)
    [[ -n "$PASS_FILE" && -s "$PASS_FILE" ]] || die "加密归档须 --encrypt-passphrase-file"
    command -v openssl >/dev/null 2>&1 || die "未找到 openssl"
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass file:"$PASS_FILE" \
      -in "$ARCHIVE" -out "$STAGING/backup.tar.gz" || die "归档解密失败（口令不符？）"
    tar -xzf "$STAGING/backup.tar.gz" -C "$STAGING"
    ;;
  *) tar -xzf "$ARCHIVE" -C "$STAGING";;
esac
[[ -f "$STAGING/manifest.json" && -f "$STAGING/platform.dump" ]] || die "归档内容不完整（缺 manifest/platform.dump）"
(cd "$STAGING" && sha256sum -c SHA256SUMS >/dev/null) || die "归档校验和不符（介质损坏？）"

# ---- 基线核对（主密钥指纹 fail-closed）----
read_manifest() { python3 -I -c 'import json,sys
v = json.load(open(sys.argv[1]))[sys.argv[2]]
print(v if isinstance(v, str) else json.dumps(v))' "$STAGING/manifest.json" "$1"; }
B_CA_SERIAL="$(read_manifest ca | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["serial_number"])')"
B_KEY_VER="$(read_manifest ca | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["encryption_key_version"])')"
B_MASTER_FP="$(read_manifest credential_master_key_fingerprint)"
B_CREATED="$(read_manifest created_at_utc)"

CUR_MASTER_FP="$(python3 -I - "$PWD/.env" <<'PY'
import base64, hashlib, sys
raw = ""
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith("FNX_CREDENTIAL_MASTER_KEY="):
        raw = line.rstrip("\n")[len("FNX_CREDENTIAL_MASTER_KEY="):]
        break
key = None
if len(raw) == 64:
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        pass
if key is None:
    try:
        cand = base64.b64decode(raw + "=" * (-len(raw) % 4))
        if len(cand) == 32:
            key = cand
    except Exception:
        pass
if key is None or len(key) != 32:
    sys.exit("当前 .env FNX_CREDENTIAL_MASTER_KEY 非法")
print(hashlib.sha256(key).hexdigest()[:16])
PY
)" || die "当前主密钥指纹计算失败"
[[ "$CUR_MASTER_FP" == "$B_MASTER_FP" ]] || die "主密钥指纹不符（当前 $CUR_MASTER_FP ≠ 备份 $B_MASTER_FP）：先恢复与备份同基线的 .env（主密钥与数据库分别保管），再执行恢复"

cat <<EOF

  即将恢复到备份基线：
    备份时间（UTC）：$B_CREATED
    CA serial：$B_CA_SERIAL（密钥版本 $B_KEY_VER）
    平台库：覆盖恢复（现有数据全部丢弃）
EOF

# ---- 破坏性操作二次确认 ----
[[ -t 0 ]] || die "须在交互终端执行（两次确认）"
printf '第一次确认：输入 RESTORE 继续：'; read -r ans1
[[ "$ans1" == "RESTORE" ]] || die "已取消"
printf '第二次确认：输入 yes 执行覆盖恢复：'; read -r ans2
[[ "$ans2" == "yes" ]] || die "已取消"

# ---- 停写入方（复查应修-2：stop 失败立即中止，不得在写入方仍运行时覆盖恢复）----
log "停止 controller/worker"
compose stop controller worker >/dev/null 2>&1 || die "停止 controller/worker 失败：中止恢复（写入方可能仍在运行），排查后重跑"
compose exec -T postgres-platform psql -U fornax -d fornax -At \
  -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname='fornax' AND pid <> pg_backend_pid()" >/dev/null

# ---- 覆盖恢复（失败即停，服务保持停止，按 runbook 处置）----
restore_failed() {
  err "恢复失败：服务保持停止。请检查上方错误；必要时重跑 restore.sh 或按 runbook 回退到备份前状态。"
  exit 1
}
log "恢复平台库（pg_restore --clean --if-exists）"
compose exec -T postgres-platform pg_restore -U fornax -d fornax \
  --clean --if-exists --no-owner --no-privileges --exit-on-error \
  < "$STAGING/platform.dump" || restore_failed

# ---- 基线一致性核验（CA 材料 PEM 与 active CA 登记全等 + 密钥版本）----
log "核验恢复基线（CA 材料 ↔ 证书登记 ↔ 密钥版本）"
# 复查阻断-2：psql -c 走简单查询直送路径，不做变量插值（:'keyver' 会原样
# 送服务器致语法错误）；改经 stdin 喂入（主循环词法路径才做插值）。
BASELINE_OK="$(printf '%s' "SELECT (m.certificate_pem = c.pem) AND (m.encryption_key_version = :'keyver') FROM ca_material m JOIN certificates c ON c.kind='ca' AND c.status='active' WHERE m.id ORDER BY c.issued_at DESC, c.id LIMIT 1" \
  | compose exec -T postgres-platform psql -U fornax -d fornax -At -v keyver="$B_KEY_VER")"
[[ "$BASELINE_OK" == "t" ]] || restore_failed
log "基线一致：CA 材料与登记全等，密钥版本 $B_KEY_VER"

# ---- 启动并核验 ----
compose up -d >/dev/null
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
wait_healthy controller 120 || die "controller 启动失败：查看日志（CA 恢复错误 ErrRecoveryRequired → 核对主密钥/基线）"

log "恢复完成。节点接入核验（runbook 演练清单）："
cat <<'EOF'
  1. 面板节点页：各节点 connection_status=online、组件健康（节点自动重连，
     退避 1-60s；证书与登记同基线恢复，mTLS 直接可用）。
  2. 离线/凭据受损节点：按 F07 恢复流程（JWT 自动恢复或管理员批准）。
  3. 抽查实例 SSH 就绪与 Warpgate 登录（节点侧状态不受中央恢复影响）。
  4. 审计/任务：恢复点之后的任务与回执丢失属 RPO 语义，核对 pending 任务。
EOF
