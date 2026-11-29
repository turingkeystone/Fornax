#!/usr/bin/env bash
# F22 中央运维备份（设计 docs/design-v0.16.md §10.2）。
# 规格见 docs/specs/F22-ops-recovery.md；runbook 见 docs/deployment/ops-recovery.md。
#
# 备份对象：
#   - 平台库（postgres-platform，含 ca_material/certificates/node_jwt_keys/
#     jwt_consumptions 与全部业务数据）——pg_dump 单一一致性快照；
#   - CA 公共证书 PEM 与证书登记导出（便利副本，权威数据在平台库 dump 内）；
#   - manifest（基线标识：CA serial/指纹、主密钥版本、主密钥指纹、镜像 tag）。
# 外部 ZITADEL 不在本 Compose 内，其数据库与 masterkey 备份由部署者负责
# （docs/deployment/zitadel.md）；本归档只覆盖平台自身数据。
#
# 一致性快照：CA 证书及私钥（密文）、证书登记、JWT Key 密文全部在平台库内，
# 一次 pg_dump 即同一一致性快照（信任根+登记+数据库同基线）。
# 凭据加密主密钥（FNX_CREDENTIAL_MASTER_KEY）与数据库分别
# 保管，**绝不写入本备份归档**：manifest 仅记录其 SHA-256 指纹前 16 hex 供
# 恢复时核对；主密钥与 .env/secrets 须另行备份到加密离线介质（runbook 要求）。
#
# 用法：
#   backup.sh [--out DIR] [--label NAME] [--quiesce] [--encrypt-passphrase-file FILE]
#     --quiesce                 dump 期间停 controller/worker（静默基线，结束自动恢复）
#     --encrypt-passphrase-file 用 openssl AES-256-CBC（PBKDF2）加密归档；
#                               口令文件自行保管，不入仓库
# 缺省输出 ./backups/（已 gitignore）。归档含业务数据与凭据密文，按敏感介质管理。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$CP_DIR"

log() { printf '\033[1;32m[ops-backup]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ops-backup]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

OUT_DIR="$CP_DIR/backups"
LABEL=""
QUIESCE=0
PASS_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2;;
    --label) LABEL="$2"; shift 2;;
    --quiesce) QUIESCE=1; shift;;
    --encrypt-passphrase-file) PASS_FILE="$2"; shift 2;;
    *) die "未知参数：$1";;
  esac
done

# ---- 前置检查 ----
command -v docker >/dev/null 2>&1 || die "未找到 docker"
docker compose version >/dev/null 2>&1 || die "需要 Docker Compose v2"
command -v python3 >/dev/null 2>&1 || die "未找到 python3（manifest/指纹计算）"
[[ -f .env ]] || die "缺少 .env（先执行 deploy.sh）"
if [[ -n "$PASS_FILE" ]]; then
  command -v openssl >/dev/null 2>&1 || die "未找到 openssl（归档加密）"
  [[ -s "$PASS_FILE" ]] || die "口令文件不存在或为空：$PASS_FILE"
fi
get_env() { sed -n "s/^$1=//p" .env | head -n1; }
compose() { docker compose "$@"; }
[[ -n "$(compose ps --status running -q postgres-platform 2>/dev/null)" ]] || die "postgres-platform 未在运行"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="fornax-control-plane-backup-$TS${LABEL:+-$LABEL}"
mkdir -p "$OUT_DIR"; chmod 700 "$OUT_DIR"
STAGING="$(mktemp -d "$OUT_DIR/.staging-XXXXXX")"
QUIESCED=0
cleanup() {
  rm -rf "$STAGING"
  if [[ "$QUIESCED" == 1 ]]; then
    log "恢复 controller/worker 运行"
    compose start controller worker >/dev/null 2>&1 || err "controller/worker 恢复失败，请手动 docker compose start controller worker"
  fi
}
trap cleanup EXIT

# ---- 可选静默（停写入方，取完全静默基线）----
if [[ "$QUIESCE" == 1 ]]; then
  log "静默：停止 controller/worker"
  compose stop controller worker >/dev/null
  QUIESCED=1
fi

# ---- 数据库 dump（平台库：信任根+登记+业务数据同一快照）----
log "导出平台库（pg_dump -Fc，含 CA 材料/证书登记/JWT Key 密文）"
compose exec -T postgres-platform pg_dump -U fornax -d fornax -Fc > "$STAGING/platform.dump"
[[ -s "$STAGING/platform.dump" ]] || die "平台库 dump 为空"

# ---- CA 公共证书与证书登记导出（便利副本；权威数据在平台库 dump）----
log "导出 CA 公共证书与证书登记"
compose exec -T postgres-platform psql -U fornax -d fornax -At \
  -c "SELECT certificate_pem FROM ca_material WHERE id" > "$STAGING/ca-cert.pem"
grep -q "BEGIN CERTIFICATE" "$STAGING/ca-cert.pem" || die "CA 公共证书导出失败（ca_material 无材料？）"
compose exec -T postgres-platform psql -U fornax -d fornax \
  -c "\copy (SELECT id, kind, serial_number, fingerprint_sha256, subject, node_id, not_before, not_after, status, revocation_reason, revoked_at, issued_at FROM certificates ORDER BY issued_at, id) TO STDOUT WITH CSV HEADER" \
  > "$STAGING/certificates.csv"

# ---- 基线标识与主密钥指纹（只记录指纹，绝不记录/回显密钥取值）----
CA_SERIAL="$(compose exec -T postgres-platform psql -U fornax -d fornax -At \
  -c "SELECT serial_number FROM certificates WHERE kind='ca' AND status='active' ORDER BY issued_at DESC, id LIMIT 1")"
CA_FP="$(compose exec -T postgres-platform psql -U fornax -d fornax -At \
  -c "SELECT fingerprint_sha256 FROM certificates WHERE kind='ca' AND status='active' ORDER BY issued_at DESC, id LIMIT 1")"
KEY_VER="$(compose exec -T postgres-platform psql -U fornax -d fornax -At \
  -c "SELECT encryption_key_version FROM ca_material WHERE id")"
[[ -n "$CA_SERIAL" && -n "$KEY_VER" ]] || die "CA 登记/密钥版本读取失败"

MASTER_FP="$(python3 -I - "$PWD/.env" <<'PY'
import base64, hashlib, sys
def getenv(path, key):
    for line in open(path, encoding="utf-8"):
        if line.startswith(key + "="):
            return line.rstrip("\n")[len(key) + 1:]
    return ""
raw = getenv(sys.argv[1], "FNX_CREDENTIAL_MASTER_KEY")
key = None
if len(raw) == 64:
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        pass
if key is None:
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            cand = dec(raw + "=" * (-len(raw) % 4))
            if len(cand) == 32:
                key = cand
                break
        except Exception:
            pass
if key is None or len(key) != 32:
    sys.exit("FNX_CREDENTIAL_MASTER_KEY 非法（须 32 字节 base64/hex）")
print(hashlib.sha256(key).hexdigest()[:16])
PY
)" || die "主密钥指纹计算失败（取值不回显）"

IMAGE_TAG="$(get_env IMAGE_TAG)"
python3 -I - "$STAGING/manifest.json" "$TS" "$LABEL" "$IMAGE_TAG" "$CA_SERIAL" "$CA_FP" "$KEY_VER" "$MASTER_FP" "$QUIESCE" <<'PY'
import json, sys
path, ts, label, tag, serial, fp, ver, mkfp, quiesce = sys.argv[1:10]
json.dump({
    "schema": 1, "kind": "fornax-control-plane", "created_at_utc": ts, "label": label,
    "image_tag": tag,
    "ca": {"serial_number": serial, "fingerprint_sha256": fp, "encryption_key_version": ver},
    "credential_master_key_fingerprint": mkfp,
    "quiesced": quiesce == "1",
    "consistency": "平台库单快照覆盖信任根+证书登记+数据库（同事务点）；外部 ZITADEL 备份由部署者负责",
    "master_key_included": False,
}, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY

# ---- 校验和 + 归档 ----
(cd "$STAGING" && sha256sum platform.dump ca-cert.pem certificates.csv manifest.json > SHA256SUMS)
ARCHIVE="$OUT_DIR/$NAME.tar.gz"
tar -czf "$ARCHIVE" -C "$STAGING" .
chmod 600 "$ARCHIVE"
if [[ -n "$PASS_FILE" ]]; then
  log "加密归档（AES-256-CBC，PBKDF2 600000 次）"
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass file:"$PASS_FILE" \
    -in "$ARCHIVE" -out "$ARCHIVE.enc"
  rm -f "$ARCHIVE"
  ARCHIVE="$ARCHIVE.enc"
  chmod 600 "$ARCHIVE"
fi

log "备份完成：$ARCHIVE"
cat <<EOF

  基线：CA serial $CA_SERIAL（密钥版本 $KEY_VER）
  主密钥指纹：$MASTER_FP（恢复时 .env 主密钥须与之一致）

  重要（runbook 强制要求）：
    1. 本归档**不含**凭据加密主密钥。须将 .env 与 secrets/ 另行备份到加密
       离线介质（与数据库分别保管，设计 §3.1）。外部 ZITADEL 的数据库与
       masterkey 备份由部署者负责（docs/deployment/zitadel.md）。
    2. 归档含业务数据与凭据密文，备份介质须加密并限制访问；未用
       --encrypt-passphrase-file 时请自行对归档加密后再转存。
    3. 恢复用 ops/restore.sh（同一基线：DB + CA + 登记），恢复后核验节点接入。
EOF
