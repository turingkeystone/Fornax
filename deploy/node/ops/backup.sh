#!/usr/bin/env bash
# F22 节点持久化状态备份（设计 docs/design-v0.16.md §10.2/§4.2/§9.1）。
# 规格见 docs/specs/F22-ops-recovery.md；runbook 见 docs/deployment/ops-recovery.md。
#
# 备份对象（run/ 绑定目录 + node.env）：
#   - Warpgate SQLite（run/warpgate-data/db/db.sqlite3，含 Host Key/Client Key/
#     本地授权/known-hosts；WAL 模式）——python3 sqlite3 在线备份 API 取一致性
#     快照（等价 WAL checkpoint 后复制，无需停服）；
#   - 节点 SSH Client 私钥与 Host Key 文件（run/warpgate-keys/）；
#   - Agent/Executor/Adapter SQLite（agent.db/executor.db/adapter.db，WAL）——
#     同一在线备份 API；
#   - 加密材料与凭据配置：node.env（节点 JWT Key、Warpgate 管理 Token）、
#     run/certs/ca.crt、Warpgate 管理 TLS 私钥、warpgate.yaml。
#     若部署设置了 WARPGATE_ENCRYPTION_KEY（Warpgate 静态加密，v0.30.4
#     encryption.rs），该密钥是库内密文的解密前提，须与 node.env 同级另行
#     备份到加密介质（本脚本从 node.env 读取其指纹记录，不复制取值）。
#
# 归档含私钥与凭据，**默认要求加密**（--encrypt-passphrase-file）；
# 仅演练隔离环境可 --allow-plaintext（显式降级，输出警告）。
#
# 用法（root）：
#   backup.sh [--out DIR] [--label NAME] (--encrypt-passphrase-file FILE | --allow-plaintext)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$NODE_DIR"

log() { printf '\033[1;32m[ops-node-backup]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[ops-node-backup]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

OUT_DIR="$NODE_DIR/backups"
LABEL=""
PASS_FILE=""
ALLOW_PLAINTEXT=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2;;
    --label) LABEL="$2"; shift 2;;
    --encrypt-passphrase-file) PASS_FILE="$2"; shift 2;;
    --allow-plaintext) ALLOW_PLAINTEXT=1; shift;;
    *) die "未知参数：$1";;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "须以 root 运行（run/ 状态目录 0700/属主 1000）"
command -v python3 >/dev/null 2>&1 || die "未找到 python3（SQLite 一致性快照）"
command -v tar >/dev/null 2>&1 || die "未找到 tar"
[[ -f node.env ]] || die "缺少 node.env"
[[ -d run ]] || die "缺少 run/（节点未部署？）"
if [[ -n "$PASS_FILE" ]]; then
  command -v openssl >/dev/null 2>&1 || die "未找到 openssl（归档加密）"
  [[ -s "$PASS_FILE" ]] || die "口令文件不存在或为空：$PASS_FILE"
elif [[ "$ALLOW_PLAINTEXT" != 1 ]]; then
  die "归档含私钥/凭据：须 --encrypt-passphrase-file FILE（或显式 --allow-plaintext 降级）"
fi
get_env() { sed -n "s/^$1=//p" node.env | head -n1; }

TS="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="fornax-node-backup-$(get_env FNX_NODE_ID)-$TS${LABEL:+-$LABEL}"
mkdir -p "$OUT_DIR"; chmod 700 "$OUT_DIR"
STAGING="$(mktemp -d "$OUT_DIR/.staging-XXXXXX")"
# 复查应修-9：加密失败不得残留明文归档（含私钥/JWT Key/管理 Token）。
PLAINTEXT_ARCHIVE=""
cleanup() {
  rm -rf "$STAGING"
  if [[ -n "$PLAINTEXT_ARCHIVE" && -f "$PLAINTEXT_ARCHIVE" ]]; then
    rm -f "$PLAINTEXT_ARCHIVE"
    err "加密未完成：未加密明文归档残留已清理（$PLAINTEXT_ARCHIVE）"
  fi
}
trap cleanup EXIT

# ---- run/ 文件树（排除活动 SQLite 及其 WAL/SHM、Unix Socket 目录）----
log "复制 run/ 持久化目录（密钥/证书/配置）"
mkdir -p "$STAGING/run"
tar -C "$NODE_DIR" -cf - \
  --exclude='run/agent-state/agent.db*' \
  --exclude='run/executor-state/executor.db*' \
  --exclude='run/adapter-state/adapter.db*' \
  --exclude='run/warpgate-data/db/db.sqlite3*' \
  --exclude='run/executor-sock' \
  --exclude='run/adapter-sock' \
  run | tar -C "$STAGING" -xf -
cp node.env "$STAGING/node.env"
chmod 600 "$STAGING/node.env"

# ---- SQLite 在线一致性快照（backup API：源库 WAL 模式下仍取一致快照）----
log "SQLite 一致性快照（Warpgate/Agent/Executor/Adapter）"
WG_INTEGRITY="$(python3 -I - "$NODE_DIR" "$STAGING" <<'PY'
import os, sqlite3, sys
node, staging = sys.argv[1], sys.argv[2]
pairs = [
    ("run/warpgate-data/db/db.sqlite3", "run/warpgate-data/db/db.sqlite3"),
    ("run/agent-state/agent.db", "run/agent-state/agent.db"),
    ("run/executor-state/executor.db", "run/executor-state/executor.db"),
    ("run/adapter-state/adapter.db", "run/adapter-state/adapter.db"),
]
integrity = "missing"
for src_rel, dst_rel in pairs:
    src, dst = os.path.join(node, src_rel), os.path.join(staging, dst_rel)
    if not os.path.exists(src):
        continue
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    # URI 只读打开源库；backup API 在线取一致性快照（含 WAL 内容）。
    s = sqlite3.connect("file:" + src + "?mode=ro", uri=True)
    d = sqlite3.connect(dst)
    with d:
        s.backup(d)
    if src_rel.endswith("db.sqlite3"):
        integrity = d.execute("PRAGMA integrity_check").fetchone()[0]
    d.close()
    s.close()
print(integrity)
PY
)" || die "SQLite 快照失败"
[[ "$WG_INTEGRITY" == "ok" || "$WG_INTEGRITY" == "missing" ]] || die "Warpgate 库完整性检查失败：$WG_INTEGRITY"
[[ -f "$STAGING/run/warpgate-data/db/db.sqlite3" ]] || err "警告：未找到 Warpgate 库（节点未完整部署？）"

# ---- manifest（只记录公钥指纹/标识，不记录私钥/凭据取值）----
SSH_FP=""
if [[ -f run/warpgate-keys/client-ed25519 ]] && command -v ssh-keygen >/dev/null 2>&1; then
  SSH_FP="$(ssh-keygen -lf run/warpgate-keys/client-ed25519 2>/dev/null | awk '{print $2}' || true)"
fi
WG_ENC_FP="$(python3 -I - "$PWD/node.env" <<'PY'
import hashlib, sys
for line in open(sys.argv[1], encoding="utf-8"):
    if line.startswith("WARPGATE_ENCRYPTION_KEY="):
        print(hashlib.sha256(line.rstrip("\n")[len("WARPGATE_ENCRYPTION_KEY="):].encode()).hexdigest()[:16])
        break
PY
)"
python3 -I - "$STAGING/manifest.json" "$TS" "$LABEL" "$(get_env FNX_NODE_ID)" "$(get_env IMAGE_TAG)" "$SSH_FP" "$WG_INTEGRITY" "$WG_ENC_FP" <<'PY'
import json, sys
path, ts, label, node_id, tag, sshfp, integrity, encfp = sys.argv[1:9]
json.dump({
    "schema": 1, "kind": "fornax-node", "created_at_utc": ts, "label": label,
    "node_id": node_id, "image_tag": tag,
    "ssh_client_key_fingerprint": sshfp,
    "warpgate_db_integrity": integrity,
    "warpgate_encryption_key_fingerprint": encfp,
    "sqlite_snapshot": "python3 sqlite3 backup API（WAL 一致性快照，无需停服）",
}, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
(cd "$STAGING" && find run node.env manifest.json -type f -exec sha256sum {} + > SHA256SUMS)

# ---- 归档 + 加密 ----
ARCHIVE="$OUT_DIR/$NAME.tar.gz"
tar -czf "$ARCHIVE" -C "$STAGING" .
chmod 600 "$ARCHIVE"
if [[ -n "$PASS_FILE" ]]; then
  log "加密归档（AES-256-CBC，PBKDF2 600000 次）"
  PLAINTEXT_ARCHIVE="$ARCHIVE"
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass file:"$PASS_FILE" \
    -in "$ARCHIVE" -out "$ARCHIVE.enc"
  rm -f "$ARCHIVE"
  PLAINTEXT_ARCHIVE=""
  ARCHIVE="$ARCHIVE.enc"
  chmod 600 "$ARCHIVE"
else
  err "警告：明文归档含节点私钥/JWT Key/管理 Token，仅限隔离演练环境，用后即毁。"
fi

log "节点备份完成：$ARCHIVE"
cat <<EOF
  节点：$(get_env FNX_NODE_ID)
  节点 SSH Client 公钥指纹：${SSH_FP:-（无）}
  恢复：停节点 Compose → 解包覆盖 run/ 与 node.env（属主 1000:1000，
  状态目录 0700）→ 复跑 deploy.sh 核验接入（runbook ops-recovery.md）。
  若设置了 WARPGATE_ENCRYPTION_KEY：恢复环境须注入同一密钥（指纹 $WG_ENC_FP）。
EOF
