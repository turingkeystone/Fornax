#!/usr/bin/env bash
# F22 CA 信任根轮换入口（设计 docs/design-v0.16.md §3.1/§10.2）。
# runbook 见 docs/deployment/ca-rotation.md；规格见 docs/specs/F22-ops-recovery.md。
#
# 编排 controller 一次性模式 -ca-rotate（F22 最小工具，internal/pki.RotateCA +
# store.ReplaceCAMaterial 单事务）：生成新 CA → 原子替换 ca_material 与登记 →
# 旧 CA 登记 superseded、全部 active Gateway 客户端证书撤销、服务端证书
# superseded → 重启 controller/worker（启动重签服务端证书，F06 §4）。
#
# 破坏性：轮换后全部节点的管理连接中断，须按 runbook 逐节点分发新 CA 公共
# 证书并重新注册（deploy/node/ops/refresh-ca.sh --re-enroll）。执行前两次确认。
#
# 用法：rotate-ca.sh [--out DIR]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$CP_DIR"

log() { printf '\033[1;32m[rotate-ca]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[rotate-ca]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

OUT_DIR="$CP_DIR/backups"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2;;
    *) die "未知参数：$1";;
  esac
done
case "$OUT_DIR" in /*) ;; *) OUT_DIR="$PWD/$OUT_DIR";; esac

command -v docker >/dev/null 2>&1 || die "未找到 docker"
docker compose version >/dev/null 2>&1 || die "需要 Docker Compose v2"
[[ -f .env ]] || die "缺少 .env"
compose() { docker compose "$@"; }
[[ -n "$(compose ps --status running -q postgres-platform 2>/dev/null)" ]] || die "postgres-platform 未在运行"

cat <<'EOF'

  CA 信任根轮换（维护窗口操作）：
    - 旧 CA 登记置 superseded；全部节点客户端证书撤销；
    - controller/worker 重启后以新 CA 重签服务端证书；
    - 全部节点管理连接中断，须逐节点分发新 CA 并重新注册（runbook）。
  前置：已完成中央备份（ops/backup.sh）并通知节点运维窗口。
EOF
[[ -t 0 ]] || die "须在交互终端执行（两次确认）"
printf '第一次确认：输入 ROTATE-CA 继续：'; read -r ans1
[[ "$ans1" == "ROTATE-CA" ]] || die "已取消"
printf '第二次确认：输入 yes 执行轮换：'; read -r ans2
[[ "$ans2" == "yes" ]] || die "已取消"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT_DIR"; chmod 700 "$OUT_DIR"
OUT="$OUT_DIR/ca-rotation-$TS"
mkdir -p "$OUT"; chmod 700 "$OUT"

log "执行 controller -ca-rotate（单事务替换信任根）"
# 复查应修-1：区分「事务失败」与「已提交但产出失败」——轮换事务提交后输出
# 文件写入失败时不得断言「数据库未变更」（误导再次轮换/恢复不必要的备份）。
PRE_SERIAL="$(compose exec -T postgres-platform psql -U fornax -d fornax -At \
  -c "SELECT serial_number FROM certificates WHERE kind='ca' AND status='active' ORDER BY issued_at DESC, id LIMIT 1")"
if ! compose run --rm -T -v "$OUT:/out" controller -ca-rotate -ca-rotate-out /out/ca-new.crt; then
  POST_SERIAL="$(compose exec -T postgres-platform psql -U fornax -d fornax -At \
    -c "SELECT serial_number FROM certificates WHERE kind='ca' AND status='active' ORDER BY issued_at DESC, id LIMIT 1" || true)"
  if [[ -n "$POST_SERIAL" && "$POST_SERIAL" != "$PRE_SERIAL" ]]; then
    err "CA 轮换事务已提交（active CA serial $PRE_SERIAL → $POST_SERIAL），仅输出文件写入或后续步骤失败。"
    die "勿再次轮换：从平台库导出新 CA 公共证书（ca_material.certificate_pem），按 runbook 重启 controller/worker 并分发节点（docs/deployment/ca-rotation.md）"
  fi
  die "CA 轮换失败（数据库未变更或已回滚；查看上方错误）"
fi
[[ -s "$OUT/ca-new.crt" ]] || die "新 CA 公共证书未产出"
chmod 644 "$OUT/ca-new.crt"

log "重启 controller/worker（新 CA 重签服务端证书）"
compose restart controller worker >/dev/null
cid=""
for ((i = 0; i < 90; i++)); do
  cid="$(compose ps -q controller 2>/dev/null || true)"
  if [[ -n "$cid" && "$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null)" == "healthy" ]]; then
    break
  fi
  sleep 3
done
[[ -n "$cid" && "$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null)" == "healthy" ]] \
  || die "controller 重启后不健康（查看 logs；必要时按 runbook 恢复备份）"

log "CA 信任根轮换完成。新 CA 公共证书：$OUT/ca-new.crt"
cat <<EOF
  后续（docs/deployment/ca-rotation.md）：
    1. 将 ca-new.crt 分发到每台节点（过渡期可新旧 CA bundle）。
    2. 每节点执行：deploy/node/ops/refresh-ca.sh <ca-new.crt> --bundle --re-enroll
       （更新 CA + 删除旧客户端凭据 + 重启 Agent 走注册路径，JWT Key 自签，
       无需管理员批准；旧证书已由轮换撤销）。
    3. 面板核验全部节点重新在线、证书登记为新 CA 签发。
    4. 全部节点收敛后，节点 CA 文件可收敛为仅新 CA（复跑 refresh-ca.sh 不带 --bundle）。
    5. 刷新中央备份（ops/backup.sh）固化新基线。
EOF
