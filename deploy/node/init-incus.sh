#!/usr/bin/env bash
# 节点 Incus 探测/安装与非交互初始化（设计 docs/design-v0.16.md §10.5/§6.1/§8.1）。
# 规格见 docs/specs/F20-node-deploy.md；手册见 docs/deployment/node.md。
#
# 职责：探测本机 Incus（缺失或服务端版本低于基线时按发行版包安装）→ 渲染 incus.yaml →
# `incus admin init --preseed` 初始化受管 IPv4 网桥并注册部署者已创建的 ZFS 存储池。
# 由 deploy.sh 调用，初始化完成后 deploy.sh 直接拉起节点 Compose。
#
# 边界：ZFS 池由部署者创建（docs/deployment/zfs.md），Docker 由部署者安装；
# 本脚本只核验 ZFS 源存在，不创建池、不安装 Docker。
#
# 幂等（重复部署核验既有配置，保留 Incus 数据）：
# - Incus 已安装且版本满足基线 → 不重复安装。
# - 受管网桥已存在 → 核验 ipv4.address/ipv6.address 与期望一致，不覆盖；
#   漂移则报错退出由管理员处置（设计 §10.5）。
# - 存储池已注册 → 核验 driver=zfs；未注册 → incus storage create 注册。
# - 网桥不存在（全新初始化）→ 应用 incus.yaml 渲染结果（Incus ApplyServerPreseed
#   对既有实体合并、冲突回滚，官方 howto/initialize.md）。
#
# 用法：sudo ./init-incus.sh [node.env]   （缺省读脚本同目录 node.env）
# 配置仅解析 KEY=VALUE（不 source，避免执行配置内容）。
# 构建机只做 bash -n 语法校验；真实安装/初始化在目标节点执行。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

log() { printf '\033[1;32m[init-incus]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[init-incus]\033[0m %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

ENV_FILE="${1:-node.env}"
[[ -f "$ENV_FILE" ]] || die "缺少配置文件 $ENV_FILE（参考 node.env.example）"
get() { sed -n "s/^$1=//p" "$ENV_FILE" | head -n1; }

# ---- 配置（缺省值适配示例；按节点实际填写）----
BRIDGE_NAME="$(get FNX_BRIDGE_NAME)"; BRIDGE_NAME="${BRIDGE_NAME:-incusbr0}"
BRIDGE_IPV4="$(get FNX_BRIDGE_IPV4)"
DHCP_RANGE="$(get FNX_BRIDGE_DHCP_RANGE)"
DHCP_EXPIRY="$(get FNX_BRIDGE_DHCP_EXPIRY)"; DHCP_EXPIRY="${DHCP_EXPIRY:-1h}"
DNS_DOMAIN="$(get FNX_BRIDGE_DNS_DOMAIN)"; DNS_DOMAIN="${DNS_DOMAIN:-incus}"
STORAGE_POOL="$(get FNX_STORAGE_POOL)"; STORAGE_POOL="${STORAGE_POOL:-local}"
ZFS_SOURCE="$(get FNX_ZFS_SOURCE)"
APT_CHANNEL="$(get FNX_INCUS_APT_CHANNEL)"; APT_CHANNEL="${APT_CHANNEL:-distro}"
[[ -n "$BRIDGE_IPV4" ]] || die "缺少 FNX_BRIDGE_IPV4（网桥 IPv4 网段 CIDR）"
[[ -n "$ZFS_SOURCE" ]] || die "缺少 FNX_ZFS_SOURCE（部署者已创建的 zpool/dataset，见 docs/deployment/zfs.md）"

MIN_VER="7.0"   # 版本基线：Incus 7.0 LTS（docs/version-baseline.md）
INSTALL_DOC="https://linuxcontainers.org/incus/docs/main/installing/"

# ---- 前置检查 ----
[[ "$(id -u)" -eq 0 ]] || die "须以 root 运行（Incus 安装/初始化/存储/网络操作）"
command -v zfs >/dev/null 2>&1 || die "未找到 zfs 命令：请按 docs/deployment/zfs.md 安装 zfsutils-linux 并创建专用池"
# 部署者已创建的 ZFS 池/dataset 须存在（zfs list 对 zpool 与 dataset 均适用）。
zfs list -H -o name "$ZFS_SOURCE" >/dev/null 2>&1 \
  || die "ZFS 源 $ZFS_SOURCE 不存在：请按 docs/deployment/zfs.md 创建专用 zpool/dataset 后重跑"
log "ZFS 源 $ZFS_SOURCE 存在"

# ---- Incus 版本探测 ----
# daemon 不可达时 incus version 输出 "Server version: unreachable" 且退出码 0
# （官方 cmd/incus/version.go），须显式判输出，不能只靠退出码。
incus_server_ver() { incus version 2>/dev/null | sed -n 's/^Server version: //p' | head -n1; }
ver_ge() { local lowest; lowest="$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)"; [[ "$lowest" == "$2" ]]; }
wait_incus() { # 等待 daemon 就绪（socket 激活后首次请求可能短暂 activating）
  local i v
  for ((i = 0; i < 30; i++)); do
    v="$(incus_server_ver)"
    if [[ -n "$v" && "$v" != "unreachable" ]]; then printf '%s' "$v"; return 0; fi
    sleep 2
  done
  return 1
}

os_field() { [[ -f /etc/os-release ]] && sed -n "s/^$1=//p" /etc/os-release | head -n1 | tr -d '"' || true; }

install_incus_apt() {
  command -v apt-get >/dev/null 2>&1 || die "未找到 apt-get：本脚本的自动安装仅覆盖 Debian/Ubuntu 系，其他发行版请按 $INSTALL_DOC 手工安装后重跑"
  local codename arch
  codename="$(os_field VERSION_CODENAME)"
  arch="$(dpkg --print-architecture 2>/dev/null || true)"
  [[ -n "$codename" && -n "$arch" ]] || die "无法识别发行版代号/架构（VERSION_CODENAME=$codename arch=$arch）；请按 $INSTALL_DOC 手工安装后重跑"

  if [[ "$APT_CHANNEL" == "zabbly-lts-7.0" ]]; then
    # 显式选用 Incus 官方安装文档列出的 Zabbly 包仓库 lts-7.0 频道（发行版原生包多为 6.0 LTS）。
    # 导入签名密钥前核验指纹，不匹配即中止（不添加未核验的第三方源）。
    local keyring="/etc/apt/keyrings/zabbly.asc" fp
    local want_fp="4EFC590696CB15B87C73A3AD82CC8797C838DCFD"
    command -v curl >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y curl
    command -v gpg >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y gnupg
    mkdir -p /etc/apt/keyrings
    curl -fsSL https://pkgs.zabbly.com/key.asc -o "$keyring" || die "下载 Zabbly 仓库签名密钥失败"
    fp="$(gpg --show-keys --with-colons --with-fingerprint "$keyring" 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}')"
    [[ "$fp" == "$want_fp" ]] || die "Zabbly 签名密钥指纹不符（得到 ${fp:-空}，期望 $want_fp）：已中止，不添加该仓库"
    cat > /etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources <<EOF
Enabled: yes
Types: deb
URIs: https://pkgs.zabbly.com/incus/lts-7.0
Suites: $codename
Components: main
Architectures: $arch
Signed-By: $keyring
EOF
    log "已添加 Zabbly incus lts-7.0 仓库（$codename/$arch，密钥指纹已核验）"
  elif [[ "$APT_CHANNEL" != "distro" ]]; then
    die "FNX_INCUS_APT_CHANNEL 取值无效：$APT_CHANNEL（支持 distro / zabbly-lts-7.0）"
  fi

  log "安装 Incus（apt 渠道：$APT_CHANNEL）"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y incus
}

start_incus() {
  command -v systemctl >/dev/null 2>&1 || die "未找到 systemctl：请按 $INSTALL_DOC 手工启动 incus daemon 后重跑"
  # incus.service 的 [Install] Also= 拉起 incus.socket 与 incus-startup.service（包内单元）。
  systemctl enable --now incus.service >/dev/null 2>&1 || systemctl start incus.service || die "启动 incus.service 失败（journalctl -u incus.service 查看原因）"
}

SERVER_VER=""
if command -v incus >/dev/null 2>&1; then
  SERVER_VER="$(incus_server_ver)"
  if [[ -z "$SERVER_VER" || "$SERVER_VER" == "unreachable" ]]; then
    log "incus 已安装但 daemon 不可达 → 启动 incus.service"
    start_incus
    SERVER_VER="$(wait_incus)" || die "incus daemon 仍不可达（journalctl -u incus.service 查看原因）"
  fi
else
  log "未探测到 Incus → 自动安装"
  install_incus_apt
  start_incus
  SERVER_VER="$(wait_incus)" || die "安装后 incus daemon 不可达（journalctl -u incus.service 查看原因）"
fi

if ! ver_ge "$SERVER_VER" "$MIN_VER"; then
  if [[ "$APT_CHANNEL" == "distro" ]] && command -v incus >/dev/null 2>&1; then
    die "Incus 服务端版本 $SERVER_VER < $MIN_VER（发行版原生包多为 6.0 LTS）。可选处置：在 node.env 设 FNX_INCUS_APT_CHANNEL=zabbly-lts-7.0 后重跑（脚本核验签名密钥指纹再添加该仓库），或自行启用发行版 backports/按 $INSTALL_DOC 升级到 7.0 LTS"
  fi
  die "Incus 服务端版本 $SERVER_VER < $MIN_VER（须 7.0 LTS，见 docs/version-baseline.md）"
fi
log "Incus 服务端版本 $SERVER_VER"

# 内核模块提示（非硬性失败；缺失时 Incus/网桥可能异常，目标节点按需 modprobe）。
for mod in overlay br_netfilter veth; do
  if ! grep -qw "$mod" /proc/modules 2>/dev/null && ! grep -qw "$mod" /proc/filesystems 2>/dev/null; then
    err "提示：内核模块 $mod 未加载（如需要请 modprobe $mod 并持久化）"
  fi
done

# ---- 渲染 incus.yaml（占位符按 node.env 替换，模板本身不改动）----
PRESEED_SRC="incus.yaml"
[[ -f "$PRESEED_SRC" ]] || die "缺少 Incus 初始化配置 $PRESEED_SRC"
mkdir -p run
PRESEED="run/incus-rendered.yaml"
sed -e "s|\${FNX_BRIDGE_NAME}|$BRIDGE_NAME|g" \
    -e "s|\${FNX_BRIDGE_IPV4}|$BRIDGE_IPV4|g" \
    -e "s|\${FNX_BRIDGE_DHCP_RANGE}|$DHCP_RANGE|g" \
    -e "s|\${FNX_BRIDGE_DHCP_EXPIRY}|$DHCP_EXPIRY|g" \
    -e "s|\${FNX_BRIDGE_DNS_DOMAIN}|$DNS_DOMAIN|g" \
    -e "s|\${FNX_STORAGE_POOL}|$STORAGE_POOL|g" \
    -e "s|\${FNX_ZFS_SOURCE}|$ZFS_SOURCE|g" \
    "$PRESEED_SRC" > "$PRESEED"
# DHCP 地址池留空 → 删除该行（Incus 缺省用网段内除网关外全部地址）。
if [[ -z "$DHCP_RANGE" ]]; then
  sed -i '/^[[:space:]]*ipv4\.dhcp\.ranges:/d' "$PRESEED"
fi
chmod 644 "$PRESEED"

# ---- 幂等初始化/核验 ----
bridge_exists() { incus network show "$BRIDGE_NAME" --project default >/dev/null 2>&1; }
pool_exists() { incus storage show "$STORAGE_POOL" >/dev/null 2>&1; }

verify_bridge() {
  local actual
  actual="$(incus network get "$BRIDGE_NAME" ipv4.address --project default 2>/dev/null || true)"
  [[ "$actual" == "$BRIDGE_IPV4" ]] \
    || die "网桥 $BRIDGE_NAME ipv4.address 漂移（实际 '$actual' ≠ 期望 '$BRIDGE_IPV4'）；请管理员处置后重跑，不自动覆盖"
  actual="$(incus network get "$BRIDGE_NAME" ipv6.address --project default 2>/dev/null || true)"
  [[ "$actual" == "none" ]] \
    || die "网桥 $BRIDGE_NAME ipv6.address 应为 none（首版仅 IPv4），实际 '$actual'"
  log "网桥 $BRIDGE_NAME 配置核验通过（ipv4.address=$BRIDGE_IPV4，ipv6=none）"
}

register_pool() {
  if pool_exists; then
    local driver
    # driver 是存储池顶层字段而非 config 键（官方 shared/api/storage_pool.go），
    # `storage get <pool> driver` 恒返回空串；用 list 的 name,driver CSV 列读取。
    driver="$(incus storage list -c nD --format csv 2>/dev/null \
      | awk -F, -v p="$STORAGE_POOL" '$1 == p {print $2; exit}')"
    [[ "$driver" == "zfs" ]] || die "存储池 $STORAGE_POOL driver 为 '$driver'（须 zfs）；不覆盖"
    log "存储池 $STORAGE_POOL 已注册（driver=zfs）"
  else
    log "注册 ZFS 存储池 $STORAGE_POOL（source=$ZFS_SOURCE）"
    incus storage create "$STORAGE_POOL" zfs source="$ZFS_SOURCE"
  fi
}

if bridge_exists; then
  log "Incus 已初始化（网桥 $BRIDGE_NAME 存在）→ 核验既有配置，不覆盖"
  verify_bridge
  register_pool
else
  log "初始化：incus admin init --preseed（$PRESEED_SRC 渲染结果）"
  incus admin init --preseed < "$PRESEED"
  bridge_exists || die "初始化后网桥 $BRIDGE_NAME 未创建"
  pool_exists || die "初始化后存储池 $STORAGE_POOL 未注册"
  verify_bridge
  log "Incus 初始化完成"
fi

log "Incus 就绪（网桥 $BRIDGE_NAME / 池 $STORAGE_POOL）。"
