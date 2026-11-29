#!/usr/bin/env bash
# 部署包打包（设计 §10.5）：一般部署只需要发布镜像与本部署包，不需要仓库源码。
# 由发布工作流在版本 tag 上调用，产出 fornax-deploy-<version>.tar.gz 附到 Release。
#
# 内容：控制面与节点 Compose、配置示例、入口脚本、incus.yaml、Warpgate 配置、
# 运维脚本、部署手册（docs/deployment）与许可证；不含 Go 校验工具、源码与构建产物。
# 配置示例中的 IMAGE_REGISTRY/IMAGE_TAG 预填为本次发布的仓库前缀与版本号。
#
# 用法：./package.sh <version> <registry-owner> [out-dir]
#   version        发布版本 semver（去 v 前缀，如 0.1.0）
#   registry-owner 镜像仓库 owner（ghcr.io/<owner>）
#   out-dir        输出目录（缺省 dist/）
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

log() { printf '\033[1;32m[package]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[package]\033[0m %s\n' "$*" >&2; exit 1; }

VERSION="${1:-}"
OWNER="${2:-}"
OUT_DIR="${3:-dist}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version 须为 semver X.Y.Z（去 v 前缀），得到：${VERSION:-空}"
[[ -n "$OWNER" ]] || die "缺少 registry-owner（ghcr.io/<owner>）"
command -v tar >/dev/null 2>&1 || die "未找到 tar"

PKG="fornax-deploy-$VERSION"
STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT
mkdir -p "$STAGING/$PKG/deploy" "$STAGING/$PKG/docs/deployment" "$OUT_DIR"

cp -R deploy/control-plane "$STAGING/$PKG/deploy/control-plane"
cp -R deploy/node "$STAGING/$PKG/deploy/node"
cp docs/deployment/*.md "$STAGING/$PKG/docs/deployment/"
cp LICENSE "$STAGING/$PKG/LICENSE"

# 开发期工具与运行时产物不入部署包（凭据/私钥/备份绝不随包分发）。
rm -rf "$STAGING/$PKG/deploy/control-plane/validate" "$STAGING/$PKG/deploy/node/validate"
find "$STAGING/$PKG" -name '.gitignore' -delete
find "$STAGING/$PKG" \( -name '.env' -o -name 'node.env' -o -name 'ca.crt' -o -name '*.dump' \) -delete
rm -rf "$STAGING/$PKG/deploy/control-plane/secrets" "$STAGING/$PKG/deploy/control-plane/backups" \
       "$STAGING/$PKG/deploy/node/run" "$STAGING/$PKG/deploy/node/backups"

# 镜像坐标预填为本次发布版本（部署者仍可改 .env/node.env）。
for f in "$STAGING/$PKG/deploy/control-plane/.env.example" "$STAGING/$PKG/deploy/node/node.env.example"; do
  [[ -f "$f" ]] || die "缺少配置示例：$f"
  sed -i "s|^IMAGE_REGISTRY=.*|IMAGE_REGISTRY=ghcr.io/$OWNER|; s|^IMAGE_TAG=.*|IMAGE_TAG=$VERSION|" "$f"
done

cat > "$STAGING/$PKG/README.md" <<EOF
# Fornax 部署包 $VERSION

一般部署使用本包与已发布的镜像，不需要仓库源码，也不执行 make。
Docker 与 Compose v2、ZFS 池、ZITADEL 由部署者自行准备。

## 控制面

1. 准备外部反向代理（TLS 终止）与面板域名，部署外部 ZITADEL
   并按 docs/deployment/zitadel.md 配置应用与服务用户。
2. \`cd deploy/control-plane && ./deploy.sh\`：首次生成 .env（随机密钥）并提示核对；
   填好 FNX_PUBLIC_URL、FNX_CONTROLLER_ADDR（host:port）、FNX_ZITADEL_ISSUER 与 secrets/controller.env 后复跑。
3. 首次启动由 controller 完成初始化（库迁移、私有 CA 生成、服务端证书签发），
   已初始化则跳过。详见 docs/deployment/control-plane.md。

## 计算节点

1. 按 docs/deployment/zfs.md 创建专用 zpool/dataset。
2. 在控制面登记节点取得配置包，填入 deploy/node/node.env。
3. \`cd deploy/node && sudo ./deploy.sh\`：探测/安装 Incus、按 incus.yaml 初始化、
   拉起四个服务容器并接入控制面。详见 docs/deployment/node.md。

镜像坐标已预填 ghcr.io/$OWNER 与 $VERSION。完整设计与规格见仓库。
EOF

ARCHIVE="$OUT_DIR/$PKG.tar.gz"
tar -czf "$ARCHIVE" -C "$STAGING" "$PKG"
(cd "$OUT_DIR" && sha256sum "$PKG.tar.gz" > "$PKG.tar.gz.sha256")
log "部署包：$ARCHIVE"
log "校验和：$ARCHIVE.sha256"
