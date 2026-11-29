#!/usr/bin/env bash
# 外部 ZITADEL 应用引导（可选工具，幂等）。规格见 docs/specs/F19-control-plane-deploy.md §5.5。
# ZITADEL 由部署者自行部署（docs/deployment/zitadel.md），本脚本不部署也不启动 ZITADEL，
# 只对既有实例创建平台所需资源：
#   OIDC 项目/应用（public + PKCE，login v1）、用户名同步服务用户（ORG_OWNER_VIEWER）及其 PAT。
# 需要部署者提供该实例 IAM_OWNER 权限的 PAT 文件；issuer 取 .env 的 FNX_ZITADEL_ISSUER。
# 全部用 v4.20.5 非 deprecated 的 v2 API（REST 网关 + Connect）。固定资源 UUID + 409 容忍保证幂等。
# 用法：bootstrap-zitadel.sh <IAM_OWNER PAT 文件路径>
# 手工在 ZITADEL 控制台完成同样配置也可以，此时不需要本脚本（见 zitadel.md §3）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PAT_FILE="${1:-secrets/bootstrap.pat}"
if [[ ! -f .env ]]; then
  echo "缺少 .env（先运行 deploy.sh 生成）" >&2
  exit 1
fi
if [[ ! -s "$PAT_FILE" ]]; then
  echo "缺少 IAM_OWNER PAT 文件：$PAT_FILE（外部 ZITADEL 的服务用户 PAT，见 docs/deployment/zitadel.md）" >&2
  exit 1
fi

# 只取所需配置项，避免 source 整个 .env 的副作用。
get_env() { sed -n "s/^$1=//p" .env | head -n1; }
FNX_ZITADEL_ISSUER="$(get_env FNX_ZITADEL_ISSUER)"
FNX_ZITADEL_REDIRECT_URL="$(get_env FNX_ZITADEL_REDIRECT_URL)"
FNX_ZITADEL_CA_CERT="$(get_env FNX_ZITADEL_CA_CERT)"
: "${FNX_ZITADEL_ISSUER:?}" "${FNX_ZITADEL_REDIRECT_URL:?}"

mkdir -p secrets
chmod 700 secrets
export FNX_API_BASE="${FNX_ZITADEL_ISSUER%/}"
export FNX_BOOTSTRAP_PAT
FNX_BOOTSTRAP_PAT="$(tr -d '\r\n' < "$PAT_FILE")"
export FNX_REDIRECT_URI="$FNX_ZITADEL_REDIRECT_URL"
export FNX_CA_CERT="$FNX_ZITADEL_CA_CERT"
export FNX_STATE_FILE="secrets/bootstrap.json"
export FNX_CONTROLLER_ENV="secrets/controller.env"

python3 - <<'PY'
import json, os, ssl, sys, urllib.request, urllib.error

# 产出文件（controller.env/state）首次创建即 0600，消除凭据短暂全局可读窗口。
os.umask(0o077)

BASE = os.environ["FNX_API_BASE"].rstrip("/")
PAT = os.environ["FNX_BOOTSTRAP_PAT"]
REDIRECT = os.environ["FNX_REDIRECT_URI"]
STATE = os.environ["FNX_STATE_FILE"]
CTRL_ENV = os.environ["FNX_CONTROLLER_ENV"]
CA = os.environ.get("FNX_CA_CERT", "")

# 固定资源 UUID（幂等键；非凭据）。
PROJECT_ID = "6197eaa2-4d22-4459-bac1-48c78f4d225b"
APPLICATION_ID = "8744cbe6-09a1-46a2-abe9-d2694f9be2ef"
SYNC_USER_ID = "f1fc84d2-0e75-46d3-9147-fee92a3279b9"
SYNC_USERNAME = "fornax-username-sync"
APP_NAME = "fornax-panel"

ctx = ssl.create_default_context()
if CA:
    ctx.load_verify_locations(CA)

def call(path, body):
    """POST JSON（REST 网关或 Connect 同端口）。返回 (status, parsed_json)。"""
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + PAT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw or "{}")
        except json.JSONDecodeError:
            return e.code, {"message": raw}

def ok_or_exists(status, resp, what):
    if status in (200, 201):
        return resp
    if status == 409:  # AlreadyExists：幂等重跑
        print(f"  {what} 已存在（409），跳过创建")
        return resp
    sys.exit(f"{what} 失败：HTTP {status} {resp.get('message', resp)}")

state = {}
if os.path.exists(STATE):
    # 损坏（断电/被杀半截 JSON）不致命：告警后按空重建，复跑自愈。
    try:
        with open(STATE) as f:
            state = json.load(f)
    except ValueError:
        state = {}
        print("警告：state 文件损坏，按空重建（服务端如有残留旧同步 PAT 须人工清理）", file=sys.stderr)
if not isinstance(state, dict):
    state = {}
    print("警告：state 文件结构异常，按空重建", file=sys.stderr)

# 1. 默认组织 ID
st, resp = call("/v2/organizations/_search", {"queries": [{"defaultQuery": {}}]})
if st != 200:
    sys.exit(f"查询默认组织失败：HTTP {st} {resp}")
orgs = resp.get("result", [])
if not orgs:
    sys.exit("未找到默认组织")
org_id = orgs[0]["id"]
print(f"默认组织：{org_id}")

# 2. 项目
ok_or_exists(*call("/zitadel.project.v2.ProjectService/CreateProject",
    {"organizationId": org_id, "projectId": PROJECT_ID, "name": APP_NAME}), "项目")

# 3. OIDC 应用（public 客户端 + PKCE，login v1）
ok_or_exists(*call("/zitadel.application.v2.ApplicationService/CreateApplication", {
    "projectId": PROJECT_ID,
    "applicationId": APPLICATION_ID,
    "name": APP_NAME,
    "oidcConfiguration": {
        "redirectUris": [REDIRECT],
        "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
        "grantTypes": ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"],
        "applicationType": "OIDC_APP_TYPE_USER_AGENT",
        "authMethodType": "OIDC_AUTH_METHOD_TYPE_NONE",
        "loginVersion": {"loginV1": {}},
    },
}), "OIDC 应用")

# 4. client_id（创建或重跑均经 GetApplication 恢复）
st, resp = call("/zitadel.application.v2.ApplicationService/GetApplication",
    {"applicationId": APPLICATION_ID})
if st != 200:
    sys.exit(f"读取应用失败：HTTP {st} {resp}")
client_id = resp["application"]["oidcConfiguration"]["clientId"]
print(f"OIDC client_id：{client_id}")

# 5. 用户名同步服务用户
ok_or_exists(*call("/v2/users/new", {
    "organizationId": org_id,
    "userId": SYNC_USER_ID,
    "username": SYNC_USERNAME,
    "machine": {"name": "SC Username Sync", "accessTokenType": "ACCESS_TOKEN_TYPE_BEARER"},
}), "同步服务用户")

# 6. 最小权限（只读 ORG_OWNER_VIEWER，含 user.read）
ok_or_exists(*call("/zitadel.internal_permission.v2.InternalPermissionService/CreateAdministrator",
    {"userId": SYNC_USER_ID, "resource": {"organizationId": org_id}, "roles": ["ORG_OWNER_VIEWER"]}),
    "同步用户授权")

# 7. 同步 PAT（state 已有则复用，避免重复累积；否则新建）
sync_pat = state.get("service_pat", "")
if not sync_pat:
    st, resp = call(f"/v2/users/{SYNC_USER_ID}/pats", {"expirationDate": "2099-01-01T00:00:00Z"})
    if st != 200:
        sys.exit(f"创建同步 PAT 失败：HTTP {st} {resp}")
    sync_pat = resp["token"]
    print("已生成同步服务用户 PAT")
else:
    print("复用既有同步服务用户 PAT")

# 输出：controller env（0600）+ 元数据 state。
with open(CTRL_ENV, "w") as f:
    f.write(f"FNX_ZITADEL_CLIENT_ID={client_id}\n")
    f.write(f"FNX_ZITADEL_SERVICE_PAT={sync_pat}\n")
os.chmod(CTRL_ENV, 0o600)
# 原子写：临时文件 + os.replace，写入中途断电/被杀不破坏既有 state。
state_tmp = STATE + ".tmp"
with open(state_tmp, "w") as f:
    json.dump({"org_id": org_id, "project_id": PROJECT_ID, "application_id": APPLICATION_ID,
               "sync_user_id": SYNC_USER_ID, "client_id": client_id, "service_pat": sync_pat},
              f, indent=2)
os.chmod(state_tmp, 0o600)
os.replace(state_tmp, STATE)
print(f"引导完成：{CTRL_ENV}（client_id + 同步 PAT）")
PY

echo "外部 ZITADEL 应用引导完成（secrets/controller.env）。"