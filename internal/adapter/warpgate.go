package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Warpgate 管理 API 薄客户端（标准库 net/http + encoding/json，手写薄封装，
// 不引入代码生成器）。端点/认证/请求响应结构以 Warpgate v0.30.4 官方管理
// OpenAPI（warpgate-web/src/admin/lib/openapi-schema.json）与 warpgate-admin
// 源码逐项核对，记录见 docs/specs/F14-ssh-adapter.md §2。
//
// 认证：API Token 经请求头 X-Warpgate-Token（OpenAPI TokenSecurityScheme，
// apiKey/in=header；warpgate-admin/src/api/admin_scheme.rs AdminTokenAuth）。
// 管理 API 基础路径 /@warpgate/admin/api（OpenAPI servers[0].url）。
// Token 只经配置注入，绝不写入日志或错误（错误仅含 HTTP 状态与服务端响应体）。

// adminAPIPath 为 Warpgate 管理 API 基础路径（OpenAPI servers[0].url）。
const adminAPIPath = "/@warpgate/admin/api"

// maxResponseBytes 限制单次响应体读取（防御异常大响应）。
const maxResponseBytes = 8 << 20

// APIError 为 Warpgate 管理接口返回的 HTTP 错误（状态码 + 服务端响应体）。
// 不含 Token（Token 仅在请求头，错误只引用状态与响应文本）。
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("warpgate: HTTP %d: %s", e.Status, e.Message)
}

// IsNotFound 判定错误是否为 404（对象不存在，幂等删除/撤权可视为已生效）。
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// IsConflict 判定错误是否为 409（名称占用/关系已存在，幂等新增可采纳）。
func IsConflict(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusConflict
}

// --- Warpgate 对象类型（响应结构，字段对齐 OpenAPI components.schemas）---

// WGUser 对应用户（OpenAPI User）。
type WGUser struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	Description string `json:"description"`
}

// WGRole 对应访问角色（OpenAPI Role）。
type WGRole struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	IsDefault   bool   `json:"is_default"`
}

// WGPublicKey 对应用户公钥凭据（OpenAPI ExistingPublicKeyCredential）。
type WGPublicKey struct {
	ID               string `json:"id"`
	Label            string `json:"label"`
	OpenSSHPublicKey string `json:"openssh_public_key"`
}

// WGSSHAuth 对应 SSH 目标认证（OpenAPI SSHTargetAuth，discriminator kind）。
// 本平台用 PublicKey；key_id 空表示使用 Warpgate 默认节点 Client Key
// （SshTargetPublicKeyAuth.key_id None → 默认密钥，节点 Client Key 部署期
// 由 F20 导入/生成，Adapter 不管理私钥）。
type WGSSHAuth struct {
	Kind  string `json:"kind"`
	KeyID string `json:"key_id,omitempty"`
}

// WGTargetOptions 对应 SSH 目标选项（OpenAPI TargetOptions_TargetSSHOptions
// = kind:"Ssh" + TargetSSHOptions）。
type WGTargetOptions struct {
	Kind               string    `json:"kind"`
	Host               string    `json:"host"`
	Port               int       `json:"port"`
	Username           string    `json:"username"`
	AllowInsecureAlgos bool      `json:"allow_insecure_algos"`
	Auth               WGSSHAuth `json:"auth"`
}

// WGTarget 对应目标（OpenAPI Target）。allow_roles 为已分配角色 ID 列表
// （经 /targets/{id}/roles 管理，TargetDataRequest 不含此字段）。
// ticket/审批标志为平台固定安全配置（规格 §2），差异/核验比对项（复查 M7）。
type WGTarget struct {
	ID                     string          `json:"id"`
	Name                   string          `json:"name"`
	Description            string          `json:"description"`
	Options                WGTargetOptions `json:"options"`
	AllowRoles             []string        `json:"allow_roles"`
	TicketRequestsDisabled bool            `json:"ticket_requests_disabled"`
	TicketRequireApproval  bool            `json:"ticket_require_approval"`
	RequireApproval        bool            `json:"require_approval"`
}

// WGKnownHost 对应 SSH 已知主机密钥（OpenAPI SSHKnownHost）。按 host+port
// 匹配目标（warpgate-admin targets.rs get_ssh_target_known_ssh_host_keys）。
type WGKnownHost struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	KeyType   string `json:"key_type"`
	KeyBase64 string `json:"key_base64"`
}

// WGUserRole 对应用户角色分配（OpenAPI UserRoleAssignmentResponse，id 为角色 ID）。
type WGUserRole struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	IsActive  bool   `json:"is_active"`
	IsExpired bool   `json:"is_expired"`
}

// WGTargetSession 对应目标会话快照（OpenAPI TargetSessionSnapshot）。
type WGTargetSession struct {
	ID       string `json:"id"`
	TargetID string `json:"target_id"`
}

// WGSession 对应用户会话快照（OpenAPI UserSessionSnapshot）。
type WGSession struct {
	ID             string            `json:"id"`
	Username       string            `json:"username"`
	TargetSessions []WGTargetSession `json:"target_sessions"`
}

// wgSessionsPage 对应分页会话响应（OpenAPI PaginatedResponse_UserSessionSnapshot）。
type wgSessionsPage struct {
	Items  []WGSession `json:"items"`
	Offset uint64      `json:"offset"`
	Total  uint64      `json:"total"`
}

// --- 请求体类型（字段对齐 OpenAPI 请求 schema）---

type createUserRequest struct {
	Username    string `json:"username"`
	Description string `json:"description,omitempty"`
}

type userDataRequest struct {
	Username    string `json:"username"`
	Description string `json:"description,omitempty"`
}

type roleDataRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	IsDefault   bool   `json:"is_default"`
}

type newPublicKeyRequest struct {
	Label            string `json:"label"`
	OpenSSHPublicKey string `json:"openssh_public_key"`
}

type targetDataRequest struct {
	Name                   string          `json:"name"`
	Description            string          `json:"description,omitempty"`
	Options                WGTargetOptions `json:"options"`
	TicketRequestsDisabled bool            `json:"ticket_requests_disabled"`
	TicketRequireApproval  bool            `json:"ticket_require_approval"`
	RequireApproval        bool            `json:"require_approval"`
}

type addKnownHostRequest struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	KeyType   string `json:"key_type"`
	KeyBase64 string `json:"key_base64"`
}

// addUserRoleRequest 对应用户角色新增请求（OpenAPI AddUserRoleRequest，
// expires_at=null 表示永久授权）。
type addUserRoleRequest struct {
	ExpiresAt *string `json:"expires_at"`
}

// Client 为 Warpgate 管理 API 客户端。并发安全（http.Client 并发安全）。
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient 构造客户端。addr 为 Warpgate 服务基础地址（scheme://host:port，
// 经独立容器网络访问），客户端追加管理 API 基础路径。token 为管理 API Token。
func NewClient(addr, token string, timeout time.Duration) (*Client, error) {
	if addr == "" {
		return nil, fmt.Errorf("adapter: Warpgate 地址不能为空")
	}
	if token == "" {
		return nil, fmt.Errorf("adapter: Warpgate 管理 Token 不能为空")
	}
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("adapter: Warpgate 地址非法（须 scheme://host:port）")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	base := strings.TrimSuffix(addr, "/") + adminAPIPath
	return &Client{
		baseURL: base,
		token:   token,
		http:    &http.Client{Timeout: timeout},
	}, nil
}

// do 发起一次管理 API 请求。body 非 nil 时 JSON 编码；out 非 nil 时解码响应。
// 错误分类：传输错误（网络/超时）原样返回（*url.Error 等）；HTTP >=400 返回
// *APIError。Token 仅置于请求头，绝不进入错误文本或日志。
func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("adapter: 编码请求体: %w", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return fmt.Errorf("adapter: 构造请求: %w", err)
	}
	req.Header.Set("X-Warpgate-Token", c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err // 传输层错误（不含 Token；Token 在请求头不在 URL）
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("adapter: 读取响应: %w", err)
	}
	if resp.StatusCode >= 400 {
		return &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(data))}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("adapter: 解码响应: %w", err)
		}
	}
	return nil
}

// --- 用户（OpenAPI /users，users.rs）---

// ListUsers 读取全部用户（GET /users → []User）。
func (c *Client) ListUsers(ctx context.Context) ([]WGUser, error) {
	var out []WGUser
	if err := c.do(ctx, http.MethodGet, "/users", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateUser 创建用户（POST /users，CreateUserRequest → 201 User）。
func (c *Client) CreateUser(ctx context.Context, username, description string) (*WGUser, error) {
	var out WGUser
	if err := c.do(ctx, http.MethodPost, "/users", createUserRequest{Username: username, Description: description}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateUser 更新用户（PUT /users/{id}，UserDataRequest → 200 User）。
func (c *Client) UpdateUser(ctx context.Context, id, username, description string) (*WGUser, error) {
	var out WGUser
	if err := c.do(ctx, http.MethodPut, "/users/"+id, userDataRequest{Username: username, Description: description}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteUser 删除用户（DELETE /users/{id} → 204/404）。
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/users/"+id, nil, nil)
}

// --- 用户公钥（OpenAPI /users/{user_id}/credentials/public-keys）---

// ListPublicKeys 读取用户公钥（GET → []ExistingPublicKeyCredential）。
func (c *Client) ListPublicKeys(ctx context.Context, userID string) ([]WGPublicKey, error) {
	var out []WGPublicKey
	if err := c.do(ctx, http.MethodGet, "/users/"+userID+"/credentials/public-keys", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreatePublicKey 新增公钥（POST，NewPublicKeyCredential → 201）。
func (c *Client) CreatePublicKey(ctx context.Context, userID, label, opensshKey string) (*WGPublicKey, error) {
	var out WGPublicKey
	if err := c.do(ctx, http.MethodPost, "/users/"+userID+"/credentials/public-keys",
		newPublicKeyRequest{Label: label, OpenSSHPublicKey: opensshKey}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdatePublicKey 更新公钥（PUT .../{id}，NewPublicKeyCredential → 200）。
func (c *Client) UpdatePublicKey(ctx context.Context, userID, id, label, opensshKey string) (*WGPublicKey, error) {
	var out WGPublicKey
	if err := c.do(ctx, http.MethodPut, "/users/"+userID+"/credentials/public-keys/"+id,
		newPublicKeyRequest{Label: label, OpenSSHPublicKey: opensshKey}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeletePublicKey 删除公钥（DELETE .../{id} → 204/404）。
func (c *Client) DeletePublicKey(ctx context.Context, userID, id string) error {
	return c.do(ctx, http.MethodDelete, "/users/"+userID+"/credentials/public-keys/"+id, nil, nil)
}

// --- 角色（OpenAPI /roles、/role/{id}，roles.rs；注意单数 /role/{id}）---

// ListRoles 读取全部角色（GET /roles → []Role）。
func (c *Client) ListRoles(ctx context.Context) ([]WGRole, error) {
	var out []WGRole
	if err := c.do(ctx, http.MethodGet, "/roles", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateRole 创建角色（POST /roles，RoleDataRequest → 201 Role/409）。
func (c *Client) CreateRole(ctx context.Context, name, description string) (*WGRole, error) {
	var out WGRole
	if err := c.do(ctx, http.MethodPost, "/roles", roleDataRequest{Name: name, Description: description}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateRole 更新角色（PUT /role/{id}，RoleDataRequest → 200 Role/409）。
// isDefault 透传既有值（复查 M2：更新不得改动默认角色标志）。
func (c *Client) UpdateRole(ctx context.Context, id, name, description string, isDefault bool) (*WGRole, error) {
	var out WGRole
	if err := c.do(ctx, http.MethodPut, "/role/"+id, roleDataRequest{Name: name, Description: description, IsDefault: isDefault}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteRole 删除角色（DELETE /role/{id} → 204/404）。
func (c *Client) DeleteRole(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/role/"+id, nil, nil)
}

// --- 目标（OpenAPI /targets，targets.rs）---

// ListTargets 读取全部目标（GET /targets → []Target）。
func (c *Client) ListTargets(ctx context.Context) ([]WGTarget, error) {
	var out []WGTarget
	if err := c.do(ctx, http.MethodGet, "/targets", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTarget 读取单个目标（GET /targets/{id} → 200 Target/404）。
func (c *Client) GetTarget(ctx context.Context, id string) (*WGTarget, error) {
	var out WGTarget
	if err := c.do(ctx, http.MethodGet, "/targets/"+id, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateTarget 创建目标（POST /targets，TargetDataRequest → 201 Target/409）。
func (c *Client) CreateTarget(ctx context.Context, req targetDataRequest) (*WGTarget, error) {
	var out WGTarget
	if err := c.do(ctx, http.MethodPost, "/targets", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateTarget 更新目标（PUT /targets/{id}，TargetDataRequest → 200/400/409）。
// 协议创建后不可变更（ProtocolChange → 400）；本平台目标恒为 SSH。
func (c *Client) UpdateTarget(ctx context.Context, id string, req targetDataRequest) (*WGTarget, error) {
	var out WGTarget
	if err := c.do(ctx, http.MethodPut, "/targets/"+id, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteTarget 删除目标（DELETE /targets/{id} → 204/404）。Warpgate 侧同事务
// 删除该目标 host:port 的 KnownHost 并关闭 ticket 准入会话（core targets.rs
// delete）；非 ticket 会话由 Adapter 显式关闭（teardown）。
func (c *Client) DeleteTarget(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/targets/"+id, nil, nil)
}

// --- 目标角色分配（OpenAPI /targets/{id}/roles）---

// ListTargetRoles 读取目标已分配角色（GET → []Role）。
func (c *Client) ListTargetRoles(ctx context.Context, targetID string) ([]WGRole, error) {
	var out []WGRole
	if err := c.do(ctx, http.MethodGet, "/targets/"+targetID+"/roles", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddTargetRole 分配目标角色（POST /targets/{id}/roles/{role_id} → 201/409）。
func (c *Client) AddTargetRole(ctx context.Context, targetID, roleID string) error {
	return c.do(ctx, http.MethodPost, "/targets/"+targetID+"/roles/"+roleID, nil, nil)
}

// DeleteTargetRole 撤销目标角色（DELETE .../{role_id} → 204/404）。
func (c *Client) DeleteTargetRole(ctx context.Context, targetID, roleID string) error {
	return c.do(ctx, http.MethodDelete, "/targets/"+targetID+"/roles/"+roleID, nil, nil)
}

// --- 用户角色分配（OpenAPI /users/{id}/roles）---

// ListUserRoles 读取用户已分配角色（GET → []UserRoleAssignmentResponse）。
func (c *Client) ListUserRoles(ctx context.Context, userID string) ([]WGUserRole, error) {
	var out []WGUserRole
	if err := c.do(ctx, http.MethodGet, "/users/"+userID+"/roles", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddUserRole 分配用户角色（POST /users/{id}/roles/{role_id}，expires_at=null
// 永久 → 201 UserRoleAssignmentResponse/409）。
func (c *Client) AddUserRole(ctx context.Context, userID, roleID string) error {
	return c.do(ctx, http.MethodPost, "/users/"+userID+"/roles/"+roleID, addUserRoleRequest{ExpiresAt: nil}, nil)
}

// DeleteUserRole 撤销用户角色（DELETE .../{role_id} → 204/404）。
func (c *Client) DeleteUserRole(ctx context.Context, userID, roleID string) error {
	return c.do(ctx, http.MethodDelete, "/users/"+userID+"/roles/"+roleID, nil, nil)
}

// --- SSH 已知主机密钥（OpenAPI /ssh/known-hosts，known_hosts_*.rs）---

// ListKnownHosts 读取全部已知主机密钥（GET → []SSHKnownHost）。
func (c *Client) ListKnownHosts(ctx context.Context) ([]WGKnownHost, error) {
	var out []WGKnownHost
	if err := c.do(ctx, http.MethodGet, "/ssh/known-hosts", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddKnownHost 登记已知主机密钥（POST，AddSshKnownHostRequest → 200 SSHKnownHost）。
// Warpgate 校验 key_type 与 OpenSSH 公钥合法性；不去重（Adapter 先比对避免重复）。
func (c *Client) AddKnownHost(ctx context.Context, host string, port int, keyType, keyBase64 string) (*WGKnownHost, error) {
	var out WGKnownHost
	if err := c.do(ctx, http.MethodPost, "/ssh/known-hosts",
		addKnownHostRequest{Host: host, Port: port, KeyType: keyType, KeyBase64: keyBase64}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteKnownHost 移除已知主机密钥（DELETE /ssh/known-hosts/{id} → 204/404）。
func (c *Client) DeleteKnownHost(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/ssh/known-hosts/"+id, nil, nil)
}

// --- 会话（OpenAPI /sessions，sessions_list.rs / sessions_detail.rs）---

// ListActiveSessions 读取全部活动会话（GET /sessions?active_only=true，分页
// 累加直至 total；limit 缺省 100）。用于目标撤下时定位相关会话。
func (c *Client) ListActiveSessions(ctx context.Context) ([]WGSession, error) {
	var out []WGSession
	const limit = 100
	offset := 0
	for {
		path := "/sessions?active_only=true&limit=" + strconv.Itoa(limit) + "&offset=" + strconv.Itoa(offset)
		var page wgSessionsPage
		if err := c.do(ctx, http.MethodGet, path, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		offset += len(page.Items)
		if len(page.Items) == 0 || uint64(offset) >= page.Total {
			break
		}
	}
	return out, nil
}

// CloseSession 终止会话（POST /sessions/{id}/close → 201/404）。404 表示
// 会话不存在或已结束（幂等视为已终止）。
func (c *Client) CloseSession(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/sessions/"+id+"/close", nil, nil)
}

// Ping 探测管理接口可达与认证（GET /roles，轻量）。用于 Warpgate 健康上报。
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.ListRoles(ctx)
	return err
}
