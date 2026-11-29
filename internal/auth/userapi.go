package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// userAPI 提供 ZITADEL 原始用户名查询（设计 §7.1）。
type userAPI interface {
	usernameByID(ctx context.Context, userID string) (string, error)
}

// zitadelUserAPI 经 ZITADEL User API v2 GetUserByID 查询用户名。
// 官方 REST 映射（v4.20.5 文档核对，见 docs/specs/F03-identity.md §6）：
// GET {issuer}/v2/users/{userId}，Authorization: Bearer <服务用户 PAT>。
// PAT 只经配置注入；错误与日志绝不包含 PAT 值。
type zitadelUserAPI struct {
	baseURL string
	pat     string
	client  *http.Client
}

func newZitadelUserAPI(issuer, pat string, client *http.Client) *zitadelUserAPI {
	return &zitadelUserAPI{baseURL: strings.TrimSuffix(issuer, "/"), pat: pat, client: client}
}

// getUserByIDResponse 只解码所需字段：user.username（v2 顶层字段），
// 兼容旧版 user.human.username。
type getUserByIDResponse struct {
	User struct {
		Username string `json:"username"`
		Human    struct {
			Username string `json:"username"`
		} `json:"human"`
	} `json:"user"`
}

func (a *zitadelUserAPI) usernameByID(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", fmt.Errorf("auth: 用户 ID 不能为空")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		a.baseURL+"/v2/users/"+url.PathEscape(userID), nil)
	if err != nil {
		return "", fmt.Errorf("auth: 构造用户查询请求: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+a.pat)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		// url.Error 会包含 URL（不含 PAT，PAT 在请求头），可安全包装。
		return "", fmt.Errorf("auth: 用户查询请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("auth: 用户查询接口返回状态 %d", resp.StatusCode)
	}
	var out getUserByIDResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("auth: 解析用户查询响应: %w", err)
	}
	username := out.User.Username
	if username == "" {
		username = out.User.Human.Username
	}
	if username == "" {
		return "", fmt.Errorf("auth: 用户查询响应缺少用户名")
	}
	return username, nil
}
