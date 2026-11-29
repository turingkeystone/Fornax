package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// ErrUnauthenticated 表示请求未携带有效会话（缺失、未知、过期、已撤销）。
var ErrUnauthenticated = errors.New("auth: 未认证")

// Identity 是注入请求上下文的已认证身份。
type Identity struct {
	UserID           uuid.UUID
	Username         string
	SessionID        uuid.UUID
	SessionExpiresAt time.Time
}

type identityKey struct{}

// IdentityFromContext 取出中间件注入的身份；未认证时 ok=false。
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// newSessionToken 生成 256 位随机会话令牌（base64url，43 字符）及其 SHA-256 哈希。
// 明文令牌只写入浏览器 Cookie，数据库只存哈希。
func newSessionToken() (token string, hash []byte, err error) {
	token, err = randomToken(32)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256([]byte(token))
	return token, sum[:], nil
}

// authenticate 按 Cookie 中的令牌解析会话：查哈希 → 校验撤销/过期 →
// 更新最近使用时间 → 加载用户。过期判定使用本机时钟（与数据库时钟偏差
// 应经 NTP 控制在秒级；会话 TTL 为小时级，偏差影响可忽略）。
func (h *Handler) authenticate(ctx context.Context, r *http.Request) (Identity, error) {
	cookie, err := r.Cookie(h.cfg.CookieName)
	if err != nil || cookie.Value == "" {
		return Identity{}, ErrUnauthenticated
	}
	sum := sha256.Sum256([]byte(cookie.Value))
	sess, err := h.store.SessionByTokenHash(ctx, sum[:])
	if errors.Is(err, store.ErrNotFound) {
		return Identity{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, fmt.Errorf("auth: 查询会话: %w", err)
	}
	if sess.RevokedAt != nil || !time.Now().Before(sess.ExpiresAt) {
		return Identity{}, ErrUnauthenticated
	}
	if err := h.store.TouchSession(ctx, sess.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Identity{}, ErrUnauthenticated
		}
		return Identity{}, fmt.Errorf("auth: 更新会话: %w", err)
	}
	user, err := h.store.UserByID(ctx, sess.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return Identity{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, fmt.Errorf("auth: 加载用户: %w", err)
	}
	return Identity{
		UserID:           user.ID,
		Username:         user.Username,
		SessionID:        sess.ID,
		SessionExpiresAt: sess.ExpiresAt,
	}, nil
}

// setSessionCookie 写入会话 Cookie：HttpOnly + SameSite=Lax，Path=/；
// Secure 由公开基址 scheme 决定（https → true，http → false，F19 入口形态变更）。
// maxAge 为秒；maxAge<0 时删除 Cookie。
func (h *Handler) setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.CookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cfg.cookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

// loginFlowCookieName 是登录流程 state 的浏览器绑定临时 Cookie 名
// （复查应修项 R2，防登录 CSRF/会话固定类攻击）。
const loginFlowCookieName = "fornax_login_flow"

// loginFlowBinding 计算 state 的绑定值（SHA-256 hex）：Cookie 不落原始 state。
func loginFlowBinding(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

// setLoginFlowCookie 写入/清除 state 绑定 Cookie：HttpOnly +
// SameSite=Lax（IdP 跨站顶层 GET 重定向可携带），Path 限于 /api/auth；
// Secure 由公开基址 scheme 决定（同会话 Cookie）。
// value 为绑定值；maxAge<0 时以空值删除。
func (h *Handler) setLoginFlowCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     loginFlowCookieName,
		Value:    value,
		Path:     "/api/auth",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cfg.cookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}
