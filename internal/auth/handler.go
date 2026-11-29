package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"golang.org/x/oauth2"

	"github.com/turingkeystone/fornax/internal/store"
)

// Handler 提供身份与会话 HTTP 端点（路径与错误映射见 docs/specs/F03-identity.md）：
//
//	GET  /api/auth/login    发起 OIDC 登录（302 至授权端点）
//	GET  /api/auth/callback OIDC 回调（code 交换、用户 upsert、建立会话）
//	POST /api/auth/logout   登出（撤销会话、清除 Cookie；CSRF 防护）
//	GET  /api/auth/me       当前身份（需会话）
type Handler struct {
	cfg             Config
	provider        *provider
	users           userAPI
	store           *store.Store
	publicOrigin    string
	bootstrapAdmins []BootstrapAdminEntry
	log             *slog.Logger
}

// NewHandler 校验配置、运行 OIDC discovery 并构建端点处理器。
// discovery 失败或必需配置缺失时返回错误（调用方应启动失败）。
func NewHandler(ctx context.Context, cfg Config, st *store.Store) (*Handler, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("auth: store 不能为空")
	}
	// 自举清单启动时解析一次（配置变更重启生效）；非法清单启动失败。
	bootstrapAdmins, err := ParseBootstrapAdmins(cfg.BootstrapAdminSubjects)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{Timeout: cfg.HTTPTimeout}
	p, err := newProvider(ctx, cfg, httpClient)
	if err != nil {
		return nil, err
	}
	return &Handler{
		cfg:             cfg,
		provider:        p,
		users:           newZitadelUserAPI(cfg.Issuer, cfg.ServicePAT, httpClient),
		store:           st,
		publicOrigin:    cfg.publicOrigin(),
		bootstrapAdmins: bootstrapAdmins,
		log:             slog.Default(),
	}, nil
}

// Register 在 mux 上挂载 auth 路由（Go 1.22+ ServeMux 方法匹配）。
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/login", h.handleLogin)
	mux.HandleFunc("GET /api/auth/callback", h.handleCallback)
	mux.Handle("POST /api/auth/logout", h.CSRFProtect(http.HandlerFunc(h.handleLogout)))
	mux.Handle("GET /api/auth/me", h.RequireSession(http.HandlerFunc(h.handleMe)))
}

// --- 错误响应 ---

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{Error: errorDetail{Code: code, Message: message}})
}

// WriteError 以统一 JSON 错误格式写响应（F03 规格 §3），
// 供后续功能（F04 授权等）的 HTTP 层复用，保持全站错误格式一致。
func WriteError(w http.ResponseWriter, status int, code, message string) {
	writeError(w, status, code, message)
}

// --- 端点 ---

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	authURL, err := h.provider.loginURL()
	if err != nil {
		h.log.ErrorContext(r.Context(), "生成授权请求失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}
	// R2：下发与本次 state 绑定的临时 Cookie，回调时校验一致，
	// 防止攻击者以自己账号取得的 state+code 诱导受害者浏览器登录（登录 CSRF）。
	u, err := url.Parse(authURL)
	if err != nil {
		h.log.ErrorContext(r.Context(), "解析授权 URL 失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}
	h.setLoginFlowCookie(w, loginFlowBinding(u.Query().Get("state")), int(h.cfg.LoginFlowTTL.Seconds()))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

// idpErrorPattern 限定可回显的 IdP 错误码字符集，避免反射任意输入。
var idpErrorPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func (h *Handler) handleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	if idpErr := q.Get("error"); idpErr != "" {
		if !idpErrorPattern.MatchString(idpErr) {
			idpErr = "unknown"
		}
		writeError(w, http.StatusBadRequest, "authorization_error", "身份提供方返回错误: "+idpErr)
		return
	}
	state, code := q.Get("state"), q.Get("code")
	if state == "" || code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "缺少 state 或 code 参数")
		return
	}

	// R2：回调必须携带 login 下发给发起浏览器的绑定 Cookie 且与 state 一致；
	// 缺失或不匹配按无效 state 拒绝（不区分原因），且不消费服务端 state。
	if c, err := r.Cookie(loginFlowCookieName); err != nil || c.Value != loginFlowBinding(state) {
		writeError(w, http.StatusBadRequest, "invalid_state", exchangeErrorMessage("invalid_state"))
		return
	}
	// 绑定一次性：state 即将被消费，无论后续交换成败均清除绑定 Cookie。
	h.setLoginFlowCookie(w, "", -1)

	tokens, err := h.provider.exchange(ctx, state, code)
	if err != nil {
		status, ecode := classifyExchangeError(err)
		if status >= 500 {
			h.log.ErrorContext(ctx, "code 交换失败", "error", err)
		}
		writeError(w, status, ecode, exchangeErrorMessage(ecode))
		return
	}
	claims := tokens.IDTokenClaims

	user, err := h.syncUser(ctx, claims.GetIssuer(), claims.GetSubject())
	if err != nil {
		if errors.Is(err, errUsernameSyncUnavailable) {
			writeError(w, http.StatusBadGateway, "username_sync_failed", "用户名同步失败，请稍后重试")
			return
		}
		h.log.ErrorContext(ctx, "用户登记失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}

	// F19-fix：首任平台管理员自举。身份命中部署清单且尚无 platform_admin
	// 授权时，同事务授予并写 bootstrap_admin 审计（幂等，见 bootstrap.go）。
	// 失败则本次登录失败（500）、不发放会话，下次登录重试。
	if h.bootstrapAdminMatches(claims.GetIssuer(), claims.GetSubject()) {
		granted, err := h.store.BootstrapPlatformAdmin(ctx, user.ID)
		if err != nil {
			h.log.ErrorContext(ctx, "首管理员自举失败", "error", err, "user_id", user.ID.String())
			writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
			return
		}
		if granted {
			h.log.InfoContext(ctx, "自举清单授予 platform_admin", "user_id", user.ID.String())
		}
	}

	token, hash, err := newSessionToken()
	if err != nil {
		h.log.ErrorContext(ctx, "生成会话令牌失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}
	if _, err := h.store.CreateSession(ctx, user.ID, hash, h.cfg.SessionTTL); err != nil {
		h.log.ErrorContext(ctx, "创建会话失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
		return
	}
	h.setSessionCookie(w, token, int(h.cfg.SessionTTL.Seconds()))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, defaultLoginRedirect, http.StatusFound)
}

// errUsernameSyncUnavailable 表示新用户首次登录且用户名同步失败（登录拒绝）。
var errUsernameSyncUnavailable = errors.New("auth: 用户名同步不可用")

// syncUser 经 User API v2 取原始用户名并 upsert 用户（内部 UUID 稳定）。
// 降级语义（规格 §4）：同步失败时，已有用户沿用库内用户名继续登录；
// 新用户无法确定用户名，拒绝登录（502）。
func (h *Handler) syncUser(ctx context.Context, issuer, subject string) (store.User, error) {
	username, syncErr := h.users.usernameByID(ctx, subject)
	if syncErr == nil {
		return h.store.UpsertUser(ctx, issuer, subject, username)
	}
	h.log.WarnContext(ctx, "用户名同步失败，尝试降级", "error", syncErr)
	existing, err := h.store.UserByIdentity(ctx, issuer, subject)
	if err == nil {
		return existing, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return store.User{}, errUsernameSyncUnavailable
	}
	return store.User{}, err
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	// 幂等登出：无论会话是否有效，均清除 Cookie 并返回 204。
	if cookie, err := r.Cookie(h.cfg.CookieName); err == nil && cookie.Value != "" {
		sum := sha256.Sum256([]byte(cookie.Value))
		sess, err := h.store.SessionByTokenHash(r.Context(), sum[:])
		// R4：数据库错误不得静默吞没——会话未撤销时不能宣称登出成功
		// （规格 §3 内部错误 → 500）；ErrNotFound 保持幂等跳过。
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			h.log.ErrorContext(r.Context(), "查询会话失败", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
			return
		}
		if err == nil {
			if err := h.store.RevokeSession(r.Context(), sess.ID); err != nil &&
				!errors.Is(err, store.ErrNotFound) {
				h.log.ErrorContext(r.Context(), "撤销会话失败", "error", err)
				writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
				return
			}
		}
	}
	h.setSessionCookie(w, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

type meResponse struct {
	UserID           string `json:"user_id"`
	Username         string `json:"username"`
	SessionExpiresAt string `json:"session_expires_at"`
}

func (h *Handler) handleMe(w http.ResponseWriter, r *http.Request) {
	id, ok := IdentityFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(meResponse{
		UserID:           id.UserID.String(),
		Username:         id.Username,
		SessionExpiresAt: id.SessionExpiresAt.UTC().Format(time.RFC3339),
	})
}

// --- 错误分类 ---

// classifyExchangeError 把 code 交换/核验错误映射为 HTTP 状态与错误码（规格 §3）：
// state 无效 → 400；token 端点拒绝/网络失败/缺 id_token → 502；
// 其余（ID Token 核验失败）→ 401。
func classifyExchangeError(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalidState):
		return http.StatusBadRequest, "invalid_state"
	case errors.Is(err, rp.ErrMissingIDToken):
		return http.StatusBadGateway, "code_exchange_failed"
	}
	var retrieveErr *oauth2.RetrieveError
	var urlErr *url.Error
	if errors.As(err, &retrieveErr) || errors.As(err, &urlErr) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return http.StatusBadGateway, "code_exchange_failed"
	}
	return http.StatusUnauthorized, "id_token_invalid"
}

func exchangeErrorMessage(code string) string {
	switch code {
	case "invalid_state":
		return "登录流程无效或已过期，请重新登录"
	case "code_exchange_failed":
		return "身份提供方令牌交换失败"
	default:
		return "ID Token 核验失败"
	}
}
