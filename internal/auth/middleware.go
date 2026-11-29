package auth

import (
	"context"
	"errors"
	"net/http"
)

// RequireSession 是认证中间件：从 Cookie 解析会话并向上下文注入身份；
// 未认证（缺失/未知/过期/已撤销）返回 401。
func (h *Handler) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := h.authenticate(r.Context(), r)
		if err != nil {
			if errors.Is(err, ErrUnauthenticated) {
				writeError(w, http.StatusUnauthorized, "unauthenticated", "未认证或会话已失效")
				return
			}
			h.log.ErrorContext(r.Context(), "会话解析失败", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "内部错误")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}

// CSRFProtect 是 CSRF 防护中间件，与 SameSite=Lax Cookie 叠加：
// 非安全方法（非 GET/HEAD/OPTIONS）必须携带与配置公开来源完全一致的 Origin 头，
// 缺失或不匹配一律 403。面板浏览器请求总是携带 Origin；
// 跨站请求即使绕过 SameSite 也无法伪造匹配的 Origin。
func (h *Handler) CSRFProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Origin") != h.publicOrigin {
			writeError(w, http.StatusForbidden, "csrf_origin_mismatch", "请求来源校验失败")
			return
		}
		next.ServeHTTP(w, r)
	})
}
