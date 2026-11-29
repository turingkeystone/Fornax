// Package proxy 解析可信反向代理转发的请求来源（F19 入口形态变更：
// 面板 TLS 由部署者自备的外部反代终止）。只有 RemoteAddr 落在配置可信
// 网段内的请求才允许影响 X-Forwarded-* 解析；其余请求的转发头一律忽略
// 并从请求头删除（防下游误用），防止伪造头绕过来源校验。
//
// 本中间件只包裹面板 HTTP 监听；enrollment/管理/internal 入口为直连 TLS
// 或内部网络，不套用。
package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// ParseTrustedProxies 解析逗号或空格分隔的可信反代网段清单：CIDR 原样接受，
// 裸 IPv4 补 /32、裸 IPv6 补 /128。空串返回空切片（不信任任何反代）；
// 任一项非法即返回错误（fail-fast）。
func ParseTrustedProxies(s string) ([]*net.IPNet, error) {
	items := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	var nets []*net.IPNet
	for _, item := range items {
		if strings.Contains(item, "/") {
			_, n, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("proxy: 可信反代网段非法: %q", item)
			}
			nets = append(nets, n)
			continue
		}
		ip := net.ParseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("proxy: 可信反代地址非法: %q", item)
		}
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return nets, nil
}

// Config 是面板入口的可信反代配置（仅两项：外部域名与可信网段）。
type Config struct {
	// ExternalURL 为外部公开访问基址（如 https://panel.example.com，可带端口）。
	// 非空时校验有效 host（去端口）与其 host 一致，不一致返回 421；
	// /healthz 豁免（compose healthcheck 以 127.0.0.1 探活）。空 = 不校验。
	ExternalURL string
	// TrustedProxies 为可信反代网段；空 = 不信任任何反代（忽略全部转发头）。
	TrustedProxies []*net.IPNet
}

type ctxKey struct{}

type result struct {
	clientIP net.IP
	scheme   string
	host     string
}

// ClientIP 取出中间件解析的客户端 IP；未经中间件注入时返回 nil。
func ClientIP(ctx context.Context) net.IP {
	if v, ok := ctx.Value(ctxKey{}).(result); ok {
		return v.clientIP
	}
	return nil
}

// Scheme 取出有效协议（http/https）；未经中间件注入时返回空串。
func Scheme(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKey{}).(result); ok {
		return v.scheme
	}
	return ""
}

// EffectiveHost 取出有效 Host（可带端口）；未经中间件注入时返回空串。
func EffectiveHost(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKey{}).(result); ok {
		return v.host
	}
	return ""
}

// Middleware 包裹面板 HTTP 处理器：解析可信转发头、校验外部域名，
// 结果写入请求上下文（不改写 r.RemoteAddr，避免影响下游语义）。
func (c Config) Middleware(next http.Handler) http.Handler {
	var externalHost string
	if c.ExternalURL != "" {
		if u, err := url.Parse(c.ExternalURL); err == nil {
			externalHost = u.Hostname()
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := c.resolve(r)
		if externalHost != "" && r.URL.Path != "/healthz" &&
			!strings.EqualFold(hostWithoutPort(res.host), externalHost) {
			writeError(w, http.StatusMisdirectedRequest, "host_mismatch", "请求 Host 与配置的外部域名不一致")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, res)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// resolve 计算客户端 IP/协议/有效 Host。不可信来源的转发头在此删除。
func (c Config) resolve(r *http.Request) result {
	remoteIP := remoteAddrIP(r.RemoteAddr)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	res := result{clientIP: remoteIP, scheme: scheme, host: r.Host}
	if !containsIP(c.TrustedProxies, remoteIP) {
		// 不可信来源：完全忽略并删除转发头，防下游误用。
		r.Header.Del("X-Forwarded-For")
		r.Header.Del("X-Forwarded-Proto")
		r.Header.Del("X-Forwarded-Host")
		r.Header.Del("X-Forwarded-Port")
		return res
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if ip, ok := clientFromXFF(xff, c.TrustedProxies); ok {
			res.clientIP = ip
		}
	}
	if xfp := r.Header.Get("X-Forwarded-Proto"); xfp != "" {
		for _, v := range strings.Split(xfp, ",") {
			v = strings.ToLower(strings.TrimSpace(v))
			if v == "http" || v == "https" {
				res.scheme = v
				break
			}
		}
	}
	if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
		if v := strings.TrimSpace(strings.SplitN(xfh, ",", 2)[0]); v != "" {
			res.host = v
		}
	}
	return res
}

// clientFromXFF 从右向左跳过落在可信网段内的地址，第一个不可信地址即客户端 IP；
// 全部可信取最左；遇到非法 IP 立即停止并回退（ok=false，调用方用 RemoteAddr）。
func clientFromXFF(xff string, trusted []*net.IPNet) (net.IP, bool) {
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := normalizeIP(net.ParseIP(strings.TrimSpace(parts[i])))
		if ip == nil {
			return nil, false
		}
		if !containsIP(trusted, ip) {
			return ip, true
		}
		if i == 0 {
			return ip, true // 全部可信：取最左。
		}
	}
	return nil, false
}

func remoteAddrIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return normalizeIP(net.ParseIP(host))
}

// normalizeIP 将 IPv4-mapped IPv6（::ffff:a.b.c.d）归一为 IPv4，
// 保证能与 IPv4 网段匹配。
func normalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func containsIP(nets []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// hostWithoutPort 去掉 host 的端口部分（兼容裸 IPv6 字面量 [::1]）。
func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

// writeError 与既有全站 JSON 错误格式一致（F03 规格 §3）。
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{Error: errorDetail{Code: code, Message: message}})
}
