package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) []*net.IPNet {
	t.Helper()
	nets, err := ParseTrustedProxies(s)
	if err != nil {
		t.Fatalf("ParseTrustedProxies(%q): %v", s, err)
	}
	return nets
}

func TestParseTrustedProxies(t *testing.T) {
	if nets := mustParse(t, ""); len(nets) != 0 {
		t.Fatalf("空串应返回空切片，得到 %v", nets)
	}
	if nets := mustParse(t, "  , \t "); len(nets) != 0 {
		t.Fatalf("纯分隔符应返回空切片，得到 %v", nets)
	}
	nets := mustParse(t, "127.0.0.1/32, ::1/128 10.0.0.0/8")
	if len(nets) != 3 {
		t.Fatalf("应解析 3 项，得到 %d", len(nets))
	}
	if nets[0].String() != "127.0.0.1/32" || nets[1].String() != "::1/128" || nets[2].String() != "10.0.0.0/8" {
		t.Fatalf("CIDR 解析不符: %v %v %v", nets[0], nets[1], nets[2])
	}
	// 裸 IP：IPv4 补 /32、IPv6 补 /128。
	nets = mustParse(t, "192.168.1.5,2001:db8::1")
	if len(nets) != 2 || nets[0].String() != "192.168.1.5/32" || nets[1].String() != "2001:db8::1/128" {
		t.Fatalf("裸 IP 补掩码不符: %v", nets)
	}
	for _, bad := range []string{"abc", "10.0.0.0/33", "10.0.0.1/32,not-an-ip", "300.1.2.3", "10.0.0.0/", "::1/129"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Fatalf("非法项 %q 应 fail-fast 报错", bad)
		}
	}
}

// capture 记录中间件注入的上下文取值与下游看到的请求头/RemoteAddr。
type capture struct {
	clientIP   net.IP
	scheme     string
	host       string
	remoteAddr string
	headers    http.Header
	called     bool
}

func runMiddleware(t *testing.T, c Config, r *http.Request) (*capture, *httptest.ResponseRecorder) {
	t.Helper()
	cap := &capture{}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.called = true
		cap.clientIP = ClientIP(r.Context())
		cap.scheme = Scheme(r.Context())
		cap.host = EffectiveHost(r.Context())
		cap.remoteAddr = r.RemoteAddr
		cap.headers = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	c.Middleware(next).ServeHTTP(rec, r)
	return cap, rec
}

func newReq(remoteAddr, host string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://"+host+"/some/path", nil)
	r.RemoteAddr = remoteAddr
	r.Host = host
	return r
}

func TestUntrustedIgnoresAndStripsForwardedHeaders(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32")}
	r := newReq("203.0.113.9:1234", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "evil.example.com")
	r.Header.Set("X-Forwarded-Port", "443")
	cap, rec := runMiddleware(t, c, r)
	if rec.Code != http.StatusOK || !cap.called {
		t.Fatalf("不可信请求应放行（忽略转发头），得到 %d", rec.Code)
	}
	if cap.clientIP.String() != "203.0.113.9" {
		t.Fatalf("客户端 IP 应为 RemoteAddr，得到 %v", cap.clientIP)
	}
	if cap.scheme != "http" || cap.host != "panel.example.com" {
		t.Fatalf("scheme/host 应取直连值，得到 %s %s", cap.scheme, cap.host)
	}
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port"} {
		if cap.headers.Get(h) != "" {
			t.Fatalf("不可信请求的 %s 应被删除，下游仍见 %q", h, cap.headers.Get(h))
		}
	}
	if cap.remoteAddr != "203.0.113.9:1234" {
		t.Fatalf("不得改写 RemoteAddr，得到 %s", cap.remoteAddr)
	}
}

func TestNoTrustedProxiesIgnoresEvenLoopback(t *testing.T) {
	c := Config{}
	r := newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("X-Forwarded-Proto", "https")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "127.0.0.1" || cap.scheme != "http" {
		t.Fatalf("缺省不信任任何反代，得到 %v %s", cap.clientIP, cap.scheme)
	}
}

func TestTrustedSingleHop(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32,::1/128")}
	r := newReq("127.0.0.1:5000", "127.0.0.1:8080")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "panel.example.com:8443")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "203.0.113.7" || cap.scheme != "https" || cap.host != "panel.example.com:8443" {
		t.Fatalf("可信单跳解析不符: %v %s %s", cap.clientIP, cap.scheme, cap.host)
	}
}

func TestTrustedMultiLayerXFF(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32,10.0.0.0/8")}
	r := newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 10.1.2.3, 127.0.0.1")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "203.0.113.7" {
		t.Fatalf("多层 XFF 应取第一个不可信地址，得到 %v", cap.clientIP)
	}
}

func TestTrustedAllTrustedXFFTakesLeftmost(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32,10.0.0.0/8")}
	r := newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "10.1.2.3, 127.0.0.1")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "10.1.2.3" {
		t.Fatalf("全可信 XFF 应取最左，得到 %v", cap.clientIP)
	}
}

func TestTrustedInvalidXFFFallsBackToRemoteAddr(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32")}
	// 右侧非法：立即停止，回退 RemoteAddr（不继续信任左侧）。
	r := newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "203.0.113.7, not-an-ip")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "127.0.0.1" {
		t.Fatalf("非法 XFF 应回退 RemoteAddr，得到 %v", cap.clientIP)
	}
	// 右侧合法不可信、左侧非法：取右侧合法值（左侧不再被读取）。
	r = newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "not-an-ip, 203.0.113.7")
	cap, _ = runMiddleware(t, c, r)
	if cap.clientIP.String() != "203.0.113.7" {
		t.Fatalf("应从右向左取第一个合法不可信地址，得到 %v", cap.clientIP)
	}
	// 缺失 XFF：RemoteAddr。
	r = newReq("127.0.0.1:5000", "panel.example.com")
	cap, _ = runMiddleware(t, c, r)
	if cap.clientIP.String() != "127.0.0.1" {
		t.Fatalf("缺失 XFF 应取 RemoteAddr，得到 %v", cap.clientIP)
	}
}

func TestIPv4MappedMatchesIPv4Net(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32")}
	r := newReq("[::ffff:127.0.0.1]:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "203.0.113.7" {
		t.Fatalf("IPv4-mapped 环回应在可信网段内，得到 %v", cap.clientIP)
	}
	// XFF 中的 IPv4-mapped 地址同样归一匹配。
	r = newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "203.0.113.7, ::ffff:127.0.0.1")
	cap, _ = runMiddleware(t, c, r)
	if cap.clientIP.String() != "203.0.113.7" {
		t.Fatalf("XFF IPv4-mapped 可信地址应被跳过，得到 %v", cap.clientIP)
	}
}

func TestBareIPTrustedConfig(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "192.168.10.20")}
	r := newReq("192.168.10.20:40000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	cap, _ := runMiddleware(t, c, r)
	if cap.clientIP.String() != "203.0.113.7" {
		t.Fatalf("裸 IP 配置应按 /32 信任，得到 %v", cap.clientIP)
	}
	// 同网段其它地址不信任。
	r = newReq("192.168.10.21:40000", "panel.example.com")
	r.Header.Set("X-Forwarded-For", "198.51.100.9")
	cap, _ = runMiddleware(t, c, r)
	if cap.clientIP.String() != "192.168.10.21" {
		t.Fatalf("裸 IP /32 之外的地址不应信任，得到 %v", cap.clientIP)
	}
}

func TestXForwardedProtoParsing(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32")}
	cases := []struct {
		xfp  string
		want string
	}{
		{"https", "https"},
		{"https, http", "https"},
		{"ftp, https", "https"},
		{"ftp", "http"},
		{"", "http"},
		{"HTTPS", "https"},
	}
	for _, tc := range cases {
		r := newReq("127.0.0.1:5000", "panel.example.com")
		if tc.xfp != "" {
			r.Header.Set("X-Forwarded-Proto", tc.xfp)
		}
		cap, _ := runMiddleware(t, c, r)
		if cap.scheme != tc.want {
			t.Fatalf("XFP %q 期望 %s，得到 %s", tc.xfp, tc.want, cap.scheme)
		}
	}
	// 无 XFP 时按 r.TLS 判定。
	r := newReq("127.0.0.1:5000", "panel.example.com")
	r.TLS = &tls.ConnectionState{}
	cap, _ := runMiddleware(t, c, r)
	if cap.scheme != "https" {
		t.Fatalf("直连 TLS 应为 https，得到 %s", cap.scheme)
	}
}

func TestXForwardedHostLeftmost(t *testing.T) {
	c := Config{TrustedProxies: mustParse(t, "127.0.0.1/32")}
	r := newReq("127.0.0.1:5000", "127.0.0.1:8080")
	r.Header.Set("X-Forwarded-Host", "panel.example.com:8443, inner.local")
	cap, _ := runMiddleware(t, c, r)
	if cap.host != "panel.example.com:8443" {
		t.Fatalf("XFH 应取最左值，得到 %s", cap.host)
	}
}

func TestExternalHostMismatch421(t *testing.T) {
	c := Config{
		ExternalURL:    "https://panel.example.com",
		TrustedProxies: mustParse(t, "127.0.0.1/32"),
	}
	// 可信反代但伪造 XFH。
	r := newReq("127.0.0.1:5000", "panel.example.com")
	r.Header.Set("X-Forwarded-Host", "evil.example.com")
	_, rec := runMiddleware(t, c, r)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("host 不匹配应 421，得到 %d", rec.Code)
	}
	var body errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("421 应为 JSON 错误体: %v", err)
	}
	if body.Error.Code != "host_mismatch" {
		t.Fatalf("错误码应为 host_mismatch，得到 %s", body.Error.Code)
	}
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("错误体 Content-Type 不符: %s", rec.Header().Get("Content-Type"))
	}
	// 不可信直连 Host 不匹配同样 421。
	r = newReq("203.0.113.9:1234", "evil.example.com")
	_, rec = runMiddleware(t, c, r)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("直连 host 不匹配应 421，得到 %d", rec.Code)
	}
	// 匹配（含端口剥离、大小写）放行。
	for _, host := range []string{"panel.example.com", "panel.example.com:9999", "PANEL.EXAMPLE.COM"} {
		r = newReq("203.0.113.9:1234", host)
		_, rec = runMiddleware(t, c, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("host %s 应匹配放行，得到 %d", host, rec.Code)
		}
	}
	// ExternalURL 带端口时只比较 host。
	c.ExternalURL = "https://panel.example.com:8443"
	r = newReq("127.0.0.1:5000", "other.example.com")
	r.Header.Set("X-Forwarded-Host", "panel.example.com:443")
	_, rec = runMiddleware(t, c, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("去端口后 host 一致应放行，得到 %d", rec.Code)
	}
	// 未配置 ExternalURL 不校验。
	c2 := Config{TrustedProxies: mustParse(t, "127.0.0.1/32")}
	r = newReq("203.0.113.9:1234", "anything.example.com")
	_, rec = runMiddleware(t, c2, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("未配置外部域名不应校验 host，得到 %d", rec.Code)
	}
}

func TestHealthzExemptFromHostCheck(t *testing.T) {
	c := Config{ExternalURL: "https://panel.example.com"}
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Host = "127.0.0.1:8080"
	cap, rec := runMiddleware(t, c, r)
	if rec.Code != http.StatusOK || !cap.called {
		t.Fatalf("/healthz 应豁免 host 校验，得到 %d", rec.Code)
	}
}

func TestContextAccessorsWithoutMiddleware(t *testing.T) {
	ctx := context.Background()
	if ClientIP(ctx) != nil || Scheme(ctx) != "" || EffectiveHost(ctx) != "" {
		t.Fatal("未注入时取值应为零值")
	}
}

func TestUntrustedSchemeFromTLS(t *testing.T) {
	c := Config{}
	r := newReq("203.0.113.9:1234", "panel.example.com")
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("X-Forwarded-Proto", "http")
	cap, _ := runMiddleware(t, c, r)
	if cap.scheme != "https" {
		t.Fatalf("不可信请求 scheme 应按 r.TLS 判定，得到 %s", cap.scheme)
	}
	if !strings.EqualFold(cap.host, "panel.example.com") {
		t.Fatalf("不可信请求 host 应取 r.Host，得到 %s", cap.host)
	}
}
