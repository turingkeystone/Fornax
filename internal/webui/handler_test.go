package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// testFS 为注入夹具：index.html + 带哈希 assets 产物 + 普通文件 + 目录。
func testFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":           &fstest.MapFile{Data: []byte("<html>panel</html>")},
		"assets/app-abc123.js": &fstest.MapFile{Data: []byte("console.log(1)")},
		"assets/style-def.css": &fstest.MapFile{Data: []byte("body{}")},
		"favicon.ico":          &fstest.MapFile{Data: []byte{0x00, 0x01}},
		"robots.txt":           &fstest.MapFile{Data: []byte("User-agent: *")},
		"sub/page.txt":         &fstest.MapFile{Data: []byte("page")},
		".gitkeep":             &fstest.MapFile{Data: nil},
	}
}

func doRequest(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestSPAFallback(t *testing.T) {
	h := newHandler(testFS())
	for _, target := range []string{"/", "/nodes", "/nodes/abc/detail", "/some/deep/link"} {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s 应 200（SPA fallback），得到 %d", target, rec.Code)
		}
		if rec.Body.String() != "<html>panel</html>" {
			t.Fatalf("GET %s 应服务 index.html，得到 %q", target, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("GET %s Content-Type 不符: %s", target, ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("GET %s index.html 应 no-cache，得到 %s", target, cc)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("Referrer-Policy") != "strict-origin-when-cross-origin" {
			t.Fatalf("GET %s 安全头缺失: %v", target, rec.Header())
		}
	}
}

func TestRealFileHit(t *testing.T) {
	h := newHandler(testFS())
	rec := doRequest(t, h, http.MethodGet, "/assets/app-abc123.js")
	if rec.Code != http.StatusOK || rec.Body.String() != "console.log(1)" {
		t.Fatalf("真实文件应命中，得到 %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Fatalf("js MIME 不符: %s", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=2592000, immutable" {
		t.Fatalf("/assets/ 缓存头不符: %s", cc)
	}
	// 非哈希文件 no-cache。
	rec = doRequest(t, h, http.MethodGet, "/robots.txt")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("非哈希文件应 no-cache，得到 %d %s", rec.Code, rec.Header().Get("Cache-Control"))
	}
}

func TestMIMETypes(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("x")},
		"a.js":       &fstest.MapFile{Data: []byte("x")},
		"a.mjs":      &fstest.MapFile{Data: []byte("x")},
		"a.css":      &fstest.MapFile{Data: []byte("x")},
		"a.json":     &fstest.MapFile{Data: []byte("x")},
		"a.svg":      &fstest.MapFile{Data: []byte("x")},
		"a.png":      &fstest.MapFile{Data: []byte("x")},
		"a.jpg":      &fstest.MapFile{Data: []byte("x")},
		"a.ico":      &fstest.MapFile{Data: []byte("x")},
		"a.woff":     &fstest.MapFile{Data: []byte("x")},
		"a.woff2":    &fstest.MapFile{Data: []byte("x")},
		"a.ttf":      &fstest.MapFile{Data: []byte("x")},
		"a.map":      &fstest.MapFile{Data: []byte("x")},
		"a.txt":      &fstest.MapFile{Data: []byte("x")},
		"a.wasm":     &fstest.MapFile{Data: []byte("x")},
		"a.unknown":  &fstest.MapFile{Data: []byte("x")},
	}
	want := map[string]string{
		"/a.js": "text/javascript; charset=utf-8", "/a.mjs": "text/javascript; charset=utf-8",
		"/a.css": "text/css; charset=utf-8", "/a.json": "application/json; charset=utf-8",
		"/a.svg": "image/svg+xml", "/a.png": "image/png", "/a.jpg": "image/jpeg",
		"/a.ico": "image/x-icon", "/a.woff": "font/woff", "/a.woff2": "font/woff2",
		"/a.ttf": "font/ttf", "/a.map": "application/json; charset=utf-8",
		"/a.txt": "text/plain; charset=utf-8", "/a.wasm": "application/wasm",
		"/a.unknown": "application/octet-stream",
	}
	h := newHandler(fsys)
	for target, ct := range want {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ct {
			t.Fatalf("GET %s 期望 %s，得到 %d %s", target, ct, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}

func TestMethodNotAllowed(t *testing.T) {
	h := newHandler(testFS())
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := doRequest(t, h, method, "/")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s / 应 405，得到 %d", method, rec.Code)
		}
		if rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s 405 应带 Allow 头，得到 %q", method, rec.Header().Get("Allow"))
		}
	}
}

func TestTraversalRejected(t *testing.T) {
	h := newHandler(testFS())
	for _, target := range []string{
		"/../secret", "/assets/../../etc/passwd", "/a/../b", "/%2e%2e/secret",
	} {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s 穿越应 404，得到 %d", target, rec.Code)
		}
	}
}

func TestDotFilesRejected(t *testing.T) {
	fsys := testFS()
	fsys["assets/.secret.js"] = &fstest.MapFile{Data: []byte("x")}
	h := newHandler(fsys)
	for _, target := range []string{"/.gitkeep", "/assets/.secret.js"} {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s 点文件应 404，得到 %d", target, rec.Code)
		}
	}
}

// vite/rolldown 产出 _ 开头的合法 chunk（_plugin-vue_export-helper-*.js），
// 必须按 JavaScript 服务，不得被点文件隐藏规则误伤（否则面板动态 import 失败白屏）。
func TestUnderscoreAssetServed(t *testing.T) {
	fsys := testFS()
	fsys["assets/_plugin-vue_export-helper-BDNMzG2s.js"] = &fstest.MapFile{Data: []byte("export{}")}
	h := newHandler(fsys)
	rec := doRequest(t, h, http.MethodGet, "/assets/_plugin-vue_export-helper-BDNMzG2s.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("_ 开头资源应 200，得到 %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Fatalf("_ 开头资源 Content-Type 应为 text/javascript，得到 %q", ct)
	}
}

func TestNotBuilt503(t *testing.T) {
	for _, fsys := range []fstest.MapFS{
		{},
		{".gitkeep": &fstest.MapFile{Data: nil}},
	} {
		h := newHandler(fsys)
		for _, target := range []string{"/", "/nodes/abc"} {
			rec := doRequest(t, h, http.MethodGet, target)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("未构建 GET %s 应 503，得到 %d", target, rec.Code)
			}
			if !strings.Contains(rec.Body.String(), "面板静态资源未内嵌") {
				t.Fatalf("503 正文应为明确中文提示，得到 %q", rec.Body.String())
			}
		}
	}
}

func TestHEAD(t *testing.T) {
	h := newHandler(testFS())
	rec := doRequest(t, h, http.MethodHead, "/assets/app-abc123.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD 应 200，得到 %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD 不应有正文，得到 %q", rec.Body.String())
	}
	if rec.Header().Get("Content-Length") != "14" {
		t.Fatalf("HEAD 应带 Content-Length，得到 %q", rec.Header().Get("Content-Length"))
	}
	if rec.Header().Get("Cache-Control") != "public, max-age=2592000, immutable" {
		t.Fatalf("HEAD 缓存头不符: %s", rec.Header().Get("Cache-Control"))
	}
}

func TestAPIPrefixNotFallback(t *testing.T) {
	h := newHandler(testFS())
	for _, target := range []string{"/api", "/api/", "/api/unknown-placeholder"} {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s 不得 fallback 成 index.html，得到 %d", target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "<html>") {
			t.Fatalf("GET %s 不得返回 index.html 正文", target)
		}
	}
}

func TestDirectoryFallback(t *testing.T) {
	h := newHandler(testFS())
	rec := doRequest(t, h, http.MethodGet, "/sub")
	if rec.Code != http.StatusOK || rec.Body.String() != "<html>panel</html>" {
		t.Fatalf("目录请求应 fallback index.html，得到 %d %q", rec.Code, rec.Body.String())
	}
}

// 缺失的带哈希产物应 404，不 fallback 成 index.html（与既有静态服务口径一致）。
func TestMissingAssetNotFound(t *testing.T) {
	h := newHandler(testFS())
	for _, target := range []string{"/assets/app-deleted.js", "/assets/nested/missing.css"} {
		rec := doRequest(t, h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s 缺失产物应 404，得到 %d", target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "<html>") {
			t.Fatalf("GET %s 不得返回 index.html 正文", target)
		}
	}
}

func TestRangeRequest(t *testing.T) {
	h := newHandler(testFS())
	req := httptest.NewRequest(http.MethodGet, "/assets/app-abc123.js", nil)
	req.Header.Set("Range", "bytes=0-6")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("Range 请求应 206，得到 %d", rec.Code)
	}
	if rec.Body.String() != "console" {
		t.Fatalf("Range 正文不符: %q", rec.Body.String())
	}
}

// TestNewHandlerEmbedded 验证真实内嵌 FS 接线：仓库态（仅 .gitkeep）应 503，
// make web-embed 后应 200；两种状态都不 panic、不返回空 200。
func TestNewHandlerEmbedded(t *testing.T) {
	h := NewHandler()
	rec := doRequest(t, h, http.MethodGet, "/")
	switch rec.Code {
	case http.StatusServiceUnavailable:
		if !strings.Contains(rec.Body.String(), "面板静态资源未内嵌") {
			t.Fatalf("未构建 503 正文不符: %q", rec.Body.String())
		}
	case http.StatusOK:
		body, _ := io.ReadAll(rec.Result().Body)
		if len(body) == 0 {
			t.Fatal("已构建时 index.html 不得为空")
		}
	default:
		t.Fatalf("内嵌 handler 应 503（未构建）或 200（已构建），得到 %d", rec.Code)
	}
}
