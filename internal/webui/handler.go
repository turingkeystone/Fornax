package webui

import (
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// mimeTypes 为代码内显式 MIME 映射：运行基底（alpine）可能没有
// /etc/mime.types，不依赖 mime.TypeByExtension 的系统表。文本类型带 charset=utf-8。
var mimeTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".ico":   "image/x-icon",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".map":   "application/json; charset=utf-8",
	".txt":   "text/plain; charset=utf-8",
	".wasm":  "application/wasm",
}

const (
	// assetsCacheControl 用于 /assets/ 下 vite 带哈希产物（30 天 immutable）。
	assetsCacheControl = "public, max-age=2592000, immutable"
	// defaultCacheControl 用于 index.html 与其它非哈希文件（每次协商）。
	defaultCacheControl = "no-cache"
	// notBuiltMessage 为未内嵌前端产物时的 503 提示。
	notBuiltMessage = "面板静态资源未内嵌：请先构建前端（make web-embed）再构建 controller。"
)

// NewHandler 返回内嵌面板静态资源的 SPA 处理器（挂载于 mux 的 "/" 兜底路由；
// /api/ 前缀与 /healthz 由既有更具体路由处理）。
func NewHandler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		// embed 目录编译期固定存在，Sub 不可能失败；防御性兜底不 panic。
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, notBuiltMessage, http.StatusServiceUnavailable)
		})
	}
	return newHandler(sub)
}

// newHandler 以注入的 fs.FS（根为 dist 内容）构建处理器，便于测试夹具注入。
func newHandler(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, fsys)
	})
}

func serve(w http.ResponseWriter, r *http.Request, fsys fs.FS) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		return
	}
	upath := r.URL.Path
	if !strings.HasPrefix(upath, "/") {
		upath = "/" + upath
	}
	// 拒绝 .. 穿越（原始路径含 .. 元素一律 404，不做静默规范化放行）。
	for _, seg := range strings.Split(upath, "/") {
		if seg == ".." {
			http.Error(w, "未找到", http.StatusNotFound)
			return
		}
	}
	clean := path.Clean(upath)
	// /api/ 前缀不属于本 handler（由既有 mux 处理），不得 fallback 成 index.html。
	if clean == "/api" || strings.HasPrefix(clean, "/api/") {
		http.Error(w, "未找到", http.StatusNotFound)
		return
	}
	name := strings.TrimPrefix(clean, "/")
	// 以 . 开头的点文件/目录一律 404（含内嵌占位 .gitkeep）。
	// 不得拦截 _ 开头文件：vite/rolldown 会产出 _ 开头的合法 chunk
	// （如 _plugin-vue_export-helper-*.js），误伤会让浏览器拿到 404 的
	// text/plain 而拒绝执行模块，面板动态 import 失败白屏。
	for _, seg := range strings.Split(name, "/") {
		if seg != "" && seg[0] == '.' {
			http.Error(w, "未找到", http.StatusNotFound)
			return
		}
	}
	if name == "" {
		serveIndex(w, r, fsys)
		return
	}
	info, err := fs.Stat(fsys, name)
	if err != nil || info.IsDir() {
		// /assets/ 下是带哈希构建产物：缺失即 404，不 fallback 成 index.html
		// （旧页面引用已删除产物时不应拿到 HTML 200）。
		if strings.HasPrefix(name, "assets/") {
			http.Error(w, "未找到", http.StatusNotFound)
			return
		}
		// 其余未命中或为目录 → SPA fallback（vue-router history 模式深链）。
		serveIndex(w, r, fsys)
		return
	}
	serveFile(w, r, fsys, name, info)
}

// serveIndex 服务 index.html；未内嵌产物（无 index.html）时 503 明确提示。
func serveIndex(w http.ResponseWriter, r *http.Request, fsys fs.FS) {
	info, err := fs.Stat(fsys, "index.html")
	if err != nil || info.IsDir() {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(notBuiltMessage))
		return
	}
	serveFile(w, r, fsys, "index.html", info)
}

// serveFile 服务真实文件：显式 MIME 与缓存头经 http.ServeContent
// 支持 Range/条件请求（HEAD 只回头部）。
func serveFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string, info fs.FileInfo) {
	f, err := fsys.Open(name)
	if err != nil {
		serveIndex(w, r, fsys)
		return
	}
	defer f.Close()
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		http.Error(w, "内部错误", http.StatusInternalServerError)
		return
	}
	ct := mimeTypes[path.Ext(name)]
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", assetsCacheControl)
	} else {
		w.Header().Set("Cache-Control", defaultCacheControl)
	}
	http.ServeContent(w, r, name, info.ModTime(), rs)
}
