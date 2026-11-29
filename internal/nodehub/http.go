package nodehub

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// abortKey 携带中止请求体读取的回调（服务端关断流时使用）。
type abortKey struct{}

// abortFromContext 取出中止回调；未注入时 ok=false。
func abortFromContext(ctx context.Context) (func(), bool) {
	fn, ok := ctx.Value(abortKey{}).(func())
	return fn, ok
}

// writeKillKey 携带重置本请求 HTTP/2 流的回调（复查 R5：写截止置过去时刻
// 立即重置流 → RST_STREAM，解除慢读对端流控钉住的写闭包）。
type writeKillKey struct{}

// writeKillFromContext 取出流重置回调；未注入时 ok=false。
func writeKillFromContext(ctx context.Context) (func(), bool) {
	fn, ok := ctx.Value(writeKillKey{}).(func())
	return fn, ok
}

// HTTPHandler 返回把 gRPC 管理服务挂载到 F07 管理 mTLS 入口 http.ServeMux
// 的处理器（路径前缀 /node.v1.NodeManagement/）。
//
// 挂载口径（官方源码核对见 docs/specs/F08-channel.md）：
//   - gRPC 经 grpc.Server.ServeHTTP 复用管理入口的 HTTP/2（net/http 内置
//     http2），每个 HTTP/2 请求对应一条 gRPC 流；双向流由独立 Body 读取
//     协程与串行写落实（grpc internal/transport/handler_server.go）。
//   - 管理入口 http.Server 的 ReadTimeout/WriteTimeout 对长连接管理流不适用，
//     经 http.NewResponseController 清除本请求读写截止（net/http 内置 http2
//     responseWriter 支持 SetReadDeadline/SetWriteDeadline）。
//   - 服务端 Keepalive（60s/20s）经 http.Server.HTTP2（http.HTTP2Config
//     SendPingTimeout/PingTimeout）落实；gRPC keepalive.ServerParameters 仅
//     作用于 grpc 自有监听传输，ServeHTTP 模式不适用。
//   - 客户端证书门控在 Stream/ReportMetrics 内经 peer（r.TLS）核验。
//   - 服务端关断流（禁用/撤销/超时/替换）时经中止回调关闭请求体：
//     ServeHTTP 传输的 Body 读取协程随即退出，请求得以结束并把 gRPC 状态
//     交付客户端（否则客户端阻塞至自身截止，见 F08 规格 §8）。
//     requestBody.Close 并发安全（closeOnce + pipe BreakWithError）；
//     ResponseController 的截止方法在请求结束后调用会触及已回收状态，
//     故中止不使用 SetReadDeadline。
//   - 写截止重置回调（复查 R5）：ServeHTTP 传输的写为移交本请求串行写循环，
//     慢读对端（不授予流控窗口）可把写闭包钉住，中止请求体不足以解除。
//     SetWriteDeadline(过去时刻) 立即重置流（内置 http2 onWriteTimeout →
//     StreamError/RST_STREAM → closeStream 解除写阻塞，GOROOT 源码核对），
//     供 sendCtx 超时与处理器退出时在途写场景关断交付。互斥标志保证仅在
//     请求存续期间调用（请求结束后 responseWriter 内部状态已回收）。
func (h *Hub) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		// 清除读写截止（HTTP/1.1 不支持时由 ServeHTTP 拒绝非 HTTP/2 请求）。
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
		body := r.Body
		abort := func() { _ = body.Close() }
		var mu sync.Mutex
		var ended bool
		killWrite := func() {
			mu.Lock()
			defer mu.Unlock()
			if !ended {
				_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
			}
		}
		ctx := context.WithValue(r.Context(), abortKey{}, abort)
		ctx = context.WithValue(ctx, writeKillKey{}, killWrite)
		h.grpcServer.ServeHTTP(w, r.WithContext(ctx))
		mu.Lock()
		ended = true
		mu.Unlock()
	})
}
