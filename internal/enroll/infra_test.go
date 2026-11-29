package enroll

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// 基础设施错误分类测试（F07 复查 R1/R2）：注册/恢复与门控路径的 DB/上下文
// 故障应映射 500 internal_error 并记日志（规格 §4.1），不得误分类为
// 409 jwt_key_unavailable / 401 cert_invalid；证书状态错误保持原映射。
// DB 故障以移除目标表确定性模拟（服务端错误类，与连接故障同走非
// ErrNotFound 包裹路径）；上下文故障以已取消的 ctx 模拟。

// captureHandler 并发安全地收集日志记录，供可观测性断言。
type captureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureHandler) snapshot() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]slog.Record(nil), h.records...)
}

// captureLogs 临时把默认日志器指向收集器；fixture/handler 构造时取
// slog.Default()，须在构造前调用。测试结束恢复原日志器。
func captureLogs(t *testing.T) *captureHandler {
	t.Helper()
	h := &captureHandler{}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return h
}

func assertLog(t *testing.T, h *captureHandler, level slog.Level, msg string) {
	t.Helper()
	records := h.snapshot()
	for _, r := range records {
		if r.Level >= level && r.Message == msg {
			return
		}
	}
	t.Fatalf("缺少日志记录（level>=%s message=%q），实际 %d 条", level, msg, len(records))
}

// TestEnrollDBFailureClassification R1：注册/恢复路径 JWT Key 查询遇 DB 故障
// 应 500 internal_error 并记日志，而非 409 jwt_key_unavailable。
// 节点登记后移除 node_jwt_keys 表：步骤 1（节点查询）通过，步骤 2（JWT Key
// 查询）得到服务端错误，确定性命中基础设施错误路径。
func TestEnrollDBFailureClassification(t *testing.T) {
	logs := captureLogs(t)
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)

	if _, err := f.st.Pool().Exec(context.Background(), "DROP TABLE node_jwt_keys"); err != nil {
		t.Fatalf("模拟 DB 故障: %v", err)
	}

	for _, purpose := range []store.JWTPurpose{store.JWTRegister, store.JWTRecover} {
		t.Run(string(purpose), func(t *testing.T) {
			key := newGatewayKey(t)
			csrPEM, digest := gatewayCSR(t, nodeID, key)
			token := nodeToken(t, jwtKey, nodeID, purpose, digest)
			path := "/node/v1/register"
			if purpose == store.JWTRecover {
				path = "/node/v1/recover"
			}
			resp := postJSON(t, client, srv.URL+path, map[string]string{
				"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token,
			})
			defer resp.Body.Close()
			code := errorCode(t, resp)
			if resp.StatusCode != http.StatusInternalServerError || code != "internal_error" {
				t.Fatalf("DB 故障应 500 internal_error，得到 %d %s", resp.StatusCode, code)
			}
		})
	}
	// 500 路径须记日志（内部细节仅入日志，响应固定文案）。
	assertLog(t, logs, slog.LevelError, "注册/恢复失败")
}

// TestGateDBFailureClassification R2：门控路径基础设施错误（ctx 取消/DB 故障）
// 应 500 internal_error 并记日志；证书状态错误保持原映射并记 warn 日志。
func TestGateDBFailureClassification(t *testing.T) {
	t.Run("取消上下文500", func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := f.gate.CheckConnection(ctx, leaf, time.Now())
		if err == nil {
			t.Fatal("取消上下文应拒绝")
		}
		if status, code := gateErrorResponse(err); status != http.StatusInternalServerError || code != "internal_error" {
			t.Fatalf("基础设施错误应 500 internal_error，得到 %d %s", status, code)
		}
		assertLog(t, logs, slog.LevelError, "门控核验基础设施故障")
	})
	t.Run("DB故障500", func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		if _, err := f.st.Pool().Exec(context.Background(), "DROP TABLE certificates"); err != nil {
			t.Fatalf("模拟 DB 故障: %v", err)
		}
		_, err := f.gate.CheckConnection(context.Background(), leaf, time.Now())
		if err == nil {
			t.Fatal("DB 故障应拒绝")
		}
		if status, code := gateErrorResponse(err); status != http.StatusInternalServerError || code != "internal_error" {
			t.Fatalf("基础设施错误应 500 internal_error，得到 %d %s", status, code)
		}
		assertLog(t, logs, slog.LevelError, "门控核验基础设施故障")
	})
	t.Run("每请求复核500", func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		mw := f.gate.RequireNodeIdentity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest(http.MethodPost, "/node/v1/renew", nil).WithContext(ctx)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError || errorCodeRec(rec) != "internal_error" {
			t.Fatalf("每请求复核基础设施错误应 500 internal_error，得到 %d %s", rec.Code, errorCodeRec(rec))
		}
		var body struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("解析响应: %v", err)
		}
		if body.Error.Message != "内部错误" {
			t.Fatalf("500 响应应为固定文案，得到 %q", body.Error.Message)
		}
		assertLog(t, logs, slog.LevelError, "门控核验基础设施故障")
	})
	t.Run("状态错误保持401并记日志", func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, rec := f.validGatewayCert(t, nodeID)
		if err := f.st.RevokeCertificate(context.Background(), rec.SerialNumber, "test"); err != nil {
			t.Fatal(err)
		}
		_, err := f.gate.CheckConnection(context.Background(), leaf, time.Now())
		if err == nil {
			t.Fatal("撤销证书应拒绝")
		}
		if status, code := gateErrorResponse(err); status != http.StatusUnauthorized || code != "cert_revoked" {
			t.Fatalf("撤销应保持 401 cert_revoked，得到 %d %s", status, code)
		}
		assertLog(t, logs, slog.LevelWarn, "管理连接核验失败")
	})
	t.Run("握手证书解析失败记日志", func(t *testing.T) {
		logs := captureLogs(t)
		f := newFixture(t)
		if err := f.gate.verifyPeerCertificate([][]byte{[]byte("not-a-cert")}, nil); err == nil {
			t.Fatal("非法证书应拒绝")
		}
		assertLog(t, logs, slog.LevelWarn, "握手门控客户端证书无法解析")
	})
}
