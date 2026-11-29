package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// foreignCA 生成一个独立自签 CA（非平台信任根），供链核验拒绝测试。
func foreignCA(t *testing.T) *pki.CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "foreign-ca"},
		NotBefore:             now,
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pki.CA{Certificate: cert, PrivateKey: key}
}

// validGatewayCert 登记一张当前有效的网关证书，返回叶子证书。
func (f *fixture) validGatewayCert(t *testing.T, nodeID uuid.UUID) (*x509.Certificate, *ecdsa.PrivateKey, *store.Certificate) {
	t.Helper()
	key := newGatewayKey(t)
	now := time.Now()
	leaf, rec := f.mustGatewayCert(t, nodeID, key, now, now.Add(pki.GatewayCertValidity))
	return leaf, key, rec
}

// TestGateCheckConnection 门控核验逐条：链/用途/有效期/登记/撤销/禁用/身份。
func TestGateCheckConnection(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	t.Run("有效证书通过", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		node, err := f.gate.CheckConnection(ctx, leaf, time.Now())
		if err != nil || node.ID != nodeID {
			t.Fatalf("有效证书应通过: %v %v", node, err)
		}
	})
	t.Run("非信任CA链拒绝", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		fc := foreignCA(t)
		key := newGatewayKey(t)
		now := time.Now()
		leaf, _ := signGatewayCert(t, fc, nodeID, &key.PublicKey, now, now.Add(pki.GatewayCertValidity))
		if _, err := f.gate.CheckConnection(ctx, leaf, time.Now()); err == nil {
			t.Fatal("非信任 CA 链应拒绝")
		}
	})
	t.Run("用途不符拒绝", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		key := newGatewayKey(t)
		now := time.Now()
		template := &x509.Certificate{
			Subject:     pkix.Name{CommonName: nodeID.String()},
			URIs:        []*url.URL{pki.GatewayNodeURI(nodeID)},
			NotBefore:   now,
			NotAfter:    now.Add(pki.GatewayCertValidity),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, // 非 clientAuth
		}
		der, err := x509.CreateCertificate(rand.Reader, template, f.ca.Certificate, &key.PublicKey, f.ca.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.gate.CheckConnection(ctx, leaf, time.Now()); err == nil {
			t.Fatal("serverAuth 用途应拒绝")
		}
	})
	t.Run("过期拒绝并广播事件", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		key := newGatewayKey(t)
		past := time.Now().Add(-48 * time.Hour)
		leaf, _ := f.mustGatewayCert(t, nodeID, key, past.Add(-24*time.Hour), past)
		var events []Event
		f.events.Subscribe(func(ev Event) { events = append(events, ev) })
		_, err := f.gate.CheckConnection(ctx, leaf, time.Now())
		if err == nil {
			t.Fatal("过期证书应拒绝")
		}
		if kind, ok := ClassifyStateError(err); !ok || kind != EventCertExpired {
			t.Fatalf("应归类为过期事件: %v %v", kind, ok)
		}
		if len(events) != 1 || events[0].Kind != EventCertExpired || events[0].NodeID != nodeID {
			t.Fatalf("应广播过期事件: %+v", events)
		}
	})
	t.Run("未登记拒绝", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		key := newGatewayKey(t)
		now := time.Now()
		leaf, _ := signGatewayCert(t, f.ca, nodeID, &key.PublicKey, now, now.Add(pki.GatewayCertValidity))
		_, err := f.gate.CheckConnection(ctx, leaf, time.Now())
		if !errors.Is(err, pki.ErrCertNotRegistered) {
			t.Fatalf("未登记应 ErrCertNotRegistered，得到 %v", err)
		}
	})
	t.Run("撤销拒绝并广播事件", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, rec := f.validGatewayCert(t, nodeID)
		if err := f.st.RevokeCertificate(ctx, rec.SerialNumber, "test"); err != nil {
			t.Fatal(err)
		}
		var events []Event
		f.events.Subscribe(func(ev Event) { events = append(events, ev) })
		_, err := f.gate.CheckConnection(ctx, leaf, time.Now())
		if !errors.Is(err, pki.ErrCertRevoked) {
			t.Fatalf("撤销应 ErrCertRevoked，得到 %v", err)
		}
		if len(events) != 1 || events[0].Kind != EventCertRevoked {
			t.Fatalf("应广播撤销事件: %+v", events)
		}
	})
	t.Run("禁用拒绝并广播事件", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		if _, err := f.svc.SetNodeState(ctx, nodeID, "disabled"); err != nil {
			t.Fatal(err)
		}
		var events []Event
		f.events.Subscribe(func(ev Event) { events = append(events, ev) })
		_, err := f.gate.CheckConnection(ctx, leaf, time.Now())
		if !errors.Is(err, pki.ErrNodeDisabled) {
			t.Fatalf("禁用应 ErrNodeDisabled，得到 %v", err)
		}
		found := false
		for _, ev := range events {
			if ev.Kind == EventNodeDisabled && ev.NodeID == nodeID {
				found = true
			}
		}
		if !found {
			t.Fatalf("应广播禁用事件: %+v", events)
		}
	})
	t.Run("身份不符拒绝", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		key := newGatewayKey(t)
		now := time.Now()
		template := &x509.Certificate{
			Subject:     pkix.Name{CommonName: "not-the-node"}, // CN 与 URI 不一致
			URIs:        []*url.URL{pki.GatewayNodeURI(nodeID)},
			NotBefore:   now,
			NotAfter:    now.Add(pki.GatewayCertValidity),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, f.ca.Certificate, &key.PublicKey, f.ca.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.gate.CheckConnection(ctx, leaf, time.Now())
		if !errors.Is(err, pki.ErrIdentityMismatch) {
			t.Fatalf("身份不符应 ErrIdentityMismatch，得到 %v", err)
		}
	})
}

// TestGateRequireNodeIdentity 每请求复核中间件：注入节点标识；状态变化逐条映射。
func TestGateRequireNodeIdentity(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	var gotID uuid.UUID
	var gotOK bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID, gotOK = NodeIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	mw := f.gate.RequireNodeIdentity(next)

	run := func(leaf *x509.Certificate) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/node/v1/renew", nil)
		if leaf != nil {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		return rec
	}

	t.Run("有效注入标识", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		rec := run(leaf)
		if rec.Code != http.StatusOK || !gotOK || gotID != nodeID {
			t.Fatalf("有效证书应 200 并注入标识: %d %v %v", rec.Code, gotOK, gotID)
		}
	})
	t.Run("无TLS拒绝", func(t *testing.T) {
		rec := run(nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("无 TLS 应 401，得到 %d", rec.Code)
		}
	})
	t.Run("撤销401", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, rec := f.validGatewayCert(t, nodeID)
		if err := f.st.RevokeCertificate(ctx, rec.SerialNumber, "test"); err != nil {
			t.Fatal(err)
		}
		resp := run(leaf)
		if resp.Code != http.StatusUnauthorized || errorCodeRec(resp) != "cert_revoked" {
			t.Fatalf("撤销应 401 cert_revoked，得到 %d %s", resp.Code, errorCodeRec(resp))
		}
	})
	t.Run("禁用403", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		leaf, _, _ := f.validGatewayCert(t, nodeID)
		if _, err := f.svc.SetNodeState(ctx, nodeID, "disabled"); err != nil {
			t.Fatal(err)
		}
		resp := run(leaf)
		if resp.Code != http.StatusForbidden || errorCodeRec(resp) != "node_disabled" {
			t.Fatalf("禁用应 403 node_disabled，得到 %d %s", resp.Code, errorCodeRec(resp))
		}
	})
	t.Run("过期401", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		key := newGatewayKey(t)
		past := time.Now().Add(-48 * time.Hour)
		leaf, _ := f.mustGatewayCert(t, nodeID, key, past.Add(-24*time.Hour), past)
		resp := run(leaf)
		if resp.Code != http.StatusUnauthorized || errorCodeRec(resp) != "cert_expired" {
			t.Fatalf("过期应 401 cert_expired，得到 %d %s", resp.Code, errorCodeRec(resp))
		}
	})
	t.Run("未登记401", func(t *testing.T) {
		nodeID, _ := f.mustNodeWithKey(t)
		key := newGatewayKey(t)
		now := time.Now()
		leaf, _ := signGatewayCert(t, f.ca, nodeID, &key.PublicKey, now, now.Add(pki.GatewayCertValidity))
		resp := run(leaf)
		if resp.Code != http.StatusUnauthorized || errorCodeRec(resp) != "cert_not_registered" {
			t.Fatalf("未登记应 401 cert_not_registered，得到 %d %s", resp.Code, errorCodeRec(resp))
		}
	})
}

func errorCodeRec(rec *httptest.ResponseRecorder) string {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error.Code
}

// TestGateTLSConfig 管理入口 TLS 配置口径。
func TestGateTLSConfig(t *testing.T) {
	f := newFixture(t)
	cfg := f.gate.TLSConfig(f.serverCerts)
	if cfg.ClientAuth != tls.RequireAnyClientCert {
		t.Fatalf("ClientAuth 应为 RequireAnyClientCert，得到 %v", cfg.ClientAuth)
	}
	if cfg.ClientCAs == nil {
		t.Fatal("ClientCAs 应为 CA 信任池")
	}
	if cfg.VerifyPeerCertificate == nil {
		t.Fatal("VerifyPeerCertificate 门控应设置")
	}
	if !cfg.SessionTicketsDisabled {
		t.Fatal("应禁用会话票证（确保每次握手执行门控）")
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion 应为 TLS 1.3，得到 %v", cfg.MinVersion)
	}
	if cfg.GetCertificate == nil {
		t.Fatal("GetCertificate 热续期应设置")
	}
}

// TestAdminStateEvents 管理员禁用/撤销广播事件钩子（F08/F09 关断连接）。
func TestAdminStateEvents(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	nodeID, _ := f.mustNodeWithKey(t)
	leaf, _, rec := f.validGatewayCert(t, nodeID)
	_ = leaf

	var events []Event
	f.events.Subscribe(func(ev Event) { events = append(events, ev) })

	if _, err := f.svc.SetNodeState(ctx, nodeID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RevokeCertificate(ctx, nodeID, rec.SerialNumber, "管理员撤销"); err != nil {
		t.Fatal(err)
	}
	var disabled, revoked bool
	for _, ev := range events {
		if ev.Kind == EventNodeDisabled && ev.NodeID == nodeID {
			disabled = true
		}
		if ev.Kind == EventCertRevoked && ev.SerialNumber == rec.SerialNumber {
			revoked = true
		}
	}
	if !disabled || !revoked {
		t.Fatalf("应广播禁用与撤销事件: %+v", events)
	}
}
