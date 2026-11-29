package enroll

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// doRenew 以给定客户端证书向管理入口发起续期；返回状态/错误码/传输错误。
// 传输错误（TLS 握手门控拒绝）时 status=0。
func doRenew(t *testing.T, client *http.Client, url string, csrPEM []byte) (int, string, error) {
	t.Helper()
	resp, err := postJSONErr(client, url+"/node/v1/renew", map[string]string{"csr_pem": string(csrPEM)})
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	return resp.StatusCode, errorCode(t, resp), nil
}

// TestRenewOverlap 正常续期：登记新证书，重叠期旧证书保持 active 自然到期。
func TestRenewOverlap(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	enrollSrv := f.enrollmentServer(t)
	mgmtSrv := f.managementServer(t)
	reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)

	client := tlsClient(t, f.ca, clientTLSCert(reg.leaf, reg.key))
	newKey := newGatewayKey(t)
	csrPEM, _ := gatewayCSR(t, nodeID, newKey)
	status, code, err := doRenew(t, client, mgmtSrv.URL, csrPEM)
	if err != nil || status != http.StatusOK {
		t.Fatalf("续期应 200，得到 %d %s %v", status, code, err)
	}
	// 新旧证书均 active 且可核验（重叠期）。
	certs, err := f.st.CertificatesByNode(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("应有两张证书，得到 %d", len(certs))
	}
	for _, c := range certs {
		if c.Status != store.CertActive {
			t.Fatalf("重叠期证书应 active，得到 %s", c.Status)
		}
		leaf := parseCertPEM(t, c.PEM)
		if _, err := f.ca.VerifyGatewayCertificate(context.Background(), f.st, leaf, time.Now()); err != nil {
			t.Fatalf("证书 %s 核验: %v", c.SerialNumber, err)
		}
	}
}

// TestRenewRejectedAfterStateChange 撤销/禁用/过期/未登记证书续期拒绝
// （握手门控或每请求复核）。
func TestRenewRejectedAfterStateChange(t *testing.T) {
	t.Run("撤销证书", func(t *testing.T) {
		f := newFixture(t)
		nodeID, jwtKey := f.mustNodeWithKey(t)
		enrollSrv := f.enrollmentServer(t)
		mgmtSrv := f.managementServer(t)
		reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)
		if err := f.st.RevokeCertificate(context.Background(), reg.rec.SerialNumber, "test"); err != nil {
			t.Fatal(err)
		}
		client := tlsClient(t, f.ca, clientTLSCert(reg.leaf, reg.key))
		csrPEM, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
		status, code, err := doRenew(t, client, mgmtSrv.URL, csrPEM)
		if err == nil && status == http.StatusOK {
			t.Fatal("撤销证书续期应拒绝")
		}
		if err == nil && code != "cert_revoked" {
			t.Fatalf("每请求复核应 cert_revoked，得到 %s", code)
		}
	})
	t.Run("禁用节点", func(t *testing.T) {
		f := newFixture(t)
		nodeID, jwtKey := f.mustNodeWithKey(t)
		enrollSrv := f.enrollmentServer(t)
		mgmtSrv := f.managementServer(t)
		reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)
		if _, err := f.svc.SetNodeState(context.Background(), nodeID, "disabled"); err != nil {
			t.Fatal(err)
		}
		client := tlsClient(t, f.ca, clientTLSCert(reg.leaf, reg.key))
		csrPEM, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
		status, code, err := doRenew(t, client, mgmtSrv.URL, csrPEM)
		if err == nil && status == http.StatusOK {
			t.Fatal("禁用节点续期应拒绝")
		}
		if err == nil && code != "node_disabled" {
			t.Fatalf("每请求复核应 node_disabled，得到 %s", code)
		}
	})
	t.Run("过期证书", func(t *testing.T) {
		f := newFixture(t)
		nodeID, _ := f.mustNodeWithKey(t)
		mgmtSrv := f.managementServer(t)
		key := newGatewayKey(t)
		past := time.Now().Add(-48 * time.Hour)
		leaf, _ := f.mustGatewayCert(t, nodeID, key, past.Add(-24*time.Hour), past)
		client := tlsClient(t, f.ca, clientTLSCert(leaf, key))
		csrPEM, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
		status, _, err := doRenew(t, client, mgmtSrv.URL, csrPEM)
		if err == nil && status == http.StatusOK {
			t.Fatal("过期证书续期应拒绝")
		}
	})
	t.Run("未登记证书", func(t *testing.T) {
		f := newFixture(t)
		nodeID, _ := f.mustNodeWithKey(t)
		mgmtSrv := f.managementServer(t)
		key := newGatewayKey(t)
		now := time.Now()
		leaf, _ := signGatewayCert(t, f.ca, nodeID, &key.PublicKey, now, now.Add(pki.GatewayCertValidity))
		// 不登记。
		client := tlsClient(t, f.ca, clientTLSCert(leaf, key))
		csrPEM, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
		status, _, err := doRenew(t, client, mgmtSrv.URL, csrPEM)
		if err == nil && status == http.StatusOK {
			t.Fatal("未登记证书续期应拒绝")
		}
	})
}

// TestRenewNoClientCert 管理入口要求客户端证书（RequireAnyClientCert）。
func TestRenewNoClientCert(t *testing.T) {
	f := newFixture(t)
	nodeID, _ := f.mustNodeWithKey(t)
	mgmtSrv := f.managementServer(t)
	client := tlsClient(t, f.ca, nil) // 无客户端证书
	csrPEM, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
	status, _, err := doRenew(t, client, mgmtSrv.URL, csrPEM)
	if err == nil && status == http.StatusOK {
		t.Fatal("无客户端证书应拒绝")
	}
}

// TestRenewWrongNodeCSR 有效 mTLS 身份但 CSR 绑定另一节点 → 拒绝。
func TestRenewWrongNodeCSR(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	enrollSrv := f.enrollmentServer(t)
	mgmtSrv := f.managementServer(t)
	reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)
	client := tlsClient(t, f.ca, clientTLSCert(reg.leaf, reg.key))

	other := f.mustNodeNoKey(t)
	csrPEM, _ := gatewayCSR(t, other, newGatewayKey(t))
	resp, err := postJSONErr(client, mgmtSrv.URL+"/node/v1/renew", map[string]string{"csr_pem": string(csrPEM)})
	if err != nil {
		t.Fatalf("续期请求: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || errorCode(t, resp) != "csr_identity_mismatch" {
		t.Fatalf("CSR 身份不符应 400 csr_identity_mismatch，得到 %d %s", resp.StatusCode, errorCode(t, resp))
	}
}

// TestRenewReusedConnectionReverify 握手后撤销证书，复用连接续期被每请求复核拒绝
// （VerifyPeerCertificate 不在既有连接上重跑，门控复核覆盖状态变化）。
func TestRenewReusedConnectionReverify(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	enrollSrv := f.enrollmentServer(t)
	mgmtSrv := f.managementServer(t)
	reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)

	// 单连接池客户端，确保复用同一 TLS 连接。
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs: f.ca.CertPool(), ServerName: "localhost", MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{*clientTLSCert(reg.leaf, reg.key)},
		},
		MaxIdleConnsPerHost: 1,
	}
	client := &http.Client{Transport: tr}
	defer tr.CloseIdleConnections()

	csrPEM, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
	resp, err := postJSONErr(client, mgmtSrv.URL+"/node/v1/renew", map[string]string{"csr_pem": string(csrPEM)})
	if err != nil {
		t.Fatalf("首次续期: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首次续期应 200，得到 %d", resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&map[string]any{})
	resp.Body.Close()

	// 握手后撤销证书。
	if err := f.st.RevokeCertificate(context.Background(), reg.rec.SerialNumber, "test"); err != nil {
		t.Fatal(err)
	}
	csrPEM2, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
	resp2, err := postJSONErr(client, mgmtSrv.URL+"/node/v1/renew", map[string]string{"csr_pem": string(csrPEM2)})
	if err != nil {
		// 若连接未复用而触发新握手，门控同样拒绝（TLS 错误），语义一致。
		return
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized || errorCode(t, resp2) != "cert_revoked" {
		t.Fatalf("复用连接复核应 401 cert_revoked，得到 %d %s", resp2.StatusCode, errorCode(t, resp2))
	}
}
