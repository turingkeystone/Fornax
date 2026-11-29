package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

func countGatewayCerts(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM certificates WHERE kind = 'gateway_client'").Scan(&n); err != nil {
		t.Fatalf("统计网关证书: %v", err)
	}
	return n
}

// TestRegisterSuccessFullChain 注册成功全链：登记 → 签发身份正确 → 门控核验通过
// → 以签发证书建立 mTLS 并续期成功（设计 §3.2 步骤 1–4 的 Controller 侧）。
func TestRegisterSuccessFullChain(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	enrollSrv := f.enrollmentServer(t)
	mgmtSrv := f.managementServer(t)

	reg := f.registerViaHTTP(t, enrollSrv.URL, nodeID, jwtKey)

	// 签发证书使用登记节点身份（CN + URI SAN）。
	gotID, err := pki.ParseGatewayIdentity(reg.leaf)
	if err != nil || gotID != nodeID {
		t.Fatalf("证书身份不符: %v %v", gotID, err)
	}
	if reg.leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("EKU 应为 clientAuth: %v", reg.leaf.ExtKeyUsage)
	}
	// 门控核验通过（链/用途/有效期/登记/撤销/启用）。
	if _, err := f.ca.VerifyGatewayCertificate(context.Background(), f.st, reg.leaf, time.Now()); err != nil {
		t.Fatalf("VerifyGatewayCertificate: %v", err)
	}
	// jti 消费与证书登记各一。
	if n := countRows(t, f.st, "jwt_consumptions"); n != 1 {
		t.Fatalf("jti 消费应为 1，得到 %d", n)
	}
	if n := countGatewayCerts(t, f.st); n != 1 {
		t.Fatalf("网关证书应为 1，得到 %d", n)
	}

	// 以签发证书建立 mTLS，续期成功（重叠期旧证书保持 active）。
	client := tlsClient(t, f.ca, clientTLSCert(reg.leaf, reg.key))
	newKey := newGatewayKey(t)
	csrPEM, _ := gatewayCSR(t, nodeID, newKey)
	resp := postJSON(t, client, mgmtSrv.URL+"/node/v1/renew", map[string]string{"csr_pem": string(csrPEM)})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("续期应 200，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	if n := countGatewayCerts(t, f.st); n != 2 {
		t.Fatalf("续期后网关证书应为 2，得到 %d", n)
	}
	old, err := f.st.CertificateBySerial(context.Background(), reg.rec.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != store.CertActive {
		t.Fatalf("重叠期旧证书应保持 active，得到 %s", old.Status)
	}
}

// TestRegisterFailureMatrix 注册失败矩阵：逐条核验拒绝且不留登记/消费（原子性）。
func TestRegisterFailureMatrix(t *testing.T) {
	f := newFixture(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)

	// 每个用例独立节点；全部失败，故全局网关证书/消费计数恒为 0。
	type tc struct {
		name   string
		status int
		code   string
		build  func(t *testing.T) (nodeID uuid.UUID, csrPEM, token string)
	}
	cases := []tc{
		{
			name: "节点不存在", status: 404, code: "node_not_found",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id := uuid.New()
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				tok := nodeToken(t, make([]byte, 32), id, store.JWTRegister, digest)
				return id, string(csr), tok
			},
		},
		{
			name: "节点禁用", status: 403, code: "node_disabled",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				if _, err := f.svc.SetNodeState(context.Background(), id, "disabled"); err != nil {
					t.Fatal(err)
				}
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				return id, string(csr), nodeToken(t, jwtKey, id, store.JWTRegister, digest)
			},
		},
		{
			name: "无可用JWTKey", status: 409, code: "jwt_key_unavailable",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id := f.mustNodeNoKey(t)
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				return id, string(csr), nodeToken(t, make([]byte, 32), id, store.JWTRegister, digest)
			},
		},
		{
			name: "令牌过期", status: 401, code: "token_expired",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				tok, err := pki.IssueNodeToken(jwtKey, pki.IssueTokenParams{
					NodeID: id, Purpose: store.JWTRegister, CSRDigest: digest,
					Now: time.Now().Add(-10 * time.Minute),
				})
				if err != nil {
					t.Fatal(err)
				}
				return id, string(csr), tok
			},
		},
		{
			name: "令牌用途不符", status: 401, code: "token_purpose_mismatch",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				return id, string(csr), nodeToken(t, jwtKey, id, store.JWTRecover, digest)
			},
		},
		{
			name: "令牌坏签名", status: 401, code: "token_signature_invalid",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, _ := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				wrongKey := make([]byte, 32)
				if _, err := rand.Read(wrongKey); err != nil {
					t.Fatal(err)
				}
				return id, string(csr), nodeToken(t, wrongKey, id, store.JWTRegister, digest)
			},
		},
		{
			name: "令牌非法", status: 400, code: "token_malformed",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, _ := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, _ := gatewayCSR(t, id, key)
				return id, string(csr), "not-a-jwt"
			},
		},
		{
			name: "令牌节点不符", status: 401, code: "token_node_mismatch",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				// 以本节点密钥签发，但 node_id 声明指向另一节点。
				tok := nodeToken(t, jwtKey, uuid.New(), store.JWTRegister, digest)
				return id, string(csr), tok
			},
		},
		{
			name: "CSR非法PEM", status: 400, code: "csr_malformed",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				_, digest := gatewayCSR(t, id, key)
				return id, "garbage", nodeToken(t, jwtKey, id, store.JWTRegister, digest)
			},
		},
		{
			name: "CSR坏签名", status: 400, code: "csr_signature_invalid",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, digest := gatewayCSR(t, id, key)
				block, _ := pem.Decode(csr)
				der := append([]byte(nil), block.Bytes...)
				der[len(der)-1] ^= 0xFF // 篡改签名值字节
				tampered := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
				return id, string(tampered), nodeToken(t, jwtKey, id, store.JWTRegister, digest)
			},
		},
		{
			name: "CSR非P256_RSA", status: 400, code: "csr_algorithm_invalid",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				template := &x509.CertificateRequest{
					Subject:            pkix.Name{CommonName: id.String()},
					URIs:               []*url.URL{pki.GatewayNodeURI(id)},
					SignatureAlgorithm: x509.SHA256WithRSA,
				}
				der, err := x509.CreateCertificateRequest(rand.Reader, template, rsaKey)
				if err != nil {
					t.Fatal(err)
				}
				csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
				sum := sha256.Sum256(der)
				return id, string(csrPEM), nodeToken(t, jwtKey, id, store.JWTRegister, sum[:])
			},
		},
		{
			name: "CSR非P256_P384", status: 400, code: "csr_algorithm_invalid",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				csr, digest := gatewayCSR(t, id, key)
				return id, string(csr), nodeToken(t, jwtKey, id, store.JWTRegister, digest)
			},
		},
		{
			name: "CSR身份不符", status: 400, code: "csr_identity_mismatch",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				other := uuid.New()
				csr, digest := gatewayCSR(t, other, key) // CSR 绑定另一节点
				return id, string(csr), nodeToken(t, jwtKey, id, store.JWTRegister, digest)
			},
		},
		{
			name: "CSR摘要不符", status: 400, code: "csr_digest_mismatch",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, _ := gatewayCSR(t, id, key)
				otherDigest := sha256.Sum256([]byte("different"))
				return id, string(csr), nodeToken(t, jwtKey, id, store.JWTRegister, otherDigest[:])
			},
		},
		{
			name: "CSR摘要声明缺失", status: 400, code: "csr_digest_mismatch",
			build: func(t *testing.T) (uuid.UUID, string, string) {
				id, jwtKey := f.mustNodeWithKey(t)
				key := newGatewayKey(t)
				csr, _ := gatewayCSR(t, id, key)
				tok := nodeToken(t, jwtKey, id, store.JWTRegister, nil) // 无 csr_sha256
				return id, string(csr), tok
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nodeID, csrPEM, token := c.build(t)
			resp := postJSON(t, client, srv.URL+"/node/v1/register", map[string]string{
				"node_id": nodeID.String(), "csr_pem": csrPEM, "jwt": token,
			})
			defer resp.Body.Close()
			if resp.StatusCode != c.status {
				t.Fatalf("状态期望 %d，得到 %d", c.status, resp.StatusCode)
			}
			if code := errorCode(t, resp); code != c.code {
				t.Fatalf("错误码期望 %s，得到 %s", c.code, code)
			}
			// 原子性：失败不留网关证书登记与 jti 消费。
			if n := countGatewayCerts(t, f.st); n != 0 {
				t.Fatalf("失败后不应有网关证书，得到 %d", n)
			}
			if n := countRows(t, f.st, "jwt_consumptions"); n != 0 {
				t.Fatalf("失败后不应有 jti 消费，得到 %d", n)
			}
		})
	}
}

// TestRegisterJTIReplayConcurrent 同一 jti 并发注册：恰一成功，其余重放拒绝。
func TestRegisterJTIReplayConcurrent(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)

	key := newGatewayKey(t)
	csrPEM, digest := gatewayCSR(t, nodeID, key)
	token := nodeToken(t, jwtKey, nodeID, store.JWTRegister, digest)
	body := map[string]string{"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token}

	const n = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := make([]int, n)
	errCodes := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			resp := postJSON(t, client, srv.URL+"/node/v1/register", body)
			defer resp.Body.Close()
			codes[i] = resp.StatusCode
			errCodes[i] = errorCode(t, resp)
		}(i)
	}
	close(start)
	wg.Wait()

	success := 0
	for i := 0; i < n; i++ {
		if codes[i] == http.StatusOK {
			success++
			continue
		}
		if codes[i] != http.StatusConflict || errCodes[i] != "token_replayed" {
			t.Fatalf("并发 #%d 期望 409 token_replayed，得到 %d %s", i, codes[i], errCodes[i])
		}
	}
	if success != 1 {
		t.Fatalf("并发注册应恰一成功，得到 %d", success)
	}
	if got := countGatewayCerts(t, f.st); got != 1 {
		t.Fatalf("网关证书应恰一，得到 %d", got)
	}
	if got := countRows(t, f.st, "jwt_consumptions"); got != 1 {
		t.Fatalf("jti 消费应恰一，得到 %d", got)
	}
}

// TestRegisterJTIReplaySequential 顺序重放同一令牌拒绝。
func TestRegisterJTIReplaySequential(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	key := newGatewayKey(t)
	csrPEM, digest := gatewayCSR(t, nodeID, key)
	token := nodeToken(t, jwtKey, nodeID, store.JWTRegister, digest)
	body := map[string]string{"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token}

	resp := postJSON(t, client, srv.URL+"/node/v1/register", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首次注册应 200，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp2 := postJSON(t, client, srv.URL+"/node/v1/register", body)
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict || errorCode(t, resp2) != "token_replayed" {
		t.Fatalf("重放应 409 token_replayed，得到 %d %s", resp2.StatusCode, errorCode(t, resp2))
	}
}
