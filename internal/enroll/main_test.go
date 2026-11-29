package enroll

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// 与 internal/pki、internal/jobs 测试一致：embedded-postgres 真实进程
// （非 root 用户态、无 Docker），V18 = PostgreSQL 18.3；生产 PG19 实机验证
// 在目标部署环境补做（沿用 F02 测试基建）。
// 测试主密钥/密钥/凭据一律随机生成于测试内，真实凭据不入仓库、不入日志。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f07-enroll-pg")
	if err != nil {
		fmt.Fprintln(os.Stderr, "创建临时目录失败:", err)
		os.Exit(1)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "获取空闲端口失败:", err)
		os.Exit(1)
	}
	port := uint32(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	cfg := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V18).
		Port(port).
		Database("postgres").
		Username("postgres").
		Password("postgres").
		RuntimePath(dir + "/runtime").
		StartTimeout(90 * time.Second).
		Logger(io.Discard)
	ep := embeddedpostgres.NewDatabase(cfg)
	if err := ep.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "启动 embedded-postgres 失败:", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	testPGDSN = fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port)

	code := m.Run()

	if err := ep.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "停止 embedded-postgres 失败:", err)
	}
	os.RemoveAll(dir)
	os.Exit(code)
}

// newTestStore 为测试创建独立数据库、运行全部迁移并返回 Store。
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	root, err := pgx.Connect(ctx, testPGDSN)
	if err != nil {
		t.Fatalf("连接根库: %v", err)
	}
	dbName := "t_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := root.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		root.Close(ctx)
		t.Fatalf("创建测试数据库: %v", err)
	}
	cfg, err := pgx.ParseConfig(testPGDSN)
	if err != nil {
		t.Fatalf("解析 DSN: %v", err)
	}
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable", cfg.Port, dbName)
	t.Cleanup(func() {
		defer root.Close(context.Background())
		if _, err := root.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)"); err != nil {
			t.Errorf("删除测试数据库 %s: %v", dbName, err)
		}
	})
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatalf("初始化 Store: %v", err)
	}
	t.Cleanup(st.Close)
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		t.Fatalf("运行迁移: %v", err)
	}
	return st
}

// fixture 汇总测试所需的服务与 TLS 材料。
type fixture struct {
	st          *store.Store
	enc         *pki.Encryptor
	ca          *pki.CA
	creds       *pki.CredentialService
	svc         *Service
	gate        *Gate
	events      *Notifier
	serverCerts *pki.ServerCertManager
	audit       store.AuditRecorder
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st := newTestStore(t)
	masterKey := make([]byte, pki.MasterKeySize)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatalf("生成主密钥: %v", err)
	}
	enc, err := pki.NewEncryptor(masterKey)
	if err != nil {
		t.Fatalf("NewEncryptor: %v", err)
	}
	ca, err := pki.Bootstrap(ctx, st, enc)
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	creds, err := pki.NewCredentialService(st, enc)
	if err != nil {
		t.Fatalf("NewCredentialService: %v", err)
	}
	events := NewNotifier()
	svc, err := NewService(st, ca, creds, "127.0.0.1:9443", events)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	gate, err := NewGate(ca, st, events)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	serverCerts, err := pki.NewServerCertManager(ctx, ca, st, []string{"localhost"})
	if err != nil {
		t.Fatalf("NewServerCertManager: %v", err)
	}
	return &fixture{st: st, enc: enc, ca: ca, creds: creds, svc: svc, gate: gate, events: events, serverCerts: serverCerts}
}

// --- 节点与凭据夹具 ---

// mustNodeWithKey 经管理员路径登记节点并生成 JWT Key，返回节点标识与明文密钥。
func (f *fixture) mustNodeWithKey(t *testing.T) (uuid.UUID, []byte) {
	t.Helper()
	node, key, err := f.svc.CreateNode(context.Background(), "node-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	return node.ID, key
}

// mustNodeNoKey 登记节点但不生成 JWT Key。
func (f *fixture) mustNodeNoKey(t *testing.T) uuid.UUID {
	t.Helper()
	node, err := f.st.InsertNode(context.Background(), "node-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("InsertNode: %v", err)
	}
	return node.ID
}

func newGatewayKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成网关密钥: %v", err)
	}
	return key
}

// gatewayCSR 生成节点 CSR（PEM）及其 DER SHA-256 摘要。
func gatewayCSR(t *testing.T, nodeID uuid.UUID, key crypto.Signer) (csrPEM []byte, digest []byte) {
	t.Helper()
	csr, err := pki.NewGatewayCSR(nodeID, key)
	if err != nil {
		t.Fatalf("NewGatewayCSR: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	sum := sha256.Sum256(csr.Raw)
	return pemBytes, sum[:]
}

// nodeToken 以节点密钥签发注册/恢复令牌（绑定 CSR 摘要）。
func nodeToken(t *testing.T, key []byte, nodeID uuid.UUID, purpose store.JWTPurpose, digest []byte) string {
	t.Helper()
	token, err := pki.IssueNodeToken(key, pki.IssueTokenParams{
		NodeID: nodeID, Purpose: purpose, CSRDigest: digest,
	})
	if err != nil {
		t.Fatalf("IssueNodeToken: %v", err)
	}
	return token
}

// mustGatewayCert 以测试 CA 签发并登记一张指定有效期的网关客户端证书。
func (f *fixture) mustGatewayCert(t *testing.T, nodeID uuid.UUID, key *ecdsa.PrivateKey, notBefore, notAfter time.Time) (*x509.Certificate, *store.Certificate) {
	t.Helper()
	leaf, der := signGatewayCert(t, f.ca, nodeID, &key.PublicKey, notBefore, notAfter)
	rec, err := f.st.InsertCertificate(context.Background(), store.InsertCertificateParams{
		Kind:              store.CertificateGatewayClient,
		SerialNumber:      leaf.SerialNumber.String(),
		FingerprintSHA256: pki.FingerprintSHA256(der),
		Subject:           leaf.Subject.CommonName,
		NodeID:            &nodeID,
		NotBefore:         notBefore,
		NotAfter:          notAfter,
		PEM:               string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	})
	if err != nil {
		t.Fatalf("InsertCertificate: %v", err)
	}
	return leaf, rec
}

// signGatewayCert 以给定 CA 签发网关身份编码证书（不登记）。
func signGatewayCert(t *testing.T, ca *pki.CA, nodeID uuid.UUID, pub crypto.PublicKey, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: nodeID.String()},
		URIs:        []*url.URL{pki.GatewayNodeURI(nodeID)},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, pub, ca.PrivateKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return leaf, der
}

// --- TLS 入口与客户端夹具 ---

func (f *fixture) enrollmentServer(t *testing.T) *httptest.Server {
	t.Helper()
	h, err := NewHandler(f.svc, f.gate)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterEnrollment(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = f.serverCerts.TLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) managementServer(t *testing.T) *httptest.Server {
	t.Helper()
	h, err := NewHandler(f.svc, f.gate)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterManagement(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = f.gate.TLSConfig(f.serverCerts)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// tlsClient 构造核验测试 CA 服务端身份的客户端；clientCert 非空时携带客户端证书。
func tlsClient(t *testing.T, ca *pki.CA, clientCert *tls.Certificate) *http.Client {
	t.Helper()
	cfg := &tls.Config{
		RootCAs:    ca.CertPool(),
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
	}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func clientTLSCert(leaf *x509.Certificate, key *ecdsa.PrivateKey) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

// registerResult 注册成功后的客户端证书与密钥（供 mTLS 续期）。
type registerResult struct {
	leaf *x509.Certificate
	key  *ecdsa.PrivateKey
	rec  *store.Certificate
}

// registerViaHTTP 经 enrollment 入口注册，返回解析后的客户端证书。
func (f *fixture) registerViaHTTP(t *testing.T, srvURL string, nodeID uuid.UUID, jwtKey []byte) registerResult {
	t.Helper()
	key := newGatewayKey(t)
	csrPEM, digest := gatewayCSR(t, nodeID, key)
	token := nodeToken(t, jwtKey, nodeID, store.JWTRegister, digest)
	client := tlsClient(t, f.ca, nil)
	resp := postJSON(t, client, srvURL+"/node/v1/register", map[string]string{
		"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("注册应 200，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	var body struct {
		ClientCertPEM string `json:"client_cert_pem"`
		CACertPEM     string `json:"ca_cert_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解析注册响应: %v", err)
	}
	leaf := parseCertPEM(t, body.ClientCertPEM)
	rec, err := f.st.CertificateBySerial(context.Background(), leaf.SerialNumber.String())
	if err != nil {
		t.Fatalf("CertificateBySerial: %v", err)
	}
	return registerResult{leaf: leaf, key: key, rec: rec}
}

// --- HTTP 助手 ---

func postJSONErr(client *http.Client, url string, body any) (*http.Response, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return client.Do(req)
}

func postJSON(t *testing.T, client *http.Client, url string, body any) *http.Response {
	t.Helper()
	resp, err := postJSONErr(client, url, body)
	if err != nil {
		t.Fatalf("发送请求: %v", err)
	}
	return resp
}

func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应: %v", err)
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return ""
	}
	return body.Error.Code
}

func parseCertPEM(t *testing.T, pemText string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatalf("非法证书 PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return leaf
}

func countRows(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("统计 %s: %v", table, err)
	}
	return n
}
