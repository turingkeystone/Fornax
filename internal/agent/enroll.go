package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// EnrollClient 为注册/恢复/续期的客户端接口（F07 端点）。注册/恢复走
// enrollment TLS 入口（仅服务端 TLS，JWT 身份）；续期走管理 mTLS 入口
// （当前客户端证书身份）。真实 HTTP 实现见 httpEnrollClient；测试可注入 fake。
type EnrollClient interface {
	Register(ctx context.Context, nodeID uuid.UUID, csrPEM []byte, token string) (certPEM, caPEM []byte, err error)
	Recover(ctx context.Context, nodeID uuid.UUID, csrPEM []byte, token string) (certPEM, caPEM []byte, err error)
	Renew(ctx context.Context, csrPEM []byte) (certPEM, caPEM []byte, err error)
}

// SSHMaterialRegistrar 为节点 SSH Client 公钥登记客户端接口（F20，管理 mTLS
// 入口 POST /node/v1/ssh-material，当前客户端证书身份）。独立于 EnrollClient
// （F10 既有 fake 不需实现）；真实 httpEnrollClient 实现之，节点引导 provisioning
// 经此登记公钥。测试注入实现该接口的 fake。
type SSHMaterialRegistrar interface {
	RegisterSSHMaterial(ctx context.Context, nodeID uuid.UUID, publicKey string) error
}

// httpEnrollClient 为 F07 HTTP 端点客户端。enrollment 入口核验服务端证书
// （私有 CA）；管理入口以当前客户端证书 mTLS（热读取，续期切换后生效）。
type httpEnrollClient struct {
	enrollmentAddr string
	managementAddr string
	serverName     string
	caPool         *x509.CertPool
	clientCert     func() *tls.Certificate
	enrollHTTP     *http.Client
	renewHTTP      *http.Client
}

func newHTTPEnrollClient(enrollmentAddr, managementAddr, serverName string, caPool *x509.CertPool, clientCert func() *tls.Certificate) *httpEnrollClient {
	enrollTLS := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: caPool, ServerName: serverName}
	renewTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: caPool, ServerName: serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return clientCert(), nil
		},
	}
	return &httpEnrollClient{
		enrollmentAddr: enrollmentAddr, managementAddr: managementAddr,
		serverName: serverName, caPool: caPool, clientCert: clientCert,
		enrollHTTP: &http.Client{Transport: &http.Transport{TLSClientConfig: enrollTLS}, Timeout: 30 * time.Second},
		renewHTTP:  &http.Client{Transport: &http.Transport{TLSClientConfig: renewTLS}, Timeout: 30 * time.Second},
	}
}

type enrollResponse struct {
	ClientCertPEM string `json:"client_cert_pem"`
	CACertPEM     string `json:"ca_cert_pem"`
}

func (c *httpEnrollClient) Register(ctx context.Context, nodeID uuid.UUID, csrPEM []byte, token string) ([]byte, []byte, error) {
	return c.enroll(ctx, "register", nodeID, csrPEM, token)
}

func (c *httpEnrollClient) Recover(ctx context.Context, nodeID uuid.UUID, csrPEM []byte, token string) ([]byte, []byte, error) {
	return c.enroll(ctx, "recover", nodeID, csrPEM, token)
}

func (c *httpEnrollClient) enroll(ctx context.Context, action string, nodeID uuid.UUID, csrPEM []byte, token string) ([]byte, []byte, error) {
	if c.enrollmentAddr == "" {
		return nil, nil, fmt.Errorf("agent: 注册/恢复需配置 EnrollmentAddr（enrollment 入口地址）")
	}
	body, err := json.Marshal(map[string]string{
		"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token,
	})
	if err != nil {
		return nil, nil, err
	}
	url := "https://" + c.enrollmentAddr + "/node/v1/" + action
	return c.post(ctx, c.enrollHTTP, url, body)
}

func (c *httpEnrollClient) Renew(ctx context.Context, csrPEM []byte) ([]byte, []byte, error) {
	body, err := json.Marshal(map[string]string{"csr_pem": string(csrPEM)})
	if err != nil {
		return nil, nil, err
	}
	url := "https://" + c.managementAddr + "/node/v1/renew"
	return c.post(ctx, c.renewHTTP, url, body)
}

// RegisterSSHMaterial 经管理 mTLS 入口登记节点 SSH Client 公钥（F20）。
// 以当前客户端证书身份（renewHTTP 热读取证书）POST；幂等（服务端 upsert）。
// 公钥为 authorized_keys 单行；错误只引用端点与状态，不含密钥材料。
func (c *httpEnrollClient) RegisterSSHMaterial(ctx context.Context, nodeID uuid.UUID, publicKey string) error {
	body, err := json.Marshal(map[string]string{
		"node_id": nodeID.String(), "client_public_key": publicKey,
	})
	if err != nil {
		return err
	}
	url := "https://" + c.managementAddr + "/node/v1/ssh-material"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.renewHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("agent: 登记节点 SSH 公钥: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("agent: 读取 SSH 公钥登记响应: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent: 登记节点 SSH 公钥返回 %d: %s", resp.StatusCode, truncate(string(data), 256))
	}
	return nil
}

func (c *httpEnrollClient) post(ctx context.Context, client *http.Client, url string, body []byte) ([]byte, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: 请求 %s: %w", url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("agent: 读取响应: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("agent: %s 返回 %d: %s", url, resp.StatusCode, truncate(string(data), 256))
	}
	var er enrollResponse
	if err := json.Unmarshal(data, &er); err != nil {
		return nil, nil, fmt.Errorf("agent: 解析响应: %w", err)
	}
	if er.ClientCertPEM == "" {
		return nil, nil, fmt.Errorf("agent: 响应缺少客户端证书")
	}
	return []byte(er.ClientCertPEM), []byte(er.CACertPEM), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// bootstrap 引导客户端凭据（设计 §3.2）：无证书走注册、证书过期（或凭据
// 损坏/丢失）走恢复、有效则直连。返回可用的客户端证书。
func bootstrap(ctx context.Context, cfg Config, creds CredentialStore, enroll EnrollClient, caPool *x509.CertPool) (*tls.Certificate, error) {
	cert, err := creds.Load()
	switch {
	case err != nil:
		// 凭据损坏/丢失：走恢复（旧证书仍有效时 Controller 要求管理员批准）。
		return enrollAndSwap(ctx, cfg, creds, enroll, caPool, "recover")
	case cert == nil:
		return enrollAndSwap(ctx, cfg, creds, enroll, caPool, "register")
	case certExpired(cert, time.Now()):
		return enrollAndSwap(ctx, cfg, creds, enroll, caPool, "recover")
	default:
		return cert, nil
	}
}

// enrollAndSwap 生成新密钥 + CSR，按用途注册/恢复，核验并原子持久化凭据。
func enrollAndSwap(ctx context.Context, cfg Config, creds CredentialStore, enroll EnrollClient, caPool *x509.CertPool, action string) (*tls.Certificate, error) {
	key, csrPEM, digest, err := newKeyAndCSR(cfg.NodeID)
	if err != nil {
		return nil, err
	}
	var certPEM []byte
	switch action {
	case "register":
		token, terr := pki.IssueNodeToken(cfg.JWTKey, pki.IssueTokenParams{
			NodeID: cfg.NodeID, Purpose: store.JWTRegister, CSRDigest: digest,
		})
		if terr != nil {
			return nil, terr
		}
		certPEM, _, err = enroll.Register(ctx, cfg.NodeID, csrPEM, token)
	case "recover":
		token, terr := pki.IssueNodeToken(cfg.JWTKey, pki.IssueTokenParams{
			NodeID: cfg.NodeID, Purpose: store.JWTRecover, CSRDigest: digest,
		})
		if terr != nil {
			return nil, terr
		}
		certPEM, _, err = enroll.Recover(ctx, cfg.NodeID, csrPEM, token)
	default:
		return nil, fmt.Errorf("agent: 未知引导动作 %q", action)
	}
	if err != nil {
		return nil, fmt.Errorf("agent: %s: %w", action, err)
	}
	return verifyAndSwap(certPEM, key, creds, caPool, cfg.NodeID)
}

// renewCredentials 正常续期（设计 §3.2）：有效 mTLS 身份 → 新私钥 + CSR →
// 核验并原子切换凭据。返回新证书；切换失败保留旧凭据（由调用方回滚内存态）。
func renewCredentials(ctx context.Context, cfg Config, creds CredentialStore, enroll EnrollClient, caPool *x509.CertPool) (*tls.Certificate, error) {
	key, csrPEM, _, err := newKeyAndCSR(cfg.NodeID)
	if err != nil {
		return nil, err
	}
	certPEM, _, err := enroll.Renew(ctx, csrPEM)
	if err != nil {
		return nil, fmt.Errorf("agent: 续期: %w", err)
	}
	return verifyAndSwap(certPEM, key, creds, caPool, cfg.NodeID)
}

// newKeyAndCSR 生成 ECDSA P-256 密钥与节点身份 CSR，返回密钥、CSR PEM 与
// CSR DER 的 SHA-256 摘要（注册/恢复 JWT 绑定用）。
func newKeyAndCSR(nodeID uuid.UUID) (*ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("agent: 生成客户端密钥: %w", err)
	}
	csr, err := pki.NewGatewayCSR(nodeID, key)
	if err != nil {
		return nil, nil, nil, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	digest := sha256.Sum256(csr.Raw)
	return key, csrPEM, digest[:], nil
}

// verifyAndSwap 核验签发的客户端证书（链 + 身份 + 有效期），与本地私钥配对，
// 原子持久化（Swap），返回 tls.Certificate。
func verifyAndSwap(certPEM []byte, key *ecdsa.PrivateKey, creds CredentialStore, caPool *x509.CertPool, nodeID uuid.UUID) (*tls.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("agent: 非法客户端证书 PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("agent: 解析客户端证书: %w", err)
	}
	// 时钟偏移容差（复查 M2）：签发侧 NotBefore=Controller now，Agent 时钟
	// 落后少量时新签发证书不应判未生效——NotBefore 在未来且容差内时以
	// NotBefore 时刻核验链；超出容差明确拒绝并提示时钟同步。NotAfter 侧
	// 随后经 certExpired 严格复核（过期即过期）。
	now := time.Now()
	verifyTime := now
	if now.Before(leaf.NotBefore) {
		if leaf.NotBefore.Sub(now) > clockSkewTolerance {
			return nil, fmt.Errorf("agent: 签发证书未生效（超出时钟偏移容差，请检查节点与 Controller 时钟同步）")
		}
		verifyTime = leaf.NotBefore
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       caPool,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: verifyTime,
	}); err != nil {
		return nil, fmt.Errorf("agent: 客户端证书链核验失败: %w", err)
	}
	id, err := pki.ParseGatewayIdentity(leaf)
	if err != nil {
		return nil, err
	}
	if id != nodeID {
		return nil, fmt.Errorf("agent: 签发证书身份与节点不符")
	}
	if certExpired(&tls.Certificate{Certificate: [][]byte{block.Bytes}, Leaf: leaf}, now) {
		return nil, fmt.Errorf("agent: 签发证书已过期或未生效（请检查节点与 Controller 时钟同步）")
	}
	keyPEM, err := encodeKeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := creds.Swap(certPEM, keyPEM); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	return &cert, nil
}
