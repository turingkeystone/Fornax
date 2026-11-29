package nodehub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/enroll"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// 与 internal/enroll、internal/store 测试一致：embedded-postgres 真实进程
// （非 root 用户态、无 Docker），V18 = PostgreSQL 18.3；生产 PG19 实机验证
// 在目标部署环境补做。测试 CA/密钥/凭据一律随机生成于测试内，不入仓库。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f08-nodehub-pg")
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
	rootCfg, err := pgx.ParseConfig(testPGDSN)
	if err != nil {
		root.Close(ctx)
		t.Fatalf("解析 DSN: %v", err)
	}
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable", rootCfg.Port, dbName)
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

// fixture 汇总测试所需的存储、门控、事件与 Hub。
type fixture struct {
	st          *store.Store
	ca          *pki.CA
	gate        *enroll.Gate
	events      *enroll.Notifier
	serverCerts *pki.ServerCertManager
	hub         *Hub
	// jobs 为最终回执确认服务（与生产接线同口径：Hub.Confirmer 注入
	// jobs.Service.ConfirmReceipt，复查 B2）。
	jobs *jobs.Service
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureConfig(t, Config{})
}

func newFixtureConfig(t *testing.T, cfg Config) *fixture {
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
	events := enroll.NewNotifier()
	gate, err := enroll.NewGate(ca, st, events)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	serverCerts, err := pki.NewServerCertManager(ctx, ca, st, []string{"localhost"})
	if err != nil {
		t.Fatalf("NewServerCertManager: %v", err)
	}
	cfg.Store = st
	cfg.Gate = gate
	cfg.Events = events
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("authz.NewEngine: %v", err)
	}
	jobsSvc, err := jobs.NewService(st, engine)
	if err != nil {
		t.Fatalf("jobs.NewService: %v", err)
	}
	if cfg.Confirmer == nil {
		cfg.Confirmer = jobsSvc.ConfirmReceipt
	}
	hub, err := New(cfg)
	if err != nil {
		t.Fatalf("nodehub.New: %v", err)
	}
	t.Cleanup(hub.Close)
	return &fixture{st: st, ca: ca, gate: gate, events: events, serverCerts: serverCerts, hub: hub, jobs: jobsSvc}
}

// managementServer 启动管理 mTLS 入口（与 cmd/controller 同口径：ALPN h2 +
// http/1.1，HTTP2 Keepalive 60/20，gRPC 经 HTTPHandler 挂载）。
func (f *fixture) managementServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/node.v1.NodeManagement/", f.hub.HTTPHandler())
	srv := httptest.NewUnstartedServer(mux)
	tlsCfg := f.gate.TLSConfig(f.serverCerts)
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	srv.TLS = tlsCfg
	srv.Config.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: DefaultKeepaliveTime,
		PingTimeout:     DefaultKeepaliveTimeout,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) mustNode(t *testing.T) uuid.UUID {
	t.Helper()
	n, err := f.st.InsertNode(context.Background(), "node-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("InsertNode: %v", err)
	}
	return n.ID
}

// nodeCert 以测试 CA 签发并登记节点客户端证书（身份编码 CN + URI SAN）。
func (f *fixture) nodeCert(t *testing.T, nodeID uuid.UUID) (*tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: nodeID.String()},
		URIs:        []*url.URL{pki.GatewayNodeURI(nodeID)},
		NotBefore:   now.Add(-time.Minute),
		NotAfter:    now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, f.ca.Certificate, &key.PublicKey, f.ca.PrivateKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	_, err = f.st.InsertCertificate(context.Background(), store.InsertCertificateParams{
		Kind:              store.CertificateGatewayClient,
		SerialNumber:      leaf.SerialNumber.String(),
		FingerprintSHA256: pki.FingerprintSHA256(der),
		Subject:           leaf.Subject.CommonName,
		NodeID:            &nodeID,
		NotBefore:         template.NotBefore,
		NotAfter:          template.NotAfter,
		PEM:               string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	})
	if err != nil {
		t.Fatalf("InsertCertificate: %v", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// dial 建立到管理入口的 gRPC 客户端（核验测试 CA 服务端身份）。
func (f *fixture) dial(t *testing.T, srv *httptest.Server, clientCert *tls.Certificate) nodev1.NodeManagementClient {
	t.Helper()
	addr := strings.TrimPrefix(srv.URL, "https://")
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    f.ca.CertPool(),
		ServerName: "localhost",
	}
	if clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*clientCert}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return nodev1.NewNodeManagementClient(conn)
}

// openStream 完成 Hello/HelloAck 握手，返回流与代次。
func openStream(t *testing.T, client nodev1.NodeManagementClient, nodeID uuid.UUID, pending []*nodev1.PendingReceipt) (nodev1.NodeManagement_StreamClient, int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	stream, err := client.Stream(ctx)
	if err != nil {
		t.Fatalf("打开管理流: %v", err)
	}
	if err := stream.Send(&nodev1.AgentMessage{Body: &nodev1.AgentMessage_Hello{Hello: &nodev1.Hello{
		NodeId:          nodeID.String(),
		AgentVersion:    "test-agent",
		Capabilities:    json.RawMessage(`{"executor":true}`),
		PendingReceipts: pending,
	}}}); err != nil {
		t.Fatalf("发送 Hello: %v", err)
	}
	msg, err := stream.Recv()
	if err != nil {
		t.Fatalf("接收 HelloAck: %v", err)
	}
	ack := msg.GetHelloAck()
	if ack == nil {
		t.Fatalf("首消息应为 HelloAck，得到 %v", msg)
	}
	return stream, ack.GetGeneration()
}

// recvMessage 在时限内接收一条管理消息。
func recvMessage(t *testing.T, stream nodev1.NodeManagement_StreamClient, timeout time.Duration) *nodev1.ControllerMessage {
	t.Helper()
	type result struct {
		msg *nodev1.ControllerMessage
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := stream.Recv()
		ch <- result{msg, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("接收管理消息: %v", r.err)
		}
		return r.msg
	case <-time.After(timeout):
		t.Fatal("接收管理消息超时")
		return nil
	}
}

// waitFor 轮询等待条件成立。
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", msg)
}

func (f *fixture) enqueueJob(t *testing.T, nodeID uuid.UUID, resourceKeys []string) *store.Job {
	t.Helper()
	job, _, err := f.st.EnqueueJob(context.Background(), store.EnqueueJobParams{
		Kind:         "instance_power",
		NodeID:       &nodeID,
		TargetKind:   "instance",
		Params:       json.RawMessage(`{"action":"start"}`),
		ResourceKeys: resourceKeys,
	})
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	return job
}

func (f *fixture) claimAndDispatch(t *testing.T, job *store.Job) {
	t.Helper()
	ctx := context.Background()
	claimed, err := f.st.ClaimJobs(ctx, "test-worker", 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimJobs: %v (n=%d)", err, len(claimed))
	}
	receipt, err := f.hub.Send(ctx, claimed[0])
	if err != nil {
		t.Fatalf("hub.Send: %v", err)
	}
	if receipt.ConnectionGeneration <= 0 {
		t.Fatalf("接收回执应携带代次: %+v", receipt)
	}
	if err := f.st.MarkJobDispatched(ctx, job.ID, "test-worker"); err != nil {
		t.Fatalf("MarkJobDispatched: %v", err)
	}
}

func countTable(t *testing.T, st *store.Store, table string, where string, args ...any) int {
	t.Helper()
	var n int
	q := "SELECT count(*) FROM " + table
	if where != "" {
		q += " WHERE " + where
	}
	if err := st.Pool().QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("统计 %s: %v", table, err)
	}
	return n
}
