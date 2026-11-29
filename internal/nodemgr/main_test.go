package nodemgr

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
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// 与 internal/nodehub 测试一致：embedded-postgres 真实进程（非 root 用户态、无 Docker），
// V18 = PostgreSQL 18.3；生产 PG19 实机验证在目标部署环境补做。测试 CA/密钥/凭据
// 一律随机生成于测试内，不入仓库。F08 测试通道基建（测试 CA + localhost TLS 管理入口）。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f09-nodemgr-pg")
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

// fixture 汇总测试所需的存储、门控、事件、Hub、任务服务、授权引擎与漂移服务。
type fixture struct {
	st          *store.Store
	ca          *pki.CA
	gate        *enroll.Gate
	events      *enroll.Notifier
	serverCerts *pki.ServerCertManager
	hub         *nodehub.Hub
	engine      *authz.Engine
	jobsSvc     *jobs.Service
	driftSvc    *DriftService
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
	events := enroll.NewNotifier()
	gate, err := enroll.NewGate(ca, st, events)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	serverCerts, err := pki.NewServerCertManager(ctx, ca, st, []string{"localhost"})
	if err != nil {
		t.Fatalf("NewServerCertManager: %v", err)
	}
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("authz.NewEngine: %v", err)
	}
	jobsSvc, err := jobs.NewService(st, engine)
	if err != nil {
		t.Fatalf("jobs.NewService: %v", err)
	}
	jobsSvc.SetWriteGate(WriteGate)
	// 最终回执经 F05 服务层确认（与生产接线同口径，复查 B2）。
	hub, err := nodehub.New(nodehub.Config{Store: st, Gate: gate, Events: events, Confirmer: jobsSvc.ConfirmReceipt})
	if err != nil {
		t.Fatalf("nodehub.New: %v", err)
	}
	t.Cleanup(hub.Close)
	driftSvc, err := NewDriftService(st, engine)
	if err != nil {
		t.Fatalf("NewDriftService: %v", err)
	}
	return &fixture{st: st, ca: ca, gate: gate, events: events, serverCerts: serverCerts,
		hub: hub, engine: engine, jobsSvc: jobsSvc, driftSvc: driftSvc}
}

// runManager 构建并运行 Manager（测试用短间隔），ctx 取消后等待退出。
func (f *fixture) runManager(t *testing.T, cfg ManagerConfig) *Manager {
	t.Helper()
	cfg.Store = f.st
	cfg.Hub = f.hub
	cfg.Jobs = f.jobsSvc
	mgr, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mgr.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Manager 未在取消后退出")
		}
	})
	return mgr
}

// managementServer 启动管理 mTLS 入口（与 cmd/controller 同口径）。
func (f *fixture) managementServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/node.v1.NodeManagement/", f.hub.HTTPHandler())
	srv := httptest.NewUnstartedServer(mux)
	tlsCfg := f.gate.TLSConfig(f.serverCerts)
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	srv.TLS = tlsCfg
	srv.Config.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: nodehub.DefaultKeepaliveTime,
		PingTimeout:     nodehub.DefaultKeepaliveTimeout,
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

func (f *fixture) enqueueJob(t *testing.T, nodeID uuid.UUID, kind string, resourceKeys []string) *store.Job {
	t.Helper()
	job, _, err := f.st.EnqueueJob(context.Background(), store.EnqueueJobParams{
		Kind:         kind,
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
	if err := f.st.MarkJobDispatched(ctx, job.ID, "test-worker"); err != nil {
		t.Fatalf("MarkJobDispatched: %v", err)
	}
	if _, err := f.st.RecordReceipt(ctx, store.ReceiptParams{
		JobID: job.ID, NodeID: *job.NodeID, ConnectionGeneration: receipt.ConnectionGeneration,
		Payload: json.RawMessage(`{"phase":"dispatched"}`), ReceivedAt: time.Now(),
	}); err != nil {
		t.Fatalf("RecordReceipt: %v", err)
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

// readyNodeSQL 直接把节点置为写入就绪（连接/心跳/同步/对账/组件健康），供不需
// 真实流的测试（漂移/分发/HTTP）使用。
func (f *fixture) readyNodeSQL(t *testing.T, nodeID uuid.UUID) {
	t.Helper()
	health := `{"appHealthy":true,"components":[{"name":"executor","healthy":true},{"name":"ssh-adapter","healthy":true},{"name":"warpgate","healthy":true}]}`
	if _, err := f.st.Pool().Exec(context.Background(), `
		UPDATE nodes SET connection_status='online', sync_status='synced', reconcile_status='ready',
			health_summary=$2, last_seen_at=now(), connection_generation=1 WHERE id=$1`, nodeID, health); err != nil {
		t.Fatalf("置就绪节点: %v", err)
	}
}

func (f *fixture) mustUser(t *testing.T) uuid.UUID {
	t.Helper()
	u, err := f.st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "u-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	return u.ID
}

func (f *fixture) grantPlatformAdmin(t *testing.T, userID uuid.UUID) {
	t.Helper()
	if _, err := f.st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: store.ScopePlatform, Permission: store.PermissionPlatformAdmin, GrantedBy: userID,
	}); err != nil {
		t.Fatalf("CreateGrant: %v", err)
	}
}

func (f *fixture) mustProject(t *testing.T, nodeID, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		nodeID, userID, "p-"+uuid.NewString()[:12]).Scan(&id); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	return id
}

func (f *fixture) mustInstance(t *testing.T, projectID, nodeID uuid.UUID, lifecycle string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	cfg := `{"root_disk":{"size_bytes":10737418240},"cpu_limit":2}`
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING id`,
		projectID, nodeID, "inst-"+uuid.NewString()[:8], cfg, lifecycle).Scan(&id); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return id
}

func (f *fixture) mustPool(t *testing.T, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver, is_default_root)
		VALUES ($1, $2, 'zfs', true) RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&id); err != nil {
		t.Fatalf("创建存储池: %v", err)
	}
	return id
}

func (f *fixture) mustVolume(t *testing.T, projectID, nodeID, poolID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(), `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, $4, 1073741824, 'available') RETURNING id`,
		projectID, nodeID, poolID, "vol-"+uuid.NewString()[:8]).Scan(&id); err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	return id
}

func (f *fixture) grantInstance(t *testing.T, userID, instanceID uuid.UUID, perm store.Permission) {
	t.Helper()
	if _, err := f.st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: store.ScopeInstance, TargetID: &instanceID, Permission: perm, GrantedBy: userID,
	}); err != nil {
		t.Fatalf("实例授权: %v", err)
	}
}

func (f *fixture) grantProject(t *testing.T, userID, projectID uuid.UUID, perm store.Permission) {
	t.Helper()
	if _, err := f.st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: store.ScopeProject, TargetID: &projectID, Permission: perm, GrantedBy: userID,
	}); err != nil {
		t.Fatalf("Project 授权: %v", err)
	}
}

// insertDrift 经 F08 InsertResourceEvent 登记一条 open 漂移，返回其标识。
func (f *fixture) insertDrift(t *testing.T, nodeID uuid.UUID, kind string, resourceID uuid.UUID, desired, actual json.RawMessage) uuid.UUID {
	t.Helper()
	if err := f.st.InsertResourceEvent(context.Background(), store.ResourceEventParams{
		NodeID: nodeID, Generation: 1, Kind: "resource", Payload: json.RawMessage(`{}`), ReceivedAt: time.Now(),
		Drifts: []store.DriftRecordParams{{ResourceKind: kind, ResourceID: resourceID, DesiredSnapshot: desired, ActualSnapshot: actual}},
	}); err != nil {
		t.Fatalf("登记漂移: %v", err)
	}
	var id uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(),
		`SELECT id FROM drift_records WHERE resource_id=$1 ORDER BY detected_at DESC LIMIT 1`, resourceID).Scan(&id); err != nil {
		t.Fatalf("读取漂移标识: %v", err)
	}
	return id
}
