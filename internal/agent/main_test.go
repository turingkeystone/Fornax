package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/pki"
)

// 测试基建：测试 CA（随机密钥，不入仓库）+ fake enroll 客户端 + bufconn
// fake controller（F08 proto/nodeconn 基建）+ fake executor/adapter + 临时
// SQLite。不依赖真实 Controller/Executor/Adapter/Incus/Warpgate（F11/F14 联调）。

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// --- 测试 CA ---

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	pool    *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 CA 密钥: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("自签 CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析 CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{
		cert: cert, key: key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pool:    pool,
	}
}

// issueClientCert 以测试 CA 签发节点客户端证书（新生成密钥，身份编码 CN + URI SAN）。
func (ca *testCA) issueClientCert(t *testing.T, nodeID uuid.UUID, notBefore, notAfter time.Time) (certPEM, keyPEM []byte, cert *tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成客户端密钥: %v", err)
	}
	certPEM, cert = ca.issueForPublicKey(t, nodeID, &key.PublicKey, notBefore, notAfter)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("序列化客户端私钥: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, cert
}

// issueForPublicKey 以测试 CA 为指定公钥签发节点客户端证书（与真实 CA 一致：
// 签发使用 CSR 提交的公钥，证书与提交方私钥匹配）。
func (ca *testCA) issueForPublicKey(t *testing.T, nodeID uuid.UUID, pub any, notBefore, notAfter time.Time) (certPEM []byte, cert *tls.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: nodeID.String()},
		URIs:         []*url.URL{pki.GatewayNodeURI(nodeID)},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatalf("签发客户端证书: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析客户端证书: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, &tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf}
}

// --- fake enroll 客户端 ---

type fakeEnroll struct {
	t      *testing.T
	ca     *testCA
	nodeID uuid.UUID
	mu     sync.Mutex
	calls  []string // "register"/"recover"/"renew"
	// notBefore/notAfter 控制签发证书的有效期（默认现在-1m 起 7 天）。
	notBefore time.Time
	notAfter  time.Time
	// rejectRenew 模拟 F07 管理入口门控：过期客户端证书的续期被拒绝。
	rejectRenew bool
}

func (f *fakeEnroll) record(action string) {
	f.mu.Lock()
	f.calls = append(f.calls, action)
	f.mu.Unlock()
}

func (f *fakeEnroll) snapshotCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// issueForCSR 解析 CSR 并为其公钥签发证书（与真实 enroll 一致）。
func (f *fakeEnroll) issueForCSR(csrPEM []byte) ([]byte, []byte, error) {
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		return nil, nil, err
	}
	nb, na := f.notBefore, f.notAfter
	if nb.IsZero() {
		nb = time.Now().Add(-time.Minute)
	}
	if na.IsZero() {
		na = time.Now().Add(pki.GatewayCertValidity)
	}
	certPEM, _ := f.ca.issueForPublicKey(f.t, f.nodeID, csr.PublicKey, nb, na)
	return certPEM, f.ca.certPEM, nil
}

func (f *fakeEnroll) Register(_ context.Context, _ uuid.UUID, csrPEM []byte, _ string) ([]byte, []byte, error) {
	f.record("register")
	return f.issueForCSR(csrPEM)
}

func (f *fakeEnroll) Recover(_ context.Context, _ uuid.UUID, csrPEM []byte, _ string) ([]byte, []byte, error) {
	f.record("recover")
	return f.issueForCSR(csrPEM)
}

func (f *fakeEnroll) Renew(_ context.Context, csrPEM []byte) ([]byte, []byte, error) {
	f.record("renew")
	if f.rejectRenew {
		return nil, nil, fmt.Errorf("enroll: 客户端证书已过期（管理入口门控拒绝）")
	}
	return f.issueForCSR(csrPEM)
}

func newFakeEnroll(t *testing.T, ca *testCA, nodeID uuid.UUID) *fakeEnroll {
	return &fakeEnroll{t: t, ca: ca, nodeID: nodeID}
}

// --- bufconn fake controller（F08 proto）---

type fakeController struct {
	nodev1.UnimplementedNodeManagementServer
	mu          sync.Mutex
	gen         int64
	hellos      []*nodev1.Hello
	receipts    []*nodev1.TaskReceipt
	reports     []*nodev1.ReconcileReport
	sshStatuses []*nodev1.SSHApplyStatus
	heartbeats  []*nodev1.Heartbeat
	metrics     []*nodev1.MetricsReport
	stream      nodev1.NodeManagement_StreamServer
	onStream    func(nodev1.NodeManagement_StreamServer, *nodev1.Hello, int64) error
	lis         *bufconn.Listener
	gs          *grpc.Server
	// F08 §5 代次规则（复查 B2/M8 验证基建）：过期代次回执仅接受本连接
	// Hello 声明者（一次性消费），其余拒绝；genReports 记录默认循环收到
	// 报告时的连接代次；rejected 记录拒绝确认；streamDone 供测试强制断线。
	declared   map[int64]map[fcReceiptKey]struct{}
	genReports []fcGenReport
	rejected   []*nodev1.ReceiptAck
	streamDone chan struct{}
	doneOnce   *sync.Once
}

type fcReceiptKey struct {
	jobID string
	gen   int64
}

type fcGenReport struct {
	gen    int64
	report *nodev1.ReconcileReport
}

func newFakeController(t *testing.T) *fakeController {
	t.Helper()
	fc := &fakeController{lis: bufconn.Listen(1 << 20)}
	fc.gs = grpc.NewServer()
	nodev1.RegisterNodeManagementServer(fc.gs, fc)
	go func() { _ = fc.gs.Serve(fc.lis) }()
	t.Cleanup(func() { fc.gs.Stop(); _ = fc.lis.Close() })
	return fc
}

func (f *fakeController) dialOptions() []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return f.lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}
}

func (f *fakeController) Stream(stream nodev1.NodeManagement_StreamServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := msg.GetHello()
	if hello == nil {
		return fmt.Errorf("首消息须为 Hello")
	}
	f.mu.Lock()
	f.gen++
	gen := f.gen
	f.hellos = append(f.hellos, hello)
	f.stream = stream
	if f.declared == nil {
		f.declared = make(map[int64]map[fcReceiptKey]struct{})
	}
	decl := make(map[fcReceiptKey]struct{})
	for _, pr := range hello.GetPendingReceipts() {
		decl[fcReceiptKey{jobID: pr.GetJobId(), gen: pr.GetGeneration()}] = struct{}{}
	}
	f.declared[gen] = decl
	done := make(chan struct{})
	f.streamDone = done
	f.doneOnce = new(sync.Once)
	f.mu.Unlock()
	if err := stream.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_HelloAck{
		HelloAck: &nodev1.HelloAck{Generation: gen, NeedReconcile: true},
	}}); err != nil {
		return err
	}
	if f.onStream != nil {
		return f.onStream(stream, hello, gen)
	}
	msgs := make(chan *nodev1.AgentMessage, 64)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				close(msgs)
				return
			}
			select {
			case msgs <- m:
			case <-stream.Context().Done():
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return fmt.Errorf("fake: 模拟断线")
		case m, ok := <-msgs:
			if !ok {
				return fmt.Errorf("fake: 流结束")
			}
			f.handleAgentMessage(stream, gen, m)
		}
	}
}

// handleAgentMessage 默认循环消息处理：回执按 F08 §5 代次规则接受/拒绝，
// 其余消息记录；对账报告额外记录到达时的连接代次。
func (f *fakeController) handleAgentMessage(stream nodev1.NodeManagement_StreamServer, gen int64, msg *nodev1.AgentMessage) {
	if r := msg.GetReceipt(); r != nil {
		key := fcReceiptKey{jobID: r.GetJobId(), gen: r.GetGeneration()}
		f.mu.Lock()
		accept := r.GetGeneration() == gen
		if !accept {
			if _, ok := f.declared[gen][key]; ok {
				accept = true
				delete(f.declared[gen], key)
			}
		}
		f.mu.Unlock()
		if !accept {
			ack := &nodev1.ReceiptAck{
				JobId: r.GetJobId(), Generation: r.GetGeneration(),
				Rejected: true, RejectReason: "stale_generation",
			}
			f.mu.Lock()
			f.rejected = append(f.rejected, ack)
			f.mu.Unlock()
			_ = stream.Send(&nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{ReceiptAck: ack}})
			return
		}
	}
	f.record(msg)
	if rp := msg.GetReconcileReport(); rp != nil {
		f.mu.Lock()
		f.genReports = append(f.genReports, fcGenReport{gen: gen, report: rp})
		f.mu.Unlock()
	}
}

// disconnect 强制关断当前管理流（测试模拟断线重连）。
func (f *fakeController) disconnect() {
	f.mu.Lock()
	once := f.doneOnce
	done := f.streamDone
	f.mu.Unlock()
	if once != nil {
		once.Do(func() { close(done) })
	}
}

func (f *fakeController) snapshotRejected() []*nodev1.ReceiptAck {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.ReceiptAck(nil), f.rejected...)
}

func (f *fakeController) snapshotGenReports() []fcGenReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fcGenReport(nil), f.genReports...)
}

func (f *fakeController) ReportMetrics(_ context.Context, r *nodev1.MetricsReport) (*nodev1.MetricsAck, error) {
	f.mu.Lock()
	f.metrics = append(f.metrics, r)
	f.mu.Unlock()
	return &nodev1.MetricsAck{SamplesRecorded: 1}, nil
}

func (f *fakeController) record(msg *nodev1.AgentMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case msg.GetReceipt() != nil:
		f.receipts = append(f.receipts, msg.GetReceipt())
	case msg.GetReconcileReport() != nil:
		f.reports = append(f.reports, msg.GetReconcileReport())
	case msg.GetSshStatus() != nil:
		f.sshStatuses = append(f.sshStatuses, msg.GetSshStatus())
	case msg.GetHeartbeat() != nil:
		f.heartbeats = append(f.heartbeats, msg.GetHeartbeat())
	}
}

func (f *fakeController) send(msg *nodev1.ControllerMessage) error {
	f.mu.Lock()
	s := f.stream
	f.mu.Unlock()
	if s == nil {
		return fmt.Errorf("无管理流")
	}
	return s.Send(msg)
}

func (f *fakeController) snapshotReceipts() []*nodev1.TaskReceipt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.TaskReceipt(nil), f.receipts...)
}

func (f *fakeController) snapshotReports() []*nodev1.ReconcileReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.ReconcileReport(nil), f.reports...)
}

func (f *fakeController) snapshotSSHStatuses() []*nodev1.SSHApplyStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.SSHApplyStatus(nil), f.sshStatuses...)
}

func (f *fakeController) snapshotHeartbeats() []*nodev1.Heartbeat {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.Heartbeat(nil), f.heartbeats...)
}

func (f *fakeController) snapshotHellos() []*nodev1.Hello {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.Hello(nil), f.hellos...)
}

func (f *fakeController) snapshotMetrics() []*nodev1.MetricsReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*nodev1.MetricsReport(nil), f.metrics...)
}

// --- 通用等待 ---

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

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("生成随机密钥: %v", err)
	}
	return key
}
