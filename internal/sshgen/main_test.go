package sshgen

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/turingkeystone/fornax/internal/adapter"
	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// F15 SSH 期望配置与就绪门控测试：embedded-postgres 真实进程（非 root、
// 无 Docker，沿用 F02 测试基建；生产 PG19 实机验证待部署环境）+ F08 通道
// 基建（fake Pusher 模拟 SSHApply 下发/节点确认；nodehub 门控顺序断言见
// internal/nodehub）。真实 Warpgate 端到端待部署环境（F20）。

var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f15-sshgen-pg")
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
	rootCfg, _ := pgx.ParseConfig(testPGDSN)
	dsn := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/%s?sslmode=disable", rootCfg.Port, dbName)
	t.Cleanup(func() {
		defer root.Close(context.Background())
		_, _ = root.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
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

// fakePusher 模拟 F08 SSHApply 下发：记录调用；offline=true 时返回
// ErrNoConnection（离线节点）；autoConfirm=true 时模拟节点应用确认
// （读期望版本并落 applied/last_valid，等价 SSHApplyStatus 上报）。
type fakePusher struct {
	mu          sync.Mutex
	calls       []uuid.UUID
	offline     bool
	autoConfirm bool
	st          *store.Store
	confirmErr  error
}

func (p *fakePusher) SendSSHApply(ctx context.Context, nodeID uuid.UUID) error {
	p.mu.Lock()
	p.calls = append(p.calls, nodeID)
	offline, auto := p.offline, p.autoConfirm
	p.mu.Unlock()
	if offline {
		return ErrNoConnection
	}
	if auto {
		version, _, err := p.st.SSHSnapshot(ctx, nodeID)
		if err != nil {
			return err
		}
		return p.st.UpdateSSHApplyStatus(ctx, nodeID, version, version)
	}
	return nil
}

func (p *fakePusher) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

func (p *fakePusher) setOffline(v bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.offline = v
}

// --- 种子助手 ---

func mustUser(t *testing.T, st *store.Store, username string) uuid.UUID {
	t.Helper()
	u, err := st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), username)
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	return u.ID
}

func mustNode(t *testing.T, st *store.Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := st.Pool().QueryRow(context.Background(),
		`INSERT INTO nodes (name) VALUES ($1) RETURNING id`, "node-"+uuid.NewString()[:8]).Scan(&id); err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	return id
}

func mustProject(t *testing.T, st *store.Store, nodeID, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := st.Pool().QueryRow(context.Background(),
		`INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3) RETURNING id`,
		nodeID, userID, "p-"+uuid.NewString()[:12]).Scan(&id); err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	return id
}

// mustInstance 登记实例并置生命周期/SSH 地址（直接 SQL，测试种子）。
func mustInstance(t *testing.T, st *store.Store, projectID, nodeID uuid.UUID, name, lifecycle, address string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state, ssh_address)
		VALUES ($1, $2, $3, '{}'::jsonb, $4, NULLIF($5, '')) RETURNING id`,
		projectID, nodeID, name, lifecycle, address).Scan(&id); err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return id
}

func mustAccount(t *testing.T, st *store.Store, nodeID, userID uuid.UUID, username string) {
	t.Helper()
	tx, err := st.Pool().Begin(context.Background())
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := store.AllocateLinuxAccountTx(context.Background(), tx, nodeID, userID, username); err != nil {
		t.Fatalf("分配账户: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("提交账户事务: %v", err)
	}
}

// testHostKeyLine 生成测试用 ed25519 公钥行（随机密钥，不入仓库）。
func testHostKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := genTestKey()
	if err != nil {
		t.Fatalf("生成测试密钥: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func genTestKey() (ssh.PublicKey, ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return signer.PublicKey(), signer, nil
}

// testRSAKeyLine 生成测试用 RSA 公钥行（2048 位，随机，不入仓库）。
func testRSAKeyLine(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成 RSA 测试密钥: %v", err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("转换 RSA 公钥: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func mustHostKeys(t *testing.T, st *store.Store, instanceID uuid.UUID, lines ...string) {
	t.Helper()
	tx, err := st.Pool().Begin(context.Background())
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	inputs := make([]store.HostKeyInput, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
		if err != nil {
			t.Fatalf("解析测试公钥: %v", err)
		}
		inputs = append(inputs, store.HostKeyInput{
			Algorithm: fields[0], PublicKey: line, FingerprintSHA256: ssh.FingerprintSHA256(pub),
		})
	}
	if err := store.RegisterInstanceHostKeysTx(context.Background(), tx, instanceID, inputs); err != nil {
		t.Fatalf("登记 Host Key: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("提交 Host Key 事务: %v", err)
	}
}

func mustGrant(t *testing.T, st *store.Store, userID uuid.UUID, scope store.Scope, targetID *uuid.UUID, perm store.Permission) {
	t.Helper()
	grantor := mustUser(t, st, "grantor-"+uuid.NewString()[:8])
	if _, err := st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: scope, TargetID: targetID, Permission: perm, GrantedBy: grantor,
	}); err != nil {
		t.Fatalf("写入授权: %v", err)
	}
}

func mustUserKey(t *testing.T, st *store.Store, userID uuid.UUID, line, comment string) uuid.UUID {
	t.Helper()
	fields := strings.Fields(line)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
	if err != nil {
		t.Fatalf("解析测试公钥: %v", err)
	}
	k, err := st.CreateUserSSHKey(context.Background(), userID,
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub), comment)
	if err != nil {
		t.Fatalf("登记用户公钥: %v", err)
	}
	return k.ID
}

func mustEndpoint(t *testing.T, st *store.Store, nodeID uuid.UUID) {
	t.Helper()
	if err := st.SetNodeSSHEndpoint(context.Background(), nodeID, "node.example.test", 2222); err != nil {
		t.Fatalf("登记节点入口: %v", err)
	}
}

// readyFixture 构造一个完全就绪的实例环境（节点入口/账户/地址/Host Key/
// ssh 授权/用户公钥齐备），返回各标识。
type readyFixture struct {
	st       *store.Store
	node     uuid.UUID
	owner    uuid.UUID
	project  uuid.UUID
	instance uuid.UUID
	keyLine  string
}

func newReadyFixture(t *testing.T) *readyFixture {
	t.Helper()
	st := newTestStore(t)
	f := &readyFixture{st: st}
	f.node = mustNode(t, st)
	mustEndpoint(t, st, f.node)
	f.owner = mustUser(t, st, "alice")
	f.project = mustProject(t, st, f.node, f.owner)
	mustAccount(t, st, f.node, f.owner, "alice")
	f.instance = mustInstance(t, st, f.project, f.node, "inst-1", "running", "10.0.0.2")
	mustHostKeys(t, st, f.instance, testHostKeyLine(t))
	mustGrant(t, st, f.owner, store.ScopeInstance, &f.instance, store.PermissionSSH)
	f.keyLine = testHostKeyLine(t)
	mustUserKey(t, st, f.owner, f.keyLine, "laptop")
	return f
}

// --- HTTP 测试基建（假 OIDC discovery + 真实会话，沿用 F13 模式）---

func (f *readyFixture) panelServer(t *testing.T, pusher ApplyPusher) (*httptest.Server, *authz.Engine) {
	t.Helper()
	var discovery *httptest.Server
	dmux := http.NewServeMux()
	dmux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                discovery.URL,
			"authorization_endpoint":                discovery.URL + "/authorize",
			"token_endpoint":                        discovery.URL + "/token",
			"jwks_uri":                              discovery.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	discovery = httptest.NewServer(dmux)
	t.Cleanup(discovery.Close)
	pat := make([]byte, 16)
	_, _ = rand.Read(pat)
	ah, err := auth.NewHandler(context.Background(), auth.Config{
		Issuer: discovery.URL, ClientID: "test-client",
		RedirectURL: "https://panel.example.test/api/auth/callback",
		ServicePAT:  "pat-" + base64.RawURLEncoding.EncodeToString(pat),
	}, f.st)
	if err != nil {
		t.Fatalf("auth.NewHandler: %v", err)
	}
	engine, err := authz.NewEngine(f.st)
	if err != nil {
		t.Fatalf("authz.NewEngine: %v", err)
	}
	zh, err := authz.NewHandler(engine)
	if err != nil {
		t.Fatalf("authz.NewHandler: %v", err)
	}
	svc, err := New(Config{Store: f.st, Pusher: pusher})
	if err != nil {
		t.Fatalf("sshgen.New: %v", err)
	}
	h, err := NewHandler(svc, engine)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.Register(mux, ah, zh)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, engine
}

func sessionFor(t *testing.T, st *store.Store, userID uuid.UUID) string {
	t.Helper()
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := st.CreateSession(context.Background(), userID, sum[:], time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return token
}

func panelDo(t *testing.T, srv *httptest.Server, method, path, token, body string) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://panel.example.test")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decodeJSON(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
}

func mustParseSnapshot(t *testing.T, raw []byte) *adapter.Snapshot {
	t.Helper()
	snap, err := adapter.ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("解析快照: %v", err)
	}
	return snap
}
