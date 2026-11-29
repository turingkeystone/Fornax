package main

import (
	"context"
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

	"github.com/turingkeystone/fornax/internal/nodemgr"
	"github.com/turingkeystone/fornax/internal/store"
)

// cmd/worker 接入测试：embedded-postgres（沿用 F02 基建，非 root 用户态、无 Docker）
// 验证启动迁移 + 领取循环 + 优雅退出；F09 跨进程分发（DispatchClient → 内部
// dispatch 端点）接线以 httptest 桩服务端验证（真实流下发全链在 internal/nodemgr）。
var testPGDSN string

const testInternalToken = "test-internal-token"

// dispatchStub 启动内部 dispatch 端点桩服务，handler 决定响应（核验共享密钥）。
func dispatchStub(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+nodemgr.DispatchPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testInternalToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "unauthenticated"}})
			return
		}
		respond(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writeStubCode(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code}})
}

// mustReadyNode 插入满足 F09 写入接受判定的就绪节点（连接/心跳/同步/对账/组件健康）。
func mustReadyNode(t *testing.T, st *store.Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	health := `{"appHealthy":true,"components":[{"name":"executor","healthy":true}]}`
	if err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO nodes (name, state, connection_status, sync_status, reconcile_status, health_summary, last_seen_at)
		VALUES ($1, 'enabled', 'online', 'synced', 'ready', $2, now()) RETURNING id`,
		"node-"+uuid.NewString()[:8], health).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func workerArgs(dsn, url string) []string {
	return []string{"-database-url", dsn, "-controller-internal-url", url, "-internal-token", testInternalToken,
		"-claim-interval", "10ms", "-reclaim-interval", "10ms"}
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f05-worker-pg")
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

func newWorkerTestDB(t *testing.T) string {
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
	return dsn
}

// run 启动迁移与领取循环，ctx 取消后优雅退出。
func TestRunStartsAndShutsDown(t *testing.T) {
	dsn := newWorkerTestDB(t)
	ctx := context.Background()

	// 首次分发到达桩服务即证明启动全部完成（迁移含 goose 收尾已返回 + 领取循环
	// 已在运行），以该 channel 信号确定性同步，取代固定 sleep。
	started := make(chan struct{})
	var once sync.Once
	srv := dispatchStub(t, func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(started) })
		writeStubCode(w, http.StatusServiceUnavailable, "deferred")
	})

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- run(runCtx, workerArgs(dsn, srv.URL), noEnv) }()

	// run 自行迁移空库（保留“启动迁移”覆盖）；待全部迁移 DDL 提交后入队一个
	// 就绪节点任务供领取循环分发。负载下启动可能超过任意固定窗口，提前取消会
	// 落在 Up(ctx) 中途——goose 收尾（取最新版本/释放会话锁）仍依赖 ctx——使 run
	// 返回 context.Canceled；故须等领取循环真正运行后再取消。
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	waitMigrated(t, st)
	nodeID := mustReadyNode(t, st)
	if _, _, err := st.EnqueueJob(ctx, store.EnqueueJobParams{Kind: "instance_power", TargetKind: "instance", NodeID: &nodeID}); err != nil {
		t.Fatal(err)
	}

	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("等待领取循环启动超时")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run 优雅退出应返回 nil，得到 %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run 未在取消后退出")
	}
}

// waitMigrated 轮询等待 run 完成全部数据库迁移 DDL（末位迁移 00014 的表可见）。
// 仅用于确定何时可安全入队任务，不在此取消 run，故 goose 收尾是否结束不影响。
func waitMigrated(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var exists bool
		if err := st.Pool().QueryRow(ctx,
			`SELECT to_regclass('public.project_pool_grants') IS NOT NULL`).Scan(&exists); err != nil {
			t.Fatalf("查询迁移状态: %v", err)
		}
		if exists {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("等待数据库迁移完成超时")
}

// 内部端点返回 deferred：领取的任务退回队列（不取消、不计尝试）。
func TestRunRequeuesOnDeferred(t *testing.T) {
	dsn := newWorkerTestDB(t)
	ctx := context.Background()
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		t.Fatal(err)
	}
	nodeID := mustReadyNode(t, st)
	job, _, err := st.EnqueueJob(ctx, store.EnqueueJobParams{Kind: "instance_power", TargetKind: "instance", NodeID: &nodeID})
	if err != nil {
		t.Fatal(err)
	}
	srv := dispatchStub(t, func(w http.ResponseWriter, _ *http.Request) {
		writeStubCode(w, http.StatusServiceUnavailable, "deferred")
	})

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- run(runCtx, workerArgs(dsn, srv.URL), noEnv) }()
	sawClaimed := false
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		j, err := st.GetJob(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status == store.JobCancelled || j.Status == store.JobDispatched || j.Status == store.JobPendingVerification {
			t.Fatalf("deferred 不应取消/分发任务: %s", j.Status)
		}
		if j.Attempts > 1 {
			t.Fatalf("退回不应累积尝试次数: %d", j.Attempts)
		}
		if j.Status == store.JobClaimed {
			sawClaimed = true
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	if !sawClaimed {
		t.Fatal("应观察到领取循环领取任务")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run 未退出")
	}
	j, err := st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status == store.JobClaimed {
		// 取消恰好落在领取提交窗口：由租约回收恢复（设计 §2.4）。
		if _, err := st.Pool().Exec(ctx,
			"UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1", job.ID); err != nil {
			t.Fatal(err)
		}
		requeued, _, err := st.ReclaimExpiredLeases(ctx)
		if err != nil || requeued == 0 {
			t.Fatalf("租约回收应恢复遗留领取: %d %v", requeued, err)
		}
		j, err = st.GetJob(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	if j.Status != store.JobQueued {
		t.Fatalf("任务应留在队列（或经租约回收退回），得到 %s", j.Status)
	}
	if j.Attempts > 1 {
		t.Fatalf("退回不应累积尝试次数: %d", j.Attempts)
	}
}

// 内部端点返回接收回执：任务置 dispatched 并登记接收回执（跨进程分发接线）。
func TestRunDispatchesViaInternalEndpoint(t *testing.T) {
	dsn := newWorkerTestDB(t)
	ctx := context.Background()
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		t.Fatal(err)
	}
	nodeID := mustReadyNode(t, st)
	job, _, err := st.EnqueueJob(ctx, store.EnqueueJobParams{Kind: "instance_power", TargetKind: "instance", NodeID: &nodeID})
	if err != nil {
		t.Fatal(err)
	}
	srv := dispatchStub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"receipt": map[string]any{
			"connection_generation": 7,
			"received_at":           time.Now().UTC().Format(time.RFC3339),
			"payload":               map[string]string{"phase": "dispatched"},
		}})
	})

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- run(runCtx, workerArgs(dsn, srv.URL), noEnv) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, err := st.GetJob(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status == store.JobDispatched {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	j, err := st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobDispatched {
		t.Fatalf("任务应置 dispatched，得到 %s", j.Status)
	}
	receipts, err := st.ListJobReceipts(ctx, job.ID)
	if err != nil || len(receipts) == 0 {
		t.Fatalf("应登记接收回执: %d %v", len(receipts), err)
	}
	if receipts[0].ConnectionGeneration != 7 {
		t.Fatalf("接收回执代次应为 7，得到 %d", receipts[0].ConnectionGeneration)
	}
}

// 内部端点返回 not_submitted：确定未提交，任务取消。
func TestRunCancelsOnNotSubmitted(t *testing.T) {
	dsn := newWorkerTestDB(t)
	ctx := context.Background()
	st, err := store.New(ctx, store.DefaultConfig(dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		t.Fatal(err)
	}
	nodeID := mustReadyNode(t, st)
	job, _, err := st.EnqueueJob(ctx, store.EnqueueJobParams{Kind: "instance_power", TargetKind: "instance", NodeID: &nodeID})
	if err != nil {
		t.Fatal(err)
	}
	srv := dispatchStub(t, func(w http.ResponseWriter, _ *http.Request) { writeStubCode(w, http.StatusConflict, "not_submitted") })

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- run(runCtx, workerArgs(dsn, srv.URL), noEnv) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, err := st.GetJob(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status == store.JobCancelled {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	j, err := st.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != store.JobCancelled {
		t.Fatalf("确定未提交应取消，得到 %s", j.Status)
	}
}
