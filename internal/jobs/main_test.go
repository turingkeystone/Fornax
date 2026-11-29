package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// 与 internal/store、internal/authz 测试一致：embedded-postgres 真实进程
// （非 root 用户态、无 Docker），V18 = PostgreSQL 18.3；生产 PG19 实机验证
// 在目标部署环境补做（沿用 F02 测试基建）。
var testPGDSN string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "f05-jobs-pg")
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

func newTestService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st := newTestStore(t)
	engine, err := authz.NewEngine(st)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	svc, err := NewService(st, engine)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, st
}

// --- 测试夹具 ---

func mustUser(t *testing.T, st *store.Store) uuid.UUID {
	t.Helper()
	u, err := st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	return u.ID
}

// mustNode 创建在线可用节点（enabled + online + synced，架构 x86_64）。
func mustNode(t *testing.T, st *store.Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO nodes (name, state, connection_status, sync_status, capabilities)
		VALUES ($1, 'enabled', 'online', 'synced', '{"architecture":"x86_64"}'::jsonb)
		RETURNING id`, "node-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建节点: %v", err)
	}
	return id
}

func setNodeField(t *testing.T, st *store.Store, nodeID uuid.UUID, field, value string) {
	t.Helper()
	_, err := st.Pool().Exec(context.Background(),
		"UPDATE nodes SET "+field+" = $2 WHERE id = $1", nodeID, value)
	if err != nil {
		t.Fatalf("更新节点 %s: %v", field, err)
	}
}

func mustProject(t *testing.T, st *store.Store, nodeID, userID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO projects (node_id, user_id, incus_name)
		VALUES ($1, $2, $3) RETURNING id`,
		nodeID, userID, "p-"+uuid.NewString()[:12]).Scan(&id)
	if err != nil {
		t.Fatalf("创建 Project: %v", err)
	}
	return id
}

func setInstanceLimit(t *testing.T, st *store.Store, projectID uuid.UUID, limit int32) {
	t.Helper()
	if _, err := st.Pool().Exec(context.Background(),
		"UPDATE projects SET instance_limit = $2 WHERE id = $1", projectID, limit); err != nil {
		t.Fatalf("设置容器上限: %v", err)
	}
}

// mustPool 创建节点默认根盘池。
func mustPool(t *testing.T, st *store.Store, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO storage_pools (node_id, name, driver, is_default_root)
		VALUES ($1, $2, 'zfs', true) RETURNING id`,
		nodeID, "pool-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建存储池: %v", err)
	}
	return id
}

func mustImageSource(t *testing.T, st *store.Store) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(),
		"SELECT id FROM image_sources WHERE name = 'images:'").Scan(&id)
	if err != nil {
		t.Fatalf("读取默认镜像来源: %v", err)
	}
	return id
}

// mustInstance 创建指定生命周期状态的实例（期望配置含镜像记录，供重建等使用）。
func mustInstance(t *testing.T, st *store.Store, projectID, nodeID uuid.UUID, lifecycle string) uuid.UUID {
	t.Helper()
	src := mustImageSource(t, st)
	cfg := fmt.Sprintf(`{"image":{"source_id":%q,"fingerprint":"fp-test","architecture":"x86_64"},"root_disk":{"size_bytes":10737418240}}`, src)
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING id`,
		projectID, nodeID, "inst-"+uuid.NewString()[:8], cfg, lifecycle).Scan(&id)
	if err != nil {
		t.Fatalf("创建实例: %v", err)
	}
	return id
}

// mustVolume 创建 available 状态的独立卷。
func mustVolume(t *testing.T, st *store.Store, projectID, nodeID, poolID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, $4, 1073741824, 'available') RETURNING id`,
		projectID, nodeID, poolID, "vol-"+uuid.NewString()[:8]).Scan(&id)
	if err != nil {
		t.Fatalf("创建卷: %v", err)
	}
	return id
}

func attachVolume(t *testing.T, st *store.Store, volumeID, instanceID uuid.UUID) {
	t.Helper()
	if _, err := st.Pool().Exec(context.Background(),
		"UPDATE volumes SET attached_instance_id = $2, state = 'attached' WHERE id = $1",
		volumeID, instanceID); err != nil {
		t.Fatalf("关联卷: %v", err)
	}
}

func mustGPU(t *testing.T, st *store.Store, nodeID uuid.UUID, exclusive bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := st.Pool().QueryRow(context.Background(), `
		INSERT INTO gpus (node_id, device_id, exclusive)
		VALUES ($1, $2, $3) RETURNING id`,
		nodeID, "GPU-"+uuid.NewString(), exclusive).Scan(&id)
	if err != nil {
		t.Fatalf("创建 GPU: %v", err)
	}
	return id
}

func mustGrant(t *testing.T, st *store.Store, userID uuid.UUID, scope store.Scope, targetID *uuid.UUID, perm store.Permission) {
	t.Helper()
	admin := mustUser(t, st)
	if _, err := st.CreateGrant(context.Background(), store.CreateGrantParams{
		UserID: userID, Scope: scope, TargetID: targetID, Permission: perm, GrantedBy: admin,
	}); err != nil {
		t.Fatalf("写入授权: %v", err)
	}
}

func grantProject(t *testing.T, st *store.Store, userID, projectID uuid.UUID, perm store.Permission) {
	t.Helper()
	mustGrant(t, st, userID, store.ScopeProject, &projectID, perm)
}

func grantInstance(t *testing.T, st *store.Store, userID, instanceID uuid.UUID, perm store.Permission) {
	t.Helper()
	mustGrant(t, st, userID, store.ScopeInstance, &instanceID, perm)
}

// createFixture 布置创建受理的完整前置：用户 + 在线节点 + Project + 池 +
// instance_create/volume_manage 授权。
type createFixture struct {
	user    uuid.UUID
	node    uuid.UUID
	project uuid.UUID
	pool    uuid.UUID
	source  uuid.UUID
}

func newCreateFixture(t *testing.T, st *store.Store) createFixture {
	t.Helper()
	f := createFixture{user: mustUser(t, st), node: mustNode(t, st)}
	f.project = mustProject(t, st, f.node, f.user)
	f.pool = mustPool(t, st, f.node)
	f.source = mustImageSource(t, st)
	grantProject(t, st, f.user, f.project, store.PermissionInstanceCreate)
	grantProject(t, st, f.user, f.project, store.PermissionVolumeManage)
	return f
}

func (f createFixture) createParams() InstanceCreateParams {
	return InstanceCreateParams{
		ProjectID: f.project,
		Name:      "inst-" + uuid.NewString()[:8],
		Image:     ImageParams{SourceID: f.source, Fingerprint: "fp-test", Architecture: "x86_64"},
		RootDisk:  RootDiskParams{SizeBytes: 10737418240},
	}
}

// --- 断言助手 ---

func assertErrKind(t *testing.T, err error, kind error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("期望错误 %v（%s），得到 nil", kind, reason)
	}
	if !errors.Is(err, kind) {
		t.Fatalf("期望错误种类 %v，得到 %v", kind, err)
	}
	if reason != "" && Reason(err) != reason {
		t.Fatalf("期望原因码 %s，得到 %s（%v）", reason, Reason(err), err)
	}
}

// assertNoJobs 断言库内无任何任务（原子性：受理失败不留任务）。
func assertNoJobs(t *testing.T, st *store.Store) {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM jobs").Scan(&n); err != nil {
		t.Fatalf("统计任务: %v", err)
	}
	if n != 0 {
		t.Fatalf("受理失败后不应留有任务，得到 %d", n)
	}
}

// assertNoPendingLocks 断言无未决资源锁。
func assertNoPendingLocks(t *testing.T, st *store.Store) {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM job_resource_locks WHERE released_at IS NULL").Scan(&n); err != nil {
		t.Fatalf("统计资源锁: %v", err)
	}
	if n != 0 {
		t.Fatalf("受理失败后不应留有未决锁，得到 %d", n)
	}
}

// assertNoPendingLocksFor 断言未决资源锁总数为 want（原子性：失败受理不新增锁）。
func assertNoPendingLocksFor(t *testing.T, st *store.Store, want int) {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM job_resource_locks WHERE released_at IS NULL").Scan(&n); err != nil {
		t.Fatalf("统计资源锁: %v", err)
	}
	if n != want {
		t.Fatalf("未决锁数期望 %d，得到 %d", want, n)
	}
}

func assertJobStatus(t *testing.T, st *store.Store, jobID uuid.UUID, want store.JobStatus) {
	t.Helper()
	job, err := st.GetJob(context.Background(), jobID)
	if err != nil {
		t.Fatalf("读取任务: %v", err)
	}
	if job.Status != want {
		t.Fatalf("任务状态期望 %s，得到 %s", want, job.Status)
	}
}

func assertLocksPending(t *testing.T, st *store.Store, jobID uuid.UUID, wantPending bool) {
	t.Helper()
	locks, err := st.ListJobLocks(context.Background(), jobID)
	if err != nil {
		t.Fatalf("读取资源锁: %v", err)
	}
	if len(locks) == 0 {
		t.Fatal("任务应有资源锁")
	}
	for _, l := range locks {
		if (l.ReleasedAt == nil) != wantPending {
			t.Fatalf("锁 %s 未决状态期望 %v，得到 released_at=%v", l.ResourceKey, wantPending, l.ReleasedAt)
		}
	}
}

func instanceLifecycle(t *testing.T, st *store.Store, instanceID uuid.UUID) string {
	t.Helper()
	var state string
	err := st.Pool().QueryRow(context.Background(),
		"SELECT lifecycle_state FROM instances WHERE id = $1", instanceID).Scan(&state)
	if err != nil {
		t.Fatalf("读取实例状态: %v", err)
	}
	return state
}

func volumeState(t *testing.T, st *store.Store, volumeID uuid.UUID) (string, *uuid.UUID) {
	t.Helper()
	var state string
	var attached *uuid.UUID
	err := st.Pool().QueryRow(context.Background(),
		"SELECT state, attached_instance_id FROM volumes WHERE id = $1", volumeID).Scan(&state, &attached)
	if err != nil {
		t.Fatalf("读取卷状态: %v", err)
	}
	return state, attached
}

func countRows(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("统计 %s: %v", table, err)
	}
	return n
}
