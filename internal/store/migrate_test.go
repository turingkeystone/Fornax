package store

import (
	"context"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/turingkeystone/fornax/internal/store/migrations"
)

func TestMigrateUpStatusDown(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())

	entries, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatalf("读取迁移目录: %v", err)
	}
	want := len(entries)

	status, err := m.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(status) != want {
		t.Fatalf("期望 %d 个迁移，得到 %d", want, len(status))
	}
	for _, st := range status {
		if st.State != "pending" {
			t.Fatalf("初始状态应为 pending，得到 %s", st.State)
		}
	}

	results, err := m.Up(ctx)
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	if len(results) != want {
		t.Fatalf("期望应用 %d 个迁移，得到 %d", want, len(results))
	}

	// 版本表存在：goose 始终插入初始版本 0，另加每个迁移一条已应用记录。
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM goose_db_version`).Scan(&n); err != nil {
		t.Fatalf("查询版本表: %v", err)
	}
	if n != want+1 {
		t.Fatalf("版本表期望 %d 条记录（含初始版本 0），得到 %d", want+1, n)
	}

	status, err = m.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	for _, st := range status {
		if st.State != "applied" {
			t.Fatalf("应用后状态应为 applied，得到 %s", st.State)
		}
	}

	// 重复 Up 无操作。
	results, err = m.Up(ctx)
	if err != nil {
		t.Fatalf("重复 Up: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("重复 Up 期望 0 个结果，得到 %d", len(results))
	}

	// 全部回滚后业务表消失。
	if _, err := m.DownTo(ctx, 0); err != nil {
		t.Fatalf("DownTo(0): %v", err)
	}
	var tables int
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'goose_db_version'`).Scan(&tables); err != nil {
		t.Fatalf("查询表数量: %v", err)
	}
	if tables != 0 {
		t.Fatalf("回滚后期望 0 张业务表，得到 %d", tables)
	}

	// 回滚后可重新应用。
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("回滚后重新 Up: %v", err)
	}
}

func TestMigrateStepwise(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())

	if _, err := m.UpTo(ctx, 3); err != nil {
		t.Fatalf("UpTo(3): %v", err)
	}
	if !tableExists(t, s, "jobs") {
		t.Fatal("UpTo(3) 后 jobs 应存在")
	}
	if tableExists(t, s, "instances") {
		t.Fatal("UpTo(3) 后 instances 不应存在")
	}

	if _, err := m.Down(ctx); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if tableExists(t, s, "jobs") {
		t.Fatal("Down 后 jobs 不应存在")
	}
	if !tableExists(t, s, "certificates") {
		t.Fatal("Down 后 certificates 应仍存在")
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("补齐 Up: %v", err)
	}
	if !tableExists(t, s, "metrics_samples") {
		t.Fatal("补齐后 metrics_samples 应存在")
	}
}

// TestMigrateGrantsDeleteScope 迁移 00008：instance_delete 由 Project 作用域
// 调整为实例作用域；既有 Project 级删除授权被清理（fail-closed，假设无生产数据），
// Down 恢复旧约束并清理实例级删除授权。
func TestMigrateGrantsDeleteScope(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())

	if _, err := m.UpTo(ctx, 7); err != nil {
		t.Fatalf("UpTo(7): %v", err)
	}
	userID := mustUser(t, s)
	nodeID := mustNode(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	instID := mustInstance(t, s, projectID, nodeID)

	// 旧约束（00005）下 Project 作用域 instance_delete 可落库。
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO grants (user_id, scope, target_id, permission)
		VALUES ($1, 'project', $2, 'instance_delete')`, userID, projectID); err != nil {
		t.Fatalf("旧约束下 Project 级删除授权应可落库: %v", err)
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up（应用 00008）: %v", err)
	}
	// 既有 Project 级删除授权被清理。
	var n int
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM grants WHERE permission = 'instance_delete'`).Scan(&n); err != nil {
		t.Fatalf("查询删除授权: %v", err)
	}
	if n != 0 {
		t.Fatalf("迁移后既有 Project 级删除授权应被清理，得到 %d 条", n)
	}
	// 新约束：Project 级拒绝（23514），实例级允许。
	_, err := s.Pool().Exec(ctx, `
		INSERT INTO grants (user_id, scope, target_id, permission)
		VALUES ($1, 'project', $2, 'instance_delete')`, userID, projectID)
	if pgCode(err) != "23514" {
		t.Fatalf("新约束下 Project 级删除授权应 23514，得到 %v", err)
	}
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO grants (user_id, scope, target_id, permission)
		VALUES ($1, 'instance', $2, 'instance_delete')`, userID, instID); err != nil {
		t.Fatalf("新约束下实例级删除授权应可落库: %v", err)
	}

	// Down 回滚：实例级删除授权被清理，旧约束恢复。
	if _, err := m.DownTo(ctx, 7); err != nil {
		t.Fatalf("DownTo(7): %v", err)
	}
	if err := s.Pool().QueryRow(ctx, `
		SELECT count(*) FROM grants WHERE permission = 'instance_delete'`).Scan(&n); err != nil {
		t.Fatalf("查询删除授权: %v", err)
	}
	if n != 0 {
		t.Fatalf("回滚后实例级删除授权应被清理，得到 %d 条", n)
	}
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO grants (user_id, scope, target_id, permission)
		VALUES ($1, 'instance', $2, 'instance_delete')`, userID, instID)
	if pgCode(err) != "23514" {
		t.Fatalf("旧约束下实例级删除授权应 23514，得到 %v", err)
	}
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO grants (user_id, scope, target_id, permission)
		VALUES ($1, 'project', $2, 'instance_delete')`, userID, projectID); err != nil {
		t.Fatalf("旧约束恢复后 Project 级删除授权应可落库: %v", err)
	}
}

// TestMigrateNameReuse 迁移 00009：instances/volumes 名称唯一改为部分唯一索引
// （仅约束未删除状态）。旧约束下已删除记录仍占用名称；迁移后删除可同名再登记，
// 活跃重名仍拒绝；Down 恢复全量约束（须先清理重复名称）。
func TestMigrateNameReuse(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())

	if _, err := m.UpTo(ctx, 8); err != nil {
		t.Fatalf("UpTo(8): %v", err)
	}
	userID := mustUser(t, s)
	nodeID := mustNode(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	poolID := mustPool(t, s, nodeID)
	name := "reuse-" + uuid.NewString()[:8]
	insertInstanceNamed(t, s, projectID, nodeID, name, "deleted")
	insertVolumeNamed(t, s, projectID, nodeID, poolID, name, "deleted")

	// 旧约束（00004）：已删除记录占用名称，同名登记被拒。
	_, err := s.Pool().Exec(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config)
		VALUES ($1, $2, $3, '{}'::jsonb)`, projectID, nodeID, name)
	if pgCode(err) != "23505" {
		t.Fatalf("旧约束下同名实例应 23505，得到 %v", err)
	}
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824)`, projectID, nodeID, poolID, name)
	if pgCode(err) != "23505" {
		t.Fatalf("旧约束下同名卷应 23505，得到 %v", err)
	}

	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up（应用 00009）: %v", err)
	}

	// 迁移后：已删除记录不占用名称，同名再登记成功。
	newInst := insertInstanceNamed(t, s, projectID, nodeID, name, "pending")
	newVol := insertVolumeNamed(t, s, projectID, nodeID, poolID, name, "pending")
	// 活跃重名仍拒绝。
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config)
		VALUES ($1, $2, $3, '{}'::jsonb)`, projectID, nodeID, name)
	if pgCode(err) != "23505" {
		t.Fatalf("迁移后活跃重名实例应 23505，得到 %v", err)
	}
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824)`, projectID, nodeID, poolID, name)
	if pgCode(err) != "23505" {
		t.Fatalf("迁移后活跃重名卷应 23505，得到 %v", err)
	}

	// Down 回滚：清理重复名称（各保留一条已删除记录）后恢复全量约束。
	if _, err := s.Pool().Exec(ctx, `DELETE FROM instances WHERE id = $1`, newInst); err != nil {
		t.Fatalf("清理重复实例: %v", err)
	}
	if _, err := s.Pool().Exec(ctx, `DELETE FROM volumes WHERE id = $1`, newVol); err != nil {
		t.Fatalf("清理重复卷: %v", err)
	}
	if _, err := m.DownTo(ctx, 8); err != nil {
		t.Fatalf("DownTo(8): %v", err)
	}
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config)
		VALUES ($1, $2, $3, '{}'::jsonb)`, projectID, nodeID, name)
	if pgCode(err) != "23505" {
		t.Fatalf("旧约束恢复后已删除记录应占用名称，得到 %v", err)
	}
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824)`, projectID, nodeID, poolID, name)
	if pgCode(err) != "23505" {
		t.Fatalf("旧约束恢复后已删除记录应占用名称，得到 %v", err)
	}
}

// TestMigrateFailedRollbackKeepsVersionTable 失败迁移整体回滚：版本表不记录
// 失败版本，先前已应用版本保留（复查应修项 5 迁移类覆盖）。
// 以自定义 fs.FS 注入失败迁移（embed.FS 不可变），goose 用法与 Migrator.provider 一致。
func TestMigrateFailedRollbackKeepsVersionTable(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	fsys := fstest.MapFS{
		"00001_ok.sql": &fstest.MapFile{Data: []byte(`-- +goose Up
CREATE TABLE mig_ok (id int);
-- +goose Down
DROP TABLE mig_ok;
`)},
		"00002_bad.sql": &fstest.MapFile{Data: []byte(`-- +goose Up
CREATE TABLE mig_bad (id int);
INSERT INTO mig_missing_table VALUES (1);
-- +goose Down
DROP TABLE mig_bad;
`)},
	}
	db := stdlib.OpenDBFromPool(s.Pool())
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys)
	if err != nil {
		t.Fatalf("创建 provider: %v", err)
	}
	defer p.Close() // Provider.Close 关闭传入的 *sql.DB（不关闭底层池）

	if _, err := p.Up(ctx); err == nil {
		t.Fatal("失败迁移应报错")
	}
	if !tableExists(t, s, "mig_ok") {
		t.Fatal("先前成功迁移的表应保留")
	}
	if tableExists(t, s, "mig_bad") {
		t.Fatal("失败迁移应整体回滚，不留部分表")
	}
	var maxVersion int64
	if err := s.Pool().QueryRow(ctx, `SELECT max(version_id) FROM goose_db_version`).Scan(&maxVersion); err != nil {
		t.Fatal(err)
	}
	if maxVersion != 1 {
		t.Fatalf("版本表应停在成功版本 1，得到 %d", maxVersion)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM goose_db_version`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 { // 初始版本 0 + 成功的 00001
		t.Fatalf("版本表期望 2 条记录，得到 %d", n)
	}
}

// TestMigrateConcurrentUp 双 Migrator 并发 Up 同一未迁移数据库：会话锁串行化，
// 均成功、合计恰应用全部迁移一次、版本表无重复（复查应修项 5 迁移类覆盖，R8 回归）。
func TestMigrateConcurrentUp(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	entries, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	want := len(entries)

	migrators := []*Migrator{NewMigrator(s.Pool()), NewMigrator(s.Pool())}
	start := make(chan struct{})
	results := make([][]*MigrationResult, len(migrators))
	errs := make([]error, len(migrators))
	var wg sync.WaitGroup
	for i, m := range migrators {
		wg.Add(1)
		go func(i int, m *Migrator) {
			defer wg.Done()
			<-start
			results[i], errs[i] = m.Up(ctx)
		}(i, m)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("并发 Up %d: %v", i, err)
		}
	}
	if total := len(results[0]) + len(results[1]); total != want {
		t.Fatalf("合计应恰应用 %d 个迁移一次，得到 %d", want, total)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM goose_db_version`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != want+1 {
		t.Fatalf("版本表期望 %d 条记录（含初始 0），得到 %d", want+1, n)
	}
	var maxVersion int64
	if err := s.Pool().QueryRow(ctx, `SELECT max(version_id) FROM goose_db_version`).Scan(&maxVersion); err != nil {
		t.Fatal(err)
	}
	if maxVersion != int64(want) {
		t.Fatalf("最终版本应为 %d，得到 %d", want, maxVersion)
	}
}

func tableExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var exists bool
	err := s.Pool().QueryRow(context.Background(), `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'public' AND table_name = $1
		)`, name).Scan(&exists)
	if err != nil {
		t.Fatalf("查询表 %s: %v", name, err)
	}
	return exists
}
