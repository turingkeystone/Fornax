package store

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// F05-fix 名称复用（迁移 00009）：instances/volumes 的 (project_id, name) 唯一
// 改为部分唯一索引，仅约束未删除状态（deleted 之外）；删除后同名可再登记，
// 活跃重名仍拒绝。并发同名登记由部分唯一索引兜底，只有一个成功。

func insertInstanceNamed(t *testing.T, s *Store, projectID, nodeID uuid.UUID, name, state string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, '{}'::jsonb, $4) RETURNING id`,
		projectID, nodeID, name, state).Scan(&id)
	if err != nil {
		t.Fatalf("登记实例 %q: %v", name, err)
	}
	return id
}

func insertVolumeNamed(t *testing.T, s *Store, projectID, nodeID, poolID uuid.UUID, name, state string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, state)
		VALUES ($1, $2, $3, $4, 1073741824, $5) RETURNING id`,
		projectID, nodeID, poolID, name, state).Scan(&id)
	if err != nil {
		t.Fatalf("登记卷 %q: %v", name, err)
	}
	return id
}

func TestInstanceNameReuseAfterDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	name := "reuse-" + uuid.NewString()[:8]

	first := insertInstanceNamed(t, s, project, node, name, "running")

	// 活跃重名拒绝（部分唯一索引仍约束未删除状态）。
	_, err := s.Pool().Exec(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config)
		VALUES ($1, $2, $3, '{}'::jsonb)`, project, node, name)
	if pgCode(err) != "23505" {
		t.Fatalf("活跃重名应 23505，得到 %v", err)
	}

	// 删除确认后同名再登记成功；旧记录保留。
	if _, err := s.Pool().Exec(ctx,
		`UPDATE instances SET lifecycle_state = 'deleted' WHERE id = $1`, first); err != nil {
		t.Fatalf("置删除态: %v", err)
	}
	second := insertInstanceNamed(t, s, project, node, name, "pending")
	if second == first {
		t.Fatal("同名重建应为新记录")
	}

	// 新记录活跃期间重名仍拒绝。
	_, err = s.Pool().Exec(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config)
		VALUES ($1, $2, $3, '{}'::jsonb)`, project, node, name)
	if pgCode(err) != "23505" {
		t.Fatalf("活跃重名应 23505，得到 %v", err)
	}

	// 多条同名已删除记录可共存（历史不占用名称）。
	if _, err := s.Pool().Exec(ctx,
		`UPDATE instances SET lifecycle_state = 'deleted' WHERE id = $1`, second); err != nil {
		t.Fatalf("置删除态: %v", err)
	}
	insertInstanceNamed(t, s, project, node, name, "pending")
	var n int
	if err := s.Pool().QueryRow(ctx,
		`SELECT count(*) FROM instances WHERE project_id = $1 AND name = $2`, project, name).Scan(&n); err != nil {
		t.Fatalf("统计同名记录: %v", err)
	}
	if n != 3 {
		t.Fatalf("同名记录应共 3 条（2 已删除 + 1 活跃），得到 %d", n)
	}

	// 其他 Project 同名不受影响（名称按 Project 作用域）。
	other := mustUser(t, s)
	otherProject := mustProject(t, s, node, other)
	insertInstanceNamed(t, s, otherProject, node, name, "pending")
}

func TestVolumeNameReuseAfterDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	pool := mustPool(t, s, node)
	name := "reuse-" + uuid.NewString()[:8]

	first := insertVolumeNamed(t, s, project, node, pool, name, "available")

	_, err := s.Pool().Exec(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824)`, project, node, pool, name)
	if pgCode(err) != "23505" {
		t.Fatalf("活跃重名应 23505，得到 %v", err)
	}

	if _, err := s.Pool().Exec(ctx,
		`UPDATE volumes SET state = 'deleted' WHERE id = $1`, first); err != nil {
		t.Fatalf("置删除态: %v", err)
	}
	second := insertVolumeNamed(t, s, project, node, pool, name, "pending")
	if second == first {
		t.Fatal("同名重建应为新记录")
	}

	_, err = s.Pool().Exec(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
		VALUES ($1, $2, $3, $4, 1073741824)`, project, node, pool, name)
	if pgCode(err) != "23505" {
		t.Fatalf("活跃重名应 23505，得到 %v", err)
	}
}

// TestConcurrentInsertSameName 并发同名登记（各自独立事务，不经受理锁键）：
// 部分唯一索引兜底，恰好一个提交成功，其余 ErrResourceConflict。
func TestConcurrentInsertSameName(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	pool := mustPool(t, s, node)
	const workers = 8

	t.Run("instances", func(t *testing.T) {
		var jobID uuid.UUID
		if err := s.Pool().QueryRow(ctx,
			`INSERT INTO jobs (kind, node_id) VALUES ('instance_create', $1) RETURNING id`, node).Scan(&jobID); err != nil {
			t.Fatalf("创建任务: %v", err)
		}
		name := "conc-" + uuid.NewString()[:8]
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				tx, err := s.Pool().Begin(ctx)
				if err != nil {
					errs[i] = err
					return
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if err := InsertInstanceTx(ctx, tx, InsertInstanceParams{
					ID: uuid.New(), ProjectID: project, NodeID: node, Name: name,
					CreatedJobID: jobID,
				}); err != nil {
					errs[i] = err
					return
				}
				errs[i] = tx.Commit(ctx)
			}(i)
		}
		wg.Wait()
		assertExactlyOneSuccess(t, errs)
		var n int
		if err := s.Pool().QueryRow(ctx,
			`SELECT count(*) FROM instances WHERE project_id = $1 AND name = $2`, project, name).Scan(&n); err != nil {
			t.Fatalf("统计实例: %v", err)
		}
		if n != 1 {
			t.Fatalf("同名实例应只有 1 条，得到 %d", n)
		}
	})

	t.Run("volumes", func(t *testing.T) {
		name := "conc-" + uuid.NewString()[:8]
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				tx, err := s.Pool().Begin(ctx)
				if err != nil {
					errs[i] = err
					return
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if err := InsertVolumeTx(ctx, tx, InsertVolumeParams{
					ID: uuid.New(), ProjectID: project, NodeID: node, PoolID: pool,
					Name: name, SizeBytes: 1073741824,
				}); err != nil {
					errs[i] = err
					return
				}
				errs[i] = tx.Commit(ctx)
			}(i)
		}
		wg.Wait()
		assertExactlyOneSuccess(t, errs)
		var n int
		if err := s.Pool().QueryRow(ctx,
			`SELECT count(*) FROM volumes WHERE project_id = $1 AND name = $2`, project, name).Scan(&n); err != nil {
			t.Fatalf("统计卷: %v", err)
		}
		if n != 1 {
			t.Fatalf("同名卷应只有 1 条，得到 %d", n)
		}
	})
}

func assertExactlyOneSuccess(t *testing.T, errs []error) {
	t.Helper()
	success := 0
	for _, err := range errs {
		if err == nil {
			success++
			continue
		}
		if !errors.Is(err, ErrResourceConflict) {
			t.Fatalf("失败方应 ErrResourceConflict，得到 %v", err)
		}
	}
	if success != 1 {
		t.Fatalf("并发同名登记应恰好 1 个成功，得到 %d", success)
	}
}
