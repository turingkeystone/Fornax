package store

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// F12-fix 账户映射中央持久化（迁移 00013）：分配稳定性/并发唯一/
// 用户名冲突/段耗尽/改名不自动迁移/迁移升级回滚。

// allocAccount 在独立事务内分配账户映射并提交（模拟受理事务）。
func allocAccount(t *testing.T, s *Store, nodeID, userID uuid.UUID, username string) (LinuxAccount, error) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	a, err := AllocateLinuxAccountTx(ctx, tx, nodeID, userID, username)
	if err != nil {
		return LinuxAccount{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("提交事务: %v", err)
	}
	return a, nil
}

func TestAllocateLinuxAccountStableReuse(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	node := mustNode(t, s)
	user := mustUser(t, s)

	first, err := allocAccount(t, s, node, user, "alice")
	if err != nil {
		t.Fatalf("首次分配: %v", err)
	}
	if first.UID != AccountIDMin || first.GID != AccountIDMin || first.Username != "alice" {
		t.Fatalf("首分配应为段起点 uid=gid=%d: %+v", AccountIDMin, first)
	}

	// 复用：同 (节点, 用户) 再次分配原样返回（分配后不变）。
	again, err := allocAccount(t, s, node, user, "alice")
	if err != nil {
		t.Fatalf("复用分配: %v", err)
	}
	if again.ID != first.ID || again.UID != first.UID || again.GID != first.GID {
		t.Fatalf("复用应原样返回: %+v vs %+v", again, first)
	}

	// users.username 变更（ZITADEL 改名）不自动迁移：映射保留分配时用户名。
	if _, err := s.Pool().Exec(ctx, `UPDATE users SET username = 'alice-renamed' WHERE id = $1`, user); err != nil {
		t.Fatalf("更新用户名: %v", err)
	}
	renamed, err := allocAccount(t, s, node, user, "alice-renamed")
	if err != nil {
		t.Fatalf("改名后复用: %v", err)
	}
	if renamed.Username != "alice" || renamed.UID != first.UID {
		t.Fatalf("改名不应自动迁移映射: %+v", renamed)
	}

	// 读取接口与库内一致。
	got, err := s.LinuxAccountByNodeUser(ctx, node, user)
	if err != nil || got.ID != first.ID || got.Username != "alice" {
		t.Fatalf("LinuxAccountByNodeUser: %+v %v", got, err)
	}
	if _, err := s.LinuxAccountByNodeUser(ctx, node, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("无映射应 ErrNotFound，得到 %v", err)
	}

	// 同节点第二个用户顺序分配下一个 ID；不同节点互不影响（各自段起点）。
	user2 := mustUser(t, s)
	second, err := allocAccount(t, s, node, user2, "bob")
	if err != nil {
		t.Fatalf("第二用户分配: %v", err)
	}
	if second.UID != AccountIDMin+1 || second.GID != AccountIDMin+1 {
		t.Fatalf("第二用户应分配 %d: %+v", AccountIDMin+1, second)
	}
	node2 := mustNode(t, s)
	other, err := allocAccount(t, s, node2, user, "alice")
	if err != nil {
		t.Fatalf("另一节点分配: %v", err)
	}
	if other.UID != AccountIDMin {
		t.Fatalf("不同节点独立段: %+v", other)
	}
}

func TestAllocateLinuxAccountConcurrentUnique(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	node := mustNode(t, s)
	const n = 8
	users := make([]uuid.UUID, n)
	for i := range users {
		users[i] = mustUser(t, s)
	}

	var wg sync.WaitGroup
	results := make([]LinuxAccount, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// 各协程独立事务（并发受理口径）；节点行锁串行化分配。
			tx, err := s.Pool().Begin(ctx)
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = tx.Rollback(ctx) }()
			a, err := AllocateLinuxAccountTx(ctx, tx, node, users[i], "user-"+uuid.NewString()[:8])
			if err != nil {
				errs[i] = err
				return
			}
			errs[i] = tx.Commit(ctx)
			results[i] = a
		}(i)
	}
	wg.Wait()

	seenUID := map[int32]bool{}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("协程 %d 分配失败: %v", i, err)
		}
		if seenUID[results[i].UID] {
			t.Fatalf("并发分配 uid 重复: %d", results[i].UID)
		}
		seenUID[results[i].UID] = true
		if results[i].UID < AccountIDMin || results[i].UID > AccountIDMax {
			t.Fatalf("uid 越界: %+v", results[i])
		}
	}
	var count int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM linux_accounts WHERE node_id = $1`, node).Scan(&count); err != nil {
		t.Fatalf("统计映射: %v", err)
	}
	if count != n {
		t.Fatalf("每用户恰好一条映射，期望 %d，得到 %d", n, count)
	}
}

func TestAllocateLinuxAccountUsernameConflict(t *testing.T) {
	s := newTestStore(t)
	node := mustNode(t, s)
	userA := mustUser(t, s)
	userB := mustUser(t, s)

	if _, err := allocAccount(t, s, node, userA, "alice"); err != nil {
		t.Fatalf("userA 分配: %v", err)
	}
	// 同节点不同用户同名 → fail-closed 拒绝（管理员处置）。
	if _, err := allocAccount(t, s, node, userB, "alice"); !errors.Is(err, ErrUsernameConflict) {
		t.Fatalf("同节点用户名冲突应拒绝，得到 %v", err)
	}
	// 不同节点同名互不影响。
	node2 := mustNode(t, s)
	if _, err := allocAccount(t, s, node2, userB, "alice"); err != nil {
		t.Fatalf("不同节点同名应允许: %v", err)
	}
}

func TestAllocateLinuxAccountExhaustion(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	node := mustNode(t, s)
	user := mustUser(t, s)
	// 段顶已被占用（直接插入模拟历史分配）。
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO linux_accounts (node_id, user_id, username, uid, gid)
		VALUES ($1, $2, 'top', $3, $3)`, node, user, AccountIDMax); err != nil {
		t.Fatalf("插入段顶映射: %v", err)
	}
	user2 := mustUser(t, s)
	if _, err := allocAccount(t, s, node, user2, "next"); !errors.Is(err, ErrAccountIDExhausted) {
		t.Fatalf("段耗尽应拒绝，得到 %v", err)
	}
}

func TestLinuxAccountsMigrationUpDown(t *testing.T) {
	ctx := context.Background()
	s := newRawStore(t)
	m := NewMigrator(s.Pool())

	tableExists := func() bool {
		var reg *string
		if err := s.Pool().QueryRow(ctx, `SELECT to_regclass('public.linux_accounts')::text`).Scan(&reg); err != nil {
			t.Fatalf("查询表存在性: %v", err)
		}
		return reg != nil
	}

	if _, err := m.UpTo(ctx, 12); err != nil {
		t.Fatalf("UpTo(12): %v", err)
	}
	if tableExists() {
		t.Fatal("迁移 00013 前不应有 linux_accounts")
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !tableExists() {
		t.Fatal("迁移 00013 后应有 linux_accounts")
	}
	// 唯一约束与 CHECK 生效（uid=gid、段范围）。
	node := mustNode(t, s)
	user := mustUser(t, s)
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO linux_accounts (node_id, user_id, username, uid, gid)
		VALUES ($1, $2, 'bad', 10000, 10001)`, node, user); err == nil {
		t.Fatal("uid<>gid 应被 CHECK 拒绝")
	}
	if _, err := s.Pool().Exec(ctx, `
		INSERT INTO linux_accounts (node_id, user_id, username, uid, gid)
		VALUES ($1, $2, 'bad', 9999, 9999)`, node, user); err == nil {
		t.Fatal("段外 uid 应被 CHECK 拒绝")
	}
	// 回滚至 00012（依次撤销 00014 project_pool_grants 与 00013 linux_accounts）。
	if _, err := m.DownTo(ctx, 12); err != nil {
		t.Fatalf("DownTo(12): %v", err)
	}
	if tableExists() {
		t.Fatal("Down 后 linux_accounts 应删除")
	}
}
