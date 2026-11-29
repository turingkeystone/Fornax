package auth

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
)

func cleanupTestHash(t *testing.T) []byte {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return b[:]
}

// TestSessionCleanerOnce（F22-fix 承接 F03-R5）：清理删除宽限期外过期/撤销
// 行，保留有效会话与宽限期内行；nil Store 拒绝；非正宽限期用缺省。
func TestSessionCleanerOnce(t *testing.T) {
	st := newAuthTestStore(t)
	ctx := context.Background()
	user, err := st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "cleanup-user")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	// 有效会话。
	if _, err := st.CreateSession(ctx, user.ID, cleanupTestHash(t), time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// 早已过期行（48 小时前过期）。
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO sessions (user_id, token_hash, created_at, expires_at, last_used_at)
		VALUES ($1, $2, now() - interval '3 days', now() - interval '48 hours', now() - interval '3 days')`,
		user.ID, cleanupTestHash(t)); err != nil {
		t.Fatalf("插入过期会话: %v", err)
	}
	// 早已撤销行（48 小时前撤销，未过期）。
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO sessions (user_id, token_hash, created_at, expires_at, last_used_at, revoked_at)
		VALUES ($1, $2, now() - interval '3 days', now() + interval '1 hour', now() - interval '3 days', now() - interval '48 hours')`,
		user.ID, cleanupTestHash(t)); err != nil {
		t.Fatalf("插入撤销会话: %v", err)
	}

	c, err := NewSessionCleaner(st, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewSessionCleaner: %v", err)
	}
	n, err := c.CleanupOnce(ctx)
	if err != nil {
		t.Fatalf("CleanupOnce: %v", err)
	}
	if n != 2 {
		t.Fatalf("应删除 2 行（早过期 + 早撤销），得到 %d", n)
	}
	var total int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("应仅保留有效会话，剩余 %d", total)
	}
	// 幂等。
	if n2, _ := c.CleanupOnce(ctx); n2 != 0 {
		t.Fatalf("再次清理应删除 0 行，得到 %d", n2)
	}
	if _, err := NewSessionCleaner(nil, time.Hour); err == nil {
		t.Fatal("nil Store 应拒绝")
	}
	c2, err := NewSessionCleaner(st, 0)
	if err != nil || c2.retention != DefaultSessionRetention {
		t.Fatalf("非正宽限期应用缺省 %v，得到 %v, %v", DefaultSessionRetention, c2.retention, err)
	}
}

// TestSessionCleanerRun 验证周期清理启动即执行一次并可取消退出（无 goroutine 泄漏）。
func TestSessionCleanerRun(t *testing.T) {
	st := newAuthTestStore(t)
	ctx := context.Background()
	user, err := st.UpsertUser(ctx, "https://id.example.test", uuid.NewString(), "cleanup-run-user")
	if err != nil {
		t.Fatalf("UpsertUser: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO sessions (user_id, token_hash, created_at, expires_at, last_used_at)
		VALUES ($1, $2, now() - interval '3 days', now() - interval '48 hours', now() - interval '3 days')`,
		user.ID, cleanupTestHash(t)); err != nil {
		t.Fatalf("插入过期会话: %v", err)
	}
	c, err := NewSessionCleaner(st, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewSessionCleaner: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(runCtx, 10*time.Millisecond)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var total int
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		if total == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run 未在取消后退出")
	}
	var total int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 0 {
		t.Fatalf("周期清理应删除过期行，剩余 %d", total)
	}
}
