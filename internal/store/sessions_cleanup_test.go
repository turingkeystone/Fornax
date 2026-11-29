package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// insertSessionAt 直接以 SQL 插入指定过期/撤销时刻的会话行（构造历史行）。
func insertSessionAt(t *testing.T, s *Store, uid uuid.UUID, expiresAt time.Time, revokedAt *time.Time) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := s.Pool().QueryRow(context.Background(), `
		INSERT INTO sessions (user_id, token_hash, created_at, expires_at, last_used_at, revoked_at)
		VALUES ($1, decode(md5(random()::text) || md5(random()::text), 'hex'), now() - interval '10 days', $2, now() - interval '10 days', $3)
		RETURNING id`, uid, expiresAt, revokedAt).Scan(&id); err != nil {
		t.Fatalf("插入历史会话: %v", err)
	}
	return id
}

func countSessions(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatalf("统计会话: %v", err)
	}
	return n
}

// TestDeleteSessionsBefore（F03 复查 R5 承接，F22-fix）：过期/撤销会话行
// 此前无任何清理路径（全仓库无 DELETE FROM sessions），长期运行无界增长。
// 清理语义：expires_at 或 revoked_at 早于截止（now - 宽限期）的行删除；
// 有效会话与宽限期内过期/撤销的行保留（供排查追溯）。
func TestDeleteSessionsBefore(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	now := time.Now()
	cutoff := now.Add(-24 * time.Hour)

	// 有效会话（1 小时后过期）。
	active, err := s.CreateSession(ctx, uid, randomHash(t), time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// 宽限期内刚过期（1 小时前）：保留。
	recentExpired := insertSessionAt(t, s, uid, now.Add(-time.Hour), nil)
	// 早已过期（48 小时前）：删除。
	oldExpired := insertSessionAt(t, s, uid, now.Add(-48*time.Hour), nil)
	// 宽限期内刚撤销（未过期）：保留。
	recentRevoked := insertSessionAt(t, s, uid, now.Add(time.Hour), ptrTime(now.Add(-time.Hour)))
	// 早已撤销（48 小时前，无论是否过期）：删除。
	oldRevoked := insertSessionAt(t, s, uid, now.Add(time.Hour), ptrTime(now.Add(-48*time.Hour)))
	// 早已过期且早已撤销：删除（不重复计数）。
	oldBoth := insertSessionAt(t, s, uid, now.Add(-72*time.Hour), ptrTime(now.Add(-48*time.Hour)))

	if total := countSessions(t, s); total != 6 {
		t.Fatalf("前置行数不符: %d", total)
	}
	n, err := s.DeleteSessionsBefore(ctx, cutoff)
	if err != nil {
		t.Fatalf("DeleteSessionsBefore: %v", err)
	}
	if n != 3 {
		t.Fatalf("应删除 3 行（早过期/早撤销/两者），得到 %d", n)
	}
	if total := countSessions(t, s); total != 3 {
		t.Fatalf("应保留 3 行（有效/宽限期内过期/宽限期内撤销），得到 %d", total)
	}
	for _, id := range []uuid.UUID{active.ID, recentExpired, recentRevoked} {
		var exists bool
		if err := s.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1)`, id).Scan(&exists); err != nil || !exists {
			t.Fatalf("会话 %s 应保留: %v", id, err)
		}
	}
	for _, id := range []uuid.UUID{oldExpired, oldRevoked, oldBoth} {
		var exists bool
		if err := s.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1)`, id).Scan(&exists); err != nil || exists {
			t.Fatalf("会话 %s 应已删除: %v", id, err)
		}
	}
	// 幂等：再次清理无行可删。
	n2, err := s.DeleteSessionsBefore(ctx, cutoff)
	if err != nil || n2 != 0 {
		t.Fatalf("再次清理应删除 0 行，得到 %d, %v", n2, err)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }
