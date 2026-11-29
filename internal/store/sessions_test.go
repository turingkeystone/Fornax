package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func randomHash(t *testing.T) []byte {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return b[:]
}

func TestCreateSessionAndLookup(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	hash := randomHash(t)

	sess, err := s.CreateSession(ctx, uid, hash, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess.UserID != uid || !bytes.Equal(sess.TokenHash, hash) {
		t.Fatalf("会话字段不符: %+v", sess)
	}
	if sess.RevokedAt != nil {
		t.Fatal("新会话不应已撤销")
	}
	if ttl := sess.ExpiresAt.Sub(sess.CreatedAt); ttl < 59*time.Minute || ttl > 61*time.Minute {
		t.Fatalf("过期时间应约为创建时间 + 1h，得到 %v", ttl)
	}

	got, err := s.SessionByTokenHash(ctx, hash)
	if err != nil {
		t.Fatalf("SessionByTokenHash: %v", err)
	}
	if got.ID != sess.ID {
		t.Fatal("按哈希查询返回会话不符")
	}

	if _, err := s.SessionByTokenHash(ctx, randomHash(t)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("未知哈希应返回 ErrNotFound，得到 %v", err)
	}
}

func TestCreateSessionValidation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	if _, err := s.CreateSession(ctx, uid, []byte("short"), time.Hour); err == nil {
		t.Fatal("非 32 字节哈希应报错")
	}
	if _, err := s.CreateSession(ctx, uid, randomHash(t), 0); err == nil {
		t.Fatal("非正 TTL 应报错")
	}
	if _, err := s.CreateSession(ctx, uuid.New(), randomHash(t), time.Hour); err == nil {
		t.Fatal("不存在的用户应因外键报错")
	}
}

func TestSessionTokenHashUnique(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	hash := randomHash(t)
	if _, err := s.CreateSession(ctx, uid, hash, time.Hour); err != nil {
		t.Fatalf("首次创建: %v", err)
	}
	if _, err := s.CreateSession(ctx, uid, hash, time.Hour); err == nil {
		t.Fatal("重复令牌哈希应违反唯一约束")
	}
}

func TestSessionTouchAndRevoke(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	sess, err := s.CreateSession(ctx, uid, randomHash(t), time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	if err := s.TouchSession(ctx, sess.ID); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	got, err := s.SessionByTokenHash(ctx, sess.TokenHash)
	if err != nil {
		t.Fatalf("查询: %v", err)
	}
	if !got.LastUsedAt.After(sess.LastUsedAt) {
		t.Fatalf("last_used_at 应更新: %v vs %v", got.LastUsedAt, sess.LastUsedAt)
	}

	if err := s.RevokeSession(ctx, sess.ID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	got, err = s.SessionByTokenHash(ctx, sess.TokenHash)
	if err != nil {
		t.Fatalf("撤销后查询: %v", err)
	}
	if got.RevokedAt == nil {
		t.Fatal("撤销后 revoked_at 应非空")
	}

	// 已撤销会话：再次撤销与 Touch 均返回 ErrNotFound（幂等登出依据）。
	if err := s.RevokeSession(ctx, sess.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("重复撤销应返回 ErrNotFound，得到 %v", err)
	}
	if err := s.TouchSession(ctx, sess.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("撤销后 Touch 应返回 ErrNotFound，得到 %v", err)
	}
	if err := s.RevokeSession(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在会话撤销应返回 ErrNotFound，得到 %v", err)
	}
}

func TestSessionCascadeOnUserDelete(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	hash := randomHash(t)
	if _, err := s.CreateSession(ctx, uid, hash, time.Hour); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := s.Pool().Exec(ctx, `DELETE FROM users WHERE id = $1`, uid); err != nil {
		t.Fatalf("删除用户: %v", err)
	}
	if _, err := s.SessionByTokenHash(ctx, hash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("用户删除后会话应级联删除，得到 %v", err)
	}
}

func TestSessionHashIsSHA256Length(t *testing.T) {
	// 约束层面：非 32 字节哈希直接写入应被 CHECK 拒绝。
	s := newTestStore(t)
	ctx := context.Background()
	uid := mustUser(t, s)
	h := sha256.Sum256([]byte("x"))
	if _, err := s.Pool().Exec(ctx,
		`INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, now() + interval '1 hour')`,
		uid, h[:31]); err == nil {
		t.Fatal("31 字节哈希应违反 CHECK 约束")
	}
}
