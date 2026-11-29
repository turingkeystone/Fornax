package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestUpsertUserIdentityReuse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	issuer := "https://id.example.test"
	subject := uuid.NewString()

	u1, err := s.UpsertUser(ctx, issuer, subject, "alice")
	if err != nil {
		t.Fatalf("首次 upsert: %v", err)
	}
	if u1.Username != "alice" || u1.Issuer != issuer || u1.Subject != subject {
		t.Fatalf("首次 upsert 字段不符: %+v", u1)
	}

	// 同 issuer+subject：复用内部 ID，更新用户名。
	u2, err := s.UpsertUser(ctx, issuer, subject, "alice-renamed")
	if err != nil {
		t.Fatalf("二次 upsert: %v", err)
	}
	if u2.ID != u1.ID {
		t.Fatalf("同身份应复用内部 ID: %s != %s", u2.ID, u1.ID)
	}
	if u2.Username != "alice-renamed" {
		t.Fatalf("用户名应更新: %s", u2.Username)
	}
	if !u2.UpdatedAt.After(u1.UpdatedAt) && !u2.UpdatedAt.Equal(u1.UpdatedAt) {
		t.Fatalf("updated_at 应不小于首次: %v vs %v", u2.UpdatedAt, u1.UpdatedAt)
	}
	if !u2.CreatedAt.Equal(u1.CreatedAt) {
		t.Fatalf("created_at 不应变化: %v vs %v", u2.CreatedAt, u1.CreatedAt)
	}

	// 同 subject 不同 issuer：不同用户。
	u3, err := s.UpsertUser(ctx, "https://other.example.test", subject, "bob")
	if err != nil {
		t.Fatalf("不同 issuer upsert: %v", err)
	}
	if u3.ID == u1.ID {
		t.Fatal("不同 issuer 应为不同用户")
	}

	// 同 issuer 不同 subject：不同用户。
	u4, err := s.UpsertUser(ctx, issuer, uuid.NewString(), "carol")
	if err != nil {
		t.Fatalf("不同 subject upsert: %v", err)
	}
	if u4.ID == u1.ID || u4.ID == u3.ID {
		t.Fatal("不同 subject 应为不同用户")
	}
}

func TestUpsertUserValidation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, tc := range [][3]string{
		{"", "sub", "name"},
		{"iss", "", "name"},
		{"iss", "sub", ""},
	} {
		if _, err := s.UpsertUser(ctx, tc[0], tc[1], tc[2]); err == nil {
			t.Fatalf("空字段应报错: %v", tc)
		}
	}
}

func TestUserQueries(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	issuer := "https://id.example.test"
	subject := uuid.NewString()

	if _, err := s.UserByIdentity(ctx, issuer, subject); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在身份应返回 ErrNotFound，得到 %v", err)
	}
	if _, err := s.UserByID(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在 ID 应返回 ErrNotFound，得到 %v", err)
	}

	u, err := s.UpsertUser(ctx, issuer, subject, "alice")
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	byIdentity, err := s.UserByIdentity(ctx, issuer, subject)
	if err != nil {
		t.Fatalf("UserByIdentity: %v", err)
	}
	if byIdentity.ID != u.ID {
		t.Fatal("UserByIdentity 返回 ID 不符")
	}
	byID, err := s.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if byID.Username != "alice" || byID.Subject != subject {
		t.Fatalf("UserByID 字段不符: %+v", byID)
	}
}
