package auth

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"testing"
	"time"
)

// RFC 7636 Appendix B 官方测试向量。
func TestPKCEChallengeS256RFCVector(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := pkceChallengeS256(verifier); got != want {
		t.Fatalf("S256 challenge 不符: got %s want %s", got, want)
	}
}

func TestRandomTokenShape(t *testing.T) {
	// RFC 7636 code_verifier：43-128 个 unreserved 字符。
	pattern := regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		tok, err := randomToken(32)
		if err != nil {
			t.Fatal(err)
		}
		if !pattern.MatchString(tok) {
			t.Fatalf("令牌不符合 unreserved 字符集/长度: %s", tok)
		}
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || len(raw) != 32 {
			t.Fatalf("令牌应为 32 字节（256 位）base64url: %v", err)
		}
		if seen[tok] {
			t.Fatal("随机令牌重复")
		}
		seen[tok] = true
	}
}

func TestFlowStoreConsumeOnce(t *testing.T) {
	fs := newFlowStore(time.Minute)
	fs.save(loginFlow{State: "s1", PKCEVerifier: "v", Nonce: "n", ExpiresAt: time.Now().Add(time.Minute)})
	f, err := fs.consume("s1")
	if err != nil || f.PKCEVerifier != "v" || f.Nonce != "n" {
		t.Fatalf("首次消费应成功: %+v %v", f, err)
	}
	if _, err := fs.consume("s1"); err == nil {
		t.Fatal("二次消费应拒绝")
	}
	if _, err := fs.consume("missing"); err == nil {
		t.Fatal("未知 state 应拒绝")
	}
}

func TestFlowStoreExpiry(t *testing.T) {
	fs := newFlowStore(time.Minute)
	fs.save(loginFlow{State: "s1", ExpiresAt: time.Now().Add(-time.Second)})
	if _, err := fs.consume("s1"); err == nil {
		t.Fatal("过期流程应拒绝")
	}
	// 过期记录已被消费删除。
	if _, err := fs.consume("s1"); err == nil {
		t.Fatal("过期流程消费后应删除")
	}
}

// TestFlowStoreBoundedCapacity 验证复查应修项 R1：未过期流程达到条目上限后
// 应拒绝新流程，防止未认证请求无限放大内存/CPU。
func TestFlowStoreBoundedCapacity(t *testing.T) {
	fs := newFlowStore(time.Minute)
	for i := 0; i < 1024; i++ {
		fs.save(loginFlow{State: fmt.Sprintf("s%d", i), ExpiresAt: time.Now().Add(time.Minute)})
	}
	fs.save(loginFlow{State: "overflow", ExpiresAt: time.Now().Add(time.Minute)})
	if _, err := fs.consume("overflow"); err == nil {
		t.Fatal("超出上限的登录流程不应被接受")
	}
	if len(fs.flows) > 1024 {
		t.Fatalf("流程存储规模应不超过上限，得到 %d", len(fs.flows))
	}
	// 消费腾出空间后应可再写入。
	if _, err := fs.consume("s0"); err != nil {
		t.Fatalf("消费既有流程: %v", err)
	}
	fs.save(loginFlow{State: "after-consume", ExpiresAt: time.Now().Add(time.Minute)})
	if _, err := fs.consume("after-consume"); err != nil {
		t.Fatalf("消费后应可写入新流程: %v", err)
	}
}

// TestFlowStoreExpiredReclaimedAtCapacity 验证复查应修项 R1：达到上限时
// 过期记录应被惰性清扫回收，不阻塞新流程。
func TestFlowStoreExpiredReclaimedAtCapacity(t *testing.T) {
	fs := newFlowStore(time.Minute)
	for i := 0; i < 1024; i++ {
		fs.save(loginFlow{State: fmt.Sprintf("s%d", i), ExpiresAt: time.Now().Add(-time.Second)})
	}
	fs.save(loginFlow{State: "fresh", ExpiresAt: time.Now().Add(time.Minute)})
	if _, err := fs.consume("fresh"); err != nil {
		t.Fatalf("过期记录应被清扫回收，新流程应可写入: %v", err)
	}
	if len(fs.flows) != 0 {
		t.Fatalf("过期记录应全部回收，剩余 %d", len(fs.flows))
	}
}

func TestFlowStoreConcurrentConsume(t *testing.T) {
	fs := newFlowStore(time.Minute)
	fs.save(loginFlow{State: "s1", ExpiresAt: time.Now().Add(time.Minute)})
	results := make(chan error, 16)
	for i := 0; i < 16; i++ {
		go func() {
			_, err := fs.consume("s1")
			results <- err
		}()
	}
	success := 0
	for i := 0; i < 16; i++ {
		if err := <-results; err == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("并发消费应恰好一次成功，得到 %d", success)
	}
}
