package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrInvalidState 表示登录流程 state 缺失、未知、已过期或已被消费（重放）。
// 对外不区分具体原因，避免向攻击者泄露流程状态。
var ErrInvalidState = errors.New("auth: 登录流程 state 无效")

// errFlowStoreFull 表示未过期登录流程已达条目上限，新流程被拒绝。
var errFlowStoreFull = errors.New("auth: 登录流程数量已达上限")

// maxFlowEntries 是未过期登录流程的条目上限（复查应修项 R1）。
// 未认证请求可发起登录而不回调，无上限时 map 规模 ≈ 请求速率 × TTL，
// 且每次写入持锁全量扫描。团队面板规模下并发未完成登录远低于此值；
// 1024 条 × 数百字节 ≈ 数百 KB，写入扫描开销同被封顶。
const maxFlowEntries = 1024

// loginFlow 是一次登录流程的服务端记录：state 一次性消费，
// 绑定 PKCE verifier 与 nonce，带过期时间。
type loginFlow struct {
	State        string
	PKCEVerifier string
	Nonce        string
	ExpiresAt    time.Time
}

// flowStore 是登录流程的服务端存储（内存实现，互斥保护）。
// 消费即删除，保证 state 一次性；过期记录在读写时惰性清除。
// 未过期条目设上限（maxFlowEntries），超限拒绝新流程，防止未认证请求
// 无限放大内存与写入扫描开销（复查应修项 R1）。
//
// 取舍：Controller 为单实例部署（设计 §2），内存存储满足一次性与过期语义；
// 进程重启丢失未完成的登录流程（用户重新发起登录即可），不影响已建立会话。
// 多实例部署时需要共享存储，届时另行设计。
type flowStore struct {
	mu    sync.Mutex
	flows map[string]loginFlow
	ttl   time.Duration
}

func newFlowStore(ttl time.Duration) *flowStore {
	return &flowStore{flows: make(map[string]loginFlow), ttl: ttl}
}

// save 写入新流程，并顺带清除已过期记录。清扫后未过期条目仍达上限时
// 拒绝写入（返回 errFlowStoreFull），由调用方映射为登录失败。
func (fs *flowStore) save(f loginFlow) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	now := time.Now()
	for k, v := range fs.flows {
		if !now.Before(v.ExpiresAt) {
			delete(fs.flows, k)
		}
	}
	if len(fs.flows) >= maxFlowEntries {
		return errFlowStoreFull
	}
	fs.flows[f.State] = f
	return nil
}

// consume 原子地取出并删除 state 对应流程；未知、过期或已消费均返回 ErrInvalidState。
func (fs *flowStore) consume(state string) (loginFlow, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f, ok := fs.flows[state]
	if !ok {
		return loginFlow{}, ErrInvalidState
	}
	delete(fs.flows, state)
	if !time.Now().Before(f.ExpiresAt) {
		return loginFlow{}, ErrInvalidState
	}
	return f, nil
}

// randomToken 生成 n 字节密码学随机数的 base64url（无填充）编码。
// n=32 时为 256 位熵、43 字符，满足 RFC 7636 code_verifier 长度与字符集要求。
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: 生成随机数: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// pkceChallengeS256 按 RFC 7636 计算 code_challenge = BASE64URL(SHA256(verifier))。
func pkceChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
