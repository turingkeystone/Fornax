package pki

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// NeedsRenewal 判定是否到达续期阈值：有效期过半即续（设计 §3.1，
// Controller 服务端证书与 Gateway 客户端证书同一策略）。
// now 早于过半时刻返回 false；到达或超过（含已过期）返回 true。
func NeedsRenewal(notBefore, notAfter, now time.Time) bool {
	half := notBefore.Add(notAfter.Sub(notBefore) / 2)
	return !now.Before(half)
}

// ServerCertManager 管理 Controller 服务端证书：启动签发、过半自动续期、
// TLS 证书原子热替换（不中断监听）。
//
// 热替换机制：tls.Config.GetCertificate 回调每次握手读取 atomic.Pointer
// 指向的当前证书（crypto/tls 文档：Certificates 为空时必经 GetCertificate；
// 返回的 Certificate 不得再修改——本管理器只整体替换指针，不改已发布对象）。
// 续期登记为原子替换（旧 active → superseded + 新登记同一事务）。
type ServerCertManager struct {
	ca       *CA
	st       *store.Store
	dnsNames []string

	mu      sync.Mutex // 串行化续期，避免并发重复签发
	current atomic.Pointer[tls.Certificate]
	record  atomic.Pointer[store.Certificate]
}

// NewServerCertManager 构造管理器并签发初始服务端证书。
func NewServerCertManager(ctx context.Context, ca *CA, st *store.Store, dnsNames []string) (*ServerCertManager, error) {
	if ca == nil || st == nil {
		return nil, fmt.Errorf("pki: ServerCertManager 需要 CA 与 store")
	}
	m := &ServerCertManager{ca: ca, st: st, dnsNames: dnsNames}
	if err := m.renew(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

// renew 签发新证书并原子发布（调用方持有 mu 或处于构造期）。
func (m *ServerCertManager) renew(ctx context.Context) error {
	issued, err := m.ca.IssueServerCertificate(ctx, m.st, m.dnsNames)
	if err != nil {
		return err
	}
	m.current.Store(&issued.TLS)
	m.record.Store(issued.Record)
	return nil
}

// TLSConfig 返回节点 TLS 入口可用的服务端 TLS 配置（F07 挂载监听）。
// 每次调用返回独立配置；证书经 GetCertificate 热读取，续期无需重建监听。
func (m *ServerCertManager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return m.current.Load(), nil
		},
	}
}

// Certificate 返回当前服务端 TLS 证书（只读，不得修改）。
func (m *ServerCertManager) Certificate() *tls.Certificate { return m.current.Load() }

// Record 返回当前服务端证书的登记行。
func (m *ServerCertManager) Record() *store.Certificate { return m.record.Load() }

// RenewIfDue 按给定时刻判定并执行续期：未过半返回 false；
// 过半则签发新证书、原子替换登记与 TLS 证书，返回 true。
// now 参数便于测试注入；运行期调度使用 time.Now()。
func (m *ServerCertManager) RenewIfDue(ctx context.Context, now time.Time) (bool, error) {
	rec := m.record.Load()
	if rec == nil || !NeedsRenewal(rec.NotBefore, rec.NotAfter, now) {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// 双检：并发触发时只续期一次。
	if rec = m.record.Load(); !NeedsRenewal(rec.NotBefore, rec.NotAfter, now) {
		return false, nil
	}
	if err := m.renew(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// RunRenewalLoop 以 interval 周期检查续期阈值，ctx 取消时退出。
// 续期失败只记录错误（含证书 serial，不含密钥），等待下一周期重试。
func (m *ServerCertManager) RunRenewalLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultRenewalCheckInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := m.RenewIfDue(ctx, time.Now()); err != nil {
				slog.Error("服务端证书续期失败", "error", err)
			}
		}
	}
}
