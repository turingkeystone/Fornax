package enroll

import (
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/pki"
)

// 状态变化事件钩子（设计 §3.2：节点禁用、证书撤销、证书过期关闭相应现存
// 管理连接）。本功能提供状态判定（ClassifyStateError / Gate.CheckConnection）
// 与事件通知；连接关闭的执行在 F08/F09（订阅本通知器）。

// EventKind 为状态变化事件种类。
type EventKind string

const (
	// EventNodeDisabled 节点被禁用（管理员 PATCH）。
	EventNodeDisabled EventKind = "node_disabled"
	// EventCertRevoked 证书被撤销（管理员撤销 / 批准恢复撤销旧证书）。
	EventCertRevoked EventKind = "cert_revoked"
	// EventCertExpired 证书过期（门控核验按实际有效期判定）。
	EventCertExpired EventKind = "cert_expired"
)

// Event 为状态变化事件。NodeID 为受影响节点；证书相关事件携带 SerialNumber。
type Event struct {
	Kind         EventKind
	NodeID       uuid.UUID
	SerialNumber string
	At           time.Time
}

// Notifier 为状态变化事件通知器。订阅者（F08/F09）收到事件后关断相应连接；
// 回调必须非阻塞（建议入队异步处理），Notify 在锁外同步调用全部订阅者。
type Notifier struct {
	mu   sync.Mutex
	subs []func(Event)
}

// NewNotifier 构造空通知器。
func NewNotifier() *Notifier { return &Notifier{} }

// Subscribe 注册事件回调（并发安全）。回调不得阻塞或回调 Notify（避免死锁）。
func (n *Notifier) Subscribe(fn func(Event)) {
	if fn == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.subs = append(n.subs, fn)
}

// Notify 向全部订阅者广播事件（快照订阅者列表后锁外调用）。At 零值取当前时刻。
func (n *Notifier) Notify(ev Event) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	n.mu.Lock()
	subs := make([]func(Event), len(n.subs))
	copy(subs, n.subs)
	n.mu.Unlock()
	for _, fn := range subs {
		fn(ev)
	}
}

// ClassifyStateError 把门控核验错误归类为状态变化事件种类
// （禁用/撤销/过期）；其余错误（链非法、身份不符、未登记等）ok=false。
// 过期判定穿透 x509.CertificateInvalidError（Reason=Expired，含未生效）。
func ClassifyStateError(err error) (EventKind, bool) {
	switch {
	case errors.Is(err, pki.ErrNodeDisabled):
		return EventNodeDisabled, true
	case errors.Is(err, pki.ErrCertRevoked):
		return EventCertRevoked, true
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return EventCertExpired, true
	}
	return "", false
}
