package nodeconn

import (
	"sync"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// ReceiptStore 为未确认回执的持久化接口（设计 §3.4：节点保留回执至
// Controller 已持久化确认）。F10 以本地 SQLite 实现；本包提供内存实现
// 供测试与原型使用。
//
// 同一 job_id + 代次保留最新一条回执（进度回执被后续状态覆盖；确认按
// job_id + 代次粒度，ReceiptAck 不携带回执序号）。
type ReceiptStore interface {
	// Add 保存（或覆盖）一条未确认回执。
	Add(r *nodev1.TaskReceipt) error
	// Remove 移除已确认（或被拒绝可丢弃）的回执。
	Remove(jobID string, generation int64) error
	// Pending 返回全部未确认回执（重连 Hello 摘要与重发用）。
	Pending() ([]*nodev1.TaskReceipt, error)
}

// MemoryReceiptStore 为 ReceiptStore 的内存实现（并发安全）。
type MemoryReceiptStore struct {
	mu    sync.Mutex
	byKey map[receiptKey]*nodev1.TaskReceipt
}

type receiptKey struct {
	jobID      string
	generation int64
}

// NewMemoryReceiptStore 构造空内存回执库。
func NewMemoryReceiptStore() *MemoryReceiptStore {
	return &MemoryReceiptStore{byKey: make(map[receiptKey]*nodev1.TaskReceipt)}
}

// Add 保存（或覆盖）一条未确认回执。
func (m *MemoryReceiptStore) Add(r *nodev1.TaskReceipt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byKey[receiptKey{jobID: r.GetJobId(), generation: r.GetGeneration()}] = r
	return nil
}

// Remove 移除已确认回执。
func (m *MemoryReceiptStore) Remove(jobID string, generation int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.byKey, receiptKey{jobID: jobID, generation: generation})
	return nil
}

// Pending 返回全部未确认回执（顺序不保证）。
func (m *MemoryReceiptStore) Pending() ([]*nodev1.TaskReceipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*nodev1.TaskReceipt, 0, len(m.byKey))
	for _, r := range m.byKey {
		out = append(out, r)
	}
	return out, nil
}
