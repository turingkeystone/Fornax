package executor

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

// 本机互斥锁（设计 §4.3：Executor 以固定顺序获取涉及资源的本机互斥锁，
// 并依据实际配置校验更新版本）。
//
// 锁顺序：实例（instance）→ 卷（volume）→ GPU（gpu）；同类资源按 ID
// 字典序。附加卷的实例创建/删除/重建及卷调整同时锁实例与卷，设备授权按
// 实例与物理 GPU 协调——同一全局排序，无环，死锁预防。
//
// 资源 ID 规范：实例 <project>/<name>；卷 <pool>/<project>/<name>；
// GPU 设备稳定标识。

// ResourceKind 为可锁定资源种类。
type ResourceKind string

// 资源种类（锁顺序按此声明顺序）。
const (
	KindInstance ResourceKind = "instance"
	KindVolume   ResourceKind = "volume"
	KindGPU      ResourceKind = "gpu"
)

func (k ResourceKind) rank() int {
	switch k {
	case KindInstance:
		return 0
	case KindVolume:
		return 1
	case KindGPU:
		return 2
	default:
		return 3
	}
}

func (k ResourceKind) valid() bool { return k.rank() < 3 }

// ResourceRef 为一个可锁定资源。
type ResourceRef struct {
	Kind ResourceKind
	ID   string
}

// LockHeld 为一条锁持有快照（LockInfo 诊断用）。
type LockHeld struct {
	Kind       ResourceKind
	ID         string
	JobID      string
	AcquiredAt time.Time
}

// lockEntry 为单资源锁（令牌通道）。条目创建后不删除：等待者持有引用，
// 删除重建会导致双持有；资源集合以库存规模为界。
type lockEntry struct {
	token      chan struct{}
	jobID      string
	acquiredAt time.Time
}

// LockManager 为固定顺序本机锁管理器。并发安全。
type LockManager struct {
	mu      sync.Mutex
	entries map[ResourceRef]*lockEntry
	// meta 从库存缓存读取目标实际配置（CheckConfigVersion 用）；
	// 由 Executor 注入，nil 时版本核验拒绝（fail-closed）。
	meta func(ResourceRef) (map[string]string, bool)
}

// NewLockManager 创建锁管理器。meta 为实际配置查询函数（库存缓存）。
func NewLockManager(meta func(ResourceRef) (map[string]string, bool)) *LockManager {
	return &LockManager{entries: make(map[ResourceRef]*lockEntry), meta: meta}
}

// sortRefs 去重并按固定顺序排序（实例→卷→GPU，同类按 ID 字典序）。
func sortRefs(refs []ResourceRef) ([]ResourceRef, error) {
	seen := make(map[ResourceRef]bool, len(refs))
	out := make([]ResourceRef, 0, len(refs))
	for _, r := range refs {
		if !r.Kind.valid() || r.ID == "" {
			return nil, fmt.Errorf("executor: 非法锁资源: kind=%q id=%q", r.Kind, r.ID)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind.rank() != out[j].Kind.rank() {
			return out[i].Kind.rank() < out[j].Kind.rank()
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Acquire 按固定顺序获取全部资源锁（jobID 标记持有者）。等待支持 ctx
// 取消；中途失败/取消释放已获取锁（不残留）。返回逆序释放函数（幂等）。
func (m *LockManager) Acquire(ctx context.Context, jobID string, refs []ResourceRef) (func(), error) {
	ordered, err := sortRefs(refs)
	if err != nil {
		return nil, err
	}
	type held struct {
		ref   ResourceRef
		entry *lockEntry
	}
	acquired := make([]held, 0, len(ordered))
	releaseAcquired := func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			h := acquired[i]
			m.mu.Lock()
			h.entry.jobID = ""
			m.mu.Unlock()
			h.entry.token <- struct{}{}
		}
	}
	for _, ref := range ordered {
		m.mu.Lock()
		entry := m.entries[ref]
		if entry == nil {
			entry = &lockEntry{token: make(chan struct{}, 1)}
			entry.token <- struct{}{}
			m.entries[ref] = entry
		}
		m.mu.Unlock()

		select {
		case <-entry.token:
			m.mu.Lock()
			entry.jobID = jobID
			entry.acquiredAt = time.Now()
			m.mu.Unlock()
			acquired = append(acquired, held{ref: ref, entry: entry})
		case <-ctx.Done():
			releaseAcquired()
			return nil, ctx.Err()
		}
	}
	var once sync.Once
	return func() { once.Do(releaseAcquired) }, nil
}

// Held 返回当前锁持有快照（按固定顺序排序）。
func (m *LockManager) Held() []LockHeld {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []LockHeld
	for ref, entry := range m.entries {
		if entry.jobID != "" {
			out = append(out, LockHeld{Kind: ref.Kind, ID: ref.ID, JobID: entry.jobID, AcquiredAt: entry.acquiredAt})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind.rank() != out[j].Kind.rank() {
			return out[i].Kind.rank() < out[j].Kind.rank()
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// CheckConfigVersion 持锁后依据实际配置校验更新版本（设计 §4.3）。
// expected=0 跳过；库存缓存无目标或元数据不符拒绝（fail-closed）。
func (m *LockManager) CheckConfigVersion(ref ResourceRef, expected int64) error {
	if expected == 0 {
		return nil
	}
	if m.meta == nil {
		return fmt.Errorf("%w: 库存缓存不可用", ErrVersionMismatch)
	}
	cfg, ok := m.meta(ref)
	if !ok {
		return fmt.Errorf("%w: 库存无目标 %s/%s", ErrVersionMismatch, ref.Kind, ref.ID)
	}
	return VerifyConfigVersion(cfg, expected)
}
