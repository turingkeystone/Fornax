package nodeconn

import (
	"math/rand"
	"time"
)

// 重连退避参数（设计 §3.3：带抖动的 1 至 60 秒退避）。
const (
	// BackoffMin 为退避下限。
	BackoffMin = 1 * time.Second
	// BackoffMax 为退避上限。
	BackoffMax = 60 * time.Second
)

// Backoff 为重连退避序列：指数上限（1s、2s、4s…封顶 60s）内取均匀抖动，
// 全部取值落在 [1s, 60s]。连接成功（HelloAck）后 Reset。
// 非并发安全（Run 循环单协程使用）。
type Backoff struct {
	attempt int
	rng     *rand.Rand
}

// NewBackoff 构造退避序列；rng 为空时以当前时间播种（测试可注入确定性源）。
func NewBackoff(rng *rand.Rand) *Backoff {
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	return &Backoff{rng: rng}
}

// Next 返回下一次重连等待时长并推进尝试计数。
func (b *Backoff) Next() time.Duration {
	// 指数上限：1s << attempt，封顶 60s（attempt 钳制避免溢出）。
	shift := b.attempt
	if shift > 6 {
		shift = 6
	}
	cap := BackoffMin << shift
	if cap > BackoffMax {
		cap = BackoffMax
	}
	if b.attempt < 6 {
		b.attempt++
	}
	if cap <= BackoffMin {
		return BackoffMin
	}
	// 均匀抖动：[1s, cap]。
	span := int64(cap - BackoffMin)
	return BackoffMin + time.Duration(b.rng.Int63n(span+1))
}

// Reset 清零尝试计数（连接成功后调用）。
func (b *Backoff) Reset() { b.attempt = 0 }
