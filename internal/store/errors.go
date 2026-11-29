package store

import (
	"errors"
	"fmt"
)

var (
	// ErrResourceConflict 表示资源冲突键已被未决任务持有（或独占 GPU 已有有效分配），
	// 受理被拒绝且不阻塞等待（设计 §2.4/§4.3）。
	ErrResourceConflict = errors.New("store: 资源冲突")

	// ErrNotFound 表示目标记录不存在。
	ErrNotFound = errors.New("store: 记录不存在")

	// ErrInvalidTransition 表示任务当前状态不允许该状态推进。
	ErrInvalidTransition = errors.New("store: 非法任务状态转换")

	// ErrWorkerMismatch 表示操作者不是领取该任务的 worker。
	ErrWorkerMismatch = errors.New("store: worker 标识不匹配")

	// ErrNodeReconnected 表示离线处置的代次守卫未命中（节点已重连/代次推进，
	// 或节点已不存在）：本代次离线处置失效，调用方应停止处置（F09 复查 M2）。
	ErrNodeReconnected = errors.New("store: 节点代次已推进，离线处置失效")
)

// ConflictKeys 返回资源冲突涉及的去重资源键（若错误由冲突引起）。
func ConflictKeys(err error) []string {
	var ce *conflictError
	if errors.As(err, &ce) {
		return ce.keys
	}
	return nil
}

type conflictError struct {
	keys []string
}

func (e *conflictError) Error() string {
	return fmt.Sprintf("%v: %v", ErrResourceConflict, e.keys)
}

func (e *conflictError) Unwrap() error { return ErrResourceConflict }
