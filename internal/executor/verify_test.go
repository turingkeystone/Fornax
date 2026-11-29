package executor

import (
	"errors"
	"testing"

	"github.com/lxc/incus/v7/shared/api"
)

func TestVerifyOwnership(t *testing.T) {
	cfg := map[string]string{MetaInstanceID: "iid-1", MetaJobID: "job-1"}
	if err := VerifyOwnership(cfg, "iid-1"); err != nil {
		t.Fatalf("归属相符应通过: %v", err)
	}
	// 元数据缺失拒绝。
	if err := VerifyOwnership(map[string]string{}, "iid-1"); !errors.Is(err, ErrMetadataMissing) {
		t.Fatalf("元数据缺失应 ErrMetadataMissing，实际 %v", err)
	}
	// 不符拒绝。
	if err := VerifyOwnership(cfg, "iid-2"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("归属不符应 ErrOwnershipMismatch，实际 %v", err)
	}
	if err := VerifyOwnership(cfg, ""); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("期望标识为空应拒绝，实际 %v", err)
	}
}

func TestVerifyJobOwnership(t *testing.T) {
	cfg := map[string]string{MetaJobID: "job-1"}
	if err := VerifyJobOwnership(cfg, "job-1"); err != nil {
		t.Fatalf("任务归属相符应通过: %v", err)
	}
	if err := VerifyJobOwnership(map[string]string{}, "job-1"); !errors.Is(err, ErrMetadataMissing) {
		t.Fatalf("缺失应拒绝: %v", err)
	}
	if err := VerifyJobOwnership(cfg, "job-2"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("不符应拒绝: %v", err)
	}
}

func TestVerifyManagedType(t *testing.T) {
	if err := VerifyManagedType(&api.Instance{Type: "container"}); err != nil {
		t.Fatalf("容器应通过: %v", err)
	}
	if err := VerifyManagedType(&api.Instance{Type: "virtual-machine"}); !errors.Is(err, ErrTypeMismatch) {
		t.Fatalf("VM 应拒绝: %v", err)
	}
	if err := VerifyManagedType(nil); !errors.Is(err, ErrTypeMismatch) {
		t.Fatalf("nil 应拒绝: %v", err)
	}
}

func TestVerifyConfigVersion(t *testing.T) {
	cfg := map[string]string{MetaConfigVersion: "7"}
	if err := VerifyConfigVersion(cfg, 7); err != nil {
		t.Fatalf("版本相符应通过: %v", err)
	}
	if err := VerifyConfigVersion(cfg, 0); err != nil {
		t.Fatalf("expected=0 应跳过: %v", err)
	}
	if err := VerifyConfigVersion(cfg, 8); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("版本不符应拒绝: %v", err)
	}
	if err := VerifyConfigVersion(map[string]string{}, 8); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("元数据缺失应拒绝: %v", err)
	}
	if err := VerifyConfigVersion(map[string]string{MetaConfigVersion: "abc"}, 8); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("非法版本应拒绝: %v", err)
	}
}

func TestVerifyConditions(t *testing.T) {
	stopped := &api.Instance{StatusCode: api.Stopped}
	running := &api.Instance{StatusCode: api.Running}
	starting := &api.Instance{StatusCode: api.Starting}
	if err := VerifyStopped(stopped); err != nil {
		t.Fatalf("停机核验: %v", err)
	}
	if err := VerifyStopped(running); !errors.Is(err, ErrCondition) {
		t.Fatalf("运行中应拒绝停机操作: %v", err)
	}
	if err := VerifyStopped(starting); !errors.Is(err, ErrCondition) {
		t.Fatalf("过渡态应拒绝: %v", err)
	}
	if err := VerifyRunning(running); err != nil {
		t.Fatalf("运行核验: %v", err)
	}
	if err := VerifyRunning(stopped); !errors.Is(err, ErrCondition) {
		t.Fatalf("停机应拒绝在线操作: %v", err)
	}
}
