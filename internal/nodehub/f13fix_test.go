package nodehub

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

// F13 复查应修项验证测试（M9，验证先行：修复前运行须失败）。
// enrichDriftRestore 实例分支须校验 desired_changes 形状：错误形状
//（如 Incus 实际快照 config/devices）被 encoding/json 静默解析为全 nil
// → 执行侧移除 limits.cpu/limits.memory（与恢复语义相反），须 fail-closed
// 拒绝（与卷分支 size_bytes 正数校验对称）。

func TestM9EnrichDriftRestoreShapeFailClosed(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)
	bad := []struct {
		name    string
		desired json.RawMessage
	}{
		// F09 M7：adopt_actual 把 Incus 快照写入 desired_config 的形状。
		{"incusSnapshot", json.RawMessage(`{"config":{"limits.cpu":"2"},"devices":{"root":{"type":"disk","path":"/"}}}`)},
		{"emptyObject", json.RawMessage(`{}`)},
		{"missingRootDisk", json.RawMessage(`{"cpu_limit":2}`)},
		{"zeroRootDisk", json.RawMessage(`{"cpu_limit":2,"root_disk":{"size_bytes":0}}`)},
		{"negativeRootDisk", json.RawMessage(`{"root_disk":{"size_bytes":-1}}`)},
		{"unknownField", json.RawMessage(`{"cpu_limit":2,"root_disk":{"size_bytes":10737418240},"extra":1}`)},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			job := ef.enqueueKind(t, "drift_restore", "instance", json.RawMessage(`{}`), &ef.instance, tc.desired)
			if _, err := EnrichJobParams(ctx, ef.f.st, job); err == nil {
				t.Fatalf("M9：未知/缺失期望形状应拒绝富化（不得静默解析为移除上限）: %s", tc.desired)
			}
		})
	}
}

func TestM9EnrichDriftRestoreValidShapeKept(t *testing.T) {
	ctx := context.Background()
	ef := newEnrichFixture(t)
	// 合法 desired_config 全字段（image/account 为已知字段，不得误拒）。
	desired, _ := json.Marshal(map[string]any{
		"image":              map[string]any{"source_id": uuid.NewString(), "fingerprint": "abc", "architecture": "x86_64"},
		"cpu_limit":          2,
		"memory_limit_bytes": 1073741824,
		"root_disk":          map[string]any{"pool_id": ef.pool, "size_bytes": 10737418240},
		"account":            map[string]any{"username": "alice", "uid": 1000, "gid": 1000},
	})
	job := ef.enqueueKind(t, "drift_restore", "instance", json.RawMessage(`{}`), &ef.instance, desired)
	raw, err := EnrichJobParams(ctx, ef.f.st, job)
	if err != nil {
		t.Fatalf("合法期望形状富化: %v", err)
	}
	var p execDriftRestoreParams
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("解析: %v", err)
	}
	if p.CPULimit == nil || *p.CPULimit != 2 || p.RootDiskSizeBytes != 10737418240 {
		t.Fatalf("字段不符: %+v", p)
	}
}
