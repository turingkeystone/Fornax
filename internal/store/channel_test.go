package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// F08 管理通道存储层测试（embedded-postgres 真实进程，沿用 F02 测试基建）。

func mustChannelNode(t *testing.T, s *Store) uuid.UUID {
	t.Helper()
	n, err := s.InsertNode(context.Background(), "node-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("InsertNode: %v", err)
	}
	return n.ID
}

func TestNodeConnectedIncrementsGeneration(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)

	gen1, err := s.NodeConnected(ctx, id, json.RawMessage(`{"executor":true}`))
	if err != nil {
		t.Fatalf("NodeConnected: %v", err)
	}
	if gen1 != 1 {
		t.Fatalf("首次连接代次应为 1，得到 %d", gen1)
	}
	n, err := s.NodeDetailByID(ctx, id)
	if err != nil {
		t.Fatalf("NodeDetailByID: %v", err)
	}
	if n.ConnectionStatus != "online" || n.SyncStatus != "syncing" {
		t.Fatalf("连接后状态应为 online/syncing，得到 %s/%s", n.ConnectionStatus, n.SyncStatus)
	}
	if !jsonEqual(t, n.Capabilities, `{"executor":true}`) {
		t.Fatalf("能力未落库: %s", n.Capabilities)
	}
	if n.LastSeenAt == nil {
		t.Fatal("last_seen_at 应更新")
	}

	gen2, err := s.NodeConnected(ctx, id, nil)
	if err != nil {
		t.Fatalf("NodeConnected 重连: %v", err)
	}
	if gen2 != 2 {
		t.Fatalf("重连代次应递增为 2，得到 %d", gen2)
	}

	if _, err := s.NodeConnected(ctx, uuid.New(), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在节点应 ErrNotFound，得到 %v", err)
	}
}

// TestSetNodeArchitectureMergesAndPreserves 架构合并进 capabilities 保留其余键；
// 空 hello 重连不抹掉已有能力；空架构不写（镜像架构适配前置，设计 §5.2/§7.1）。
func TestSetNodeArchitectureMergesAndPreserves(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)

	if _, err := s.NodeConnected(ctx, id, json.RawMessage(`{"executor":true}`)); err != nil {
		t.Fatalf("NodeConnected: %v", err)
	}
	if err := s.SetNodeArchitecture(ctx, id, "x86_64"); err != nil {
		t.Fatalf("SetNodeArchitecture: %v", err)
	}
	n, err := s.NodeDetailByID(ctx, id)
	if err != nil {
		t.Fatalf("NodeDetailByID: %v", err)
	}
	if !jsonEqual(t, n.Capabilities, `{"executor":true,"architecture":"x86_64"}`) {
		t.Fatalf("架构未合并进能力: %s", n.Capabilities)
	}

	// 空 hello 重连保留已有能力（不抹成 {}）。
	if _, err := s.NodeConnected(ctx, id, nil); err != nil {
		t.Fatalf("NodeConnected 重连: %v", err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if !jsonEqual(t, n.Capabilities, `{"executor":true,"architecture":"x86_64"}`) {
		t.Fatalf("空 hello 重连不应抹掉能力: %s", n.Capabilities)
	}

	// 空架构不写。
	if err := s.SetNodeArchitecture(ctx, id, ""); err != nil {
		t.Fatalf("SetNodeArchitecture 空: %v", err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if !jsonEqual(t, n.Capabilities, `{"executor":true,"architecture":"x86_64"}`) {
		t.Fatalf("空架构不应改动能力: %s", n.Capabilities)
	}
}

func TestNodeDisconnectedGenerationGuard(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)
	gen1, _ := s.NodeConnected(ctx, id, nil)
	gen2, _ := s.NodeConnected(ctx, id, nil)

	// 旧连接清理不覆盖新连接状态。
	if err := s.NodeDisconnected(ctx, id, gen1); err != nil {
		t.Fatalf("NodeDisconnected: %v", err)
	}
	n, _ := s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "online" {
		t.Fatalf("旧代次断连不应置 offline，得到 %s", n.ConnectionStatus)
	}
	if err := s.NodeDisconnected(ctx, id, gen2); err != nil {
		t.Fatalf("NodeDisconnected: %v", err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.ConnectionStatus != "offline" {
		t.Fatalf("当前代次断连应置 offline，得到 %s", n.ConnectionStatus)
	}
}

func TestNodeHeartbeatAndReconciledGenerationGuard(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)
	gen, _ := s.NodeConnected(ctx, id, nil)

	ok, err := s.NodeHeartbeat(ctx, id, gen, json.RawMessage(`{"app_healthy":true}`), "synced")
	if err != nil || !ok {
		t.Fatalf("NodeHeartbeat: ok=%v err=%v", ok, err)
	}
	n, _ := s.NodeDetailByID(ctx, id)
	if n.SyncStatus != "synced" || n.LastSeenAt == nil {
		t.Fatalf("心跳应更新同步状态与观测时间: %+v", n)
	}
	ok, err = s.NodeHeartbeat(ctx, id, gen+1, nil, "failed")
	if err != nil || ok {
		t.Fatalf("过期代次心跳应忽略: ok=%v err=%v", ok, err)
	}

	ok, err = s.NodeReconciled(ctx, id, gen, "synced")
	if err != nil || !ok {
		t.Fatalf("NodeReconciled: ok=%v err=%v", ok, err)
	}
	n, _ = s.NodeDetailByID(ctx, id)
	if n.LastObservedAt == nil {
		t.Fatal("对账应更新 last_observed_at")
	}
	ok, _ = s.NodeReconciled(ctx, id, gen-1, "failed")
	if ok {
		t.Fatal("过期代次对账应忽略")
	}

	if err := s.NodeObserved(ctx, id); err != nil {
		t.Fatalf("NodeObserved: %v", err)
	}
}

func TestInsertMetricsSamples(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)
	sampledAt := time.Now().UTC().Truncate(time.Microsecond)
	samples := []MetricsSample{
		{MetricType: "cpu_pressure", Payload: json.RawMessage(`{"some":{"avg10":1.5}}`), SampledAt: sampledAt},
		{MetricType: "gpu", Payload: json.RawMessage(`{"gpuId":"g1"}`), SampledAt: sampledAt},
	}
	if err := s.InsertMetricsSamples(ctx, id, samples); err != nil {
		t.Fatalf("InsertMetricsSamples: %v", err)
	}
	var count int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM metrics_samples WHERE node_id=$1`, id).Scan(&count); err != nil {
		t.Fatalf("统计采样: %v", err)
	}
	if count != 2 {
		t.Fatalf("应写入 2 条采样，得到 %d", count)
	}
	var payload json.RawMessage
	var gotAt time.Time
	if err := s.Pool().QueryRow(ctx,
		`SELECT payload, sampled_at FROM metrics_samples WHERE node_id=$1 AND metric_type='cpu_pressure'`, id).
		Scan(&payload, &gotAt); err != nil {
		t.Fatalf("读取采样: %v", err)
	}
	if !gotAt.Equal(sampledAt) {
		t.Fatalf("sampled_at 应为 %v，得到 %v", sampledAt, gotAt)
	}
	if err := s.InsertMetricsSamples(ctx, id, nil); err != nil {
		t.Fatalf("空采样应直接返回: %v", err)
	}
}

func TestSSHApplyStatusUpsertAndSnapshot(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)

	if _, _, err := s.SSHSnapshot(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("无登记应 ErrNotFound，得到 %v", err)
	}
	// 行不存在时创建（期望版本默认 0）。
	if err := s.UpdateSSHApplyStatus(ctx, id, 3, 2); err != nil {
		t.Fatalf("UpdateSSHApplyStatus: %v", err)
	}
	version, snapshot, err := s.SSHSnapshot(ctx, id)
	if err != nil || version != 0 || !jsonEqual(t, snapshot, "{}") {
		t.Fatalf("SSHSnapshot: version=%d snapshot=%s err=%v", version, snapshot, err)
	}
	// 期望快照存在时只推进应用状态。
	if _, err := s.Pool().Exec(ctx,
		`UPDATE ssh_snapshots SET version=5, snapshot='{"users":[]}' WHERE node_id=$1`, id); err != nil {
		t.Fatalf("写入期望快照: %v", err)
	}
	if err := s.UpdateSSHApplyStatus(ctx, id, 5, 5); err != nil {
		t.Fatalf("UpdateSSHApplyStatus: %v", err)
	}
	version, snapshot, _ = s.SSHSnapshot(ctx, id)
	if version != 5 || !jsonEqual(t, snapshot, `{"users":[]}`) {
		t.Fatalf("应用状态更新不应改期望快照: version=%d snapshot=%s", version, snapshot)
	}
	var applied, lastValid int64
	if err := s.Pool().QueryRow(ctx,
		`SELECT applied_version, last_valid_version FROM ssh_snapshots WHERE node_id=$1`, id).
		Scan(&applied, &lastValid); err != nil {
		t.Fatalf("读取应用状态: %v", err)
	}
	if applied != 5 || lastValid != 5 {
		t.Fatalf("应用状态应为 5/5，得到 %d/%d", applied, lastValid)
	}
}

func TestInsertResourceEventWithDrifts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id := mustChannelNode(t, s)
	gen, _ := s.NodeConnected(ctx, id, nil)
	resourceID := uuid.New()
	err := s.InsertResourceEvent(ctx, ResourceEventParams{
		NodeID:     id,
		Generation: gen,
		Kind:       "resource",
		Payload:    json.RawMessage(`{"changes":[]}`),
		ReceivedAt: time.Now(),
		Drifts: []DriftRecordParams{{
			ResourceKind:    "instance",
			ResourceID:      resourceID,
			DesiredSnapshot: json.RawMessage(`{"limits":{"cpu":2}}`),
			ActualSnapshot:  json.RawMessage(`{"limits":{"cpu":4}}`),
		}},
	})
	if err != nil {
		t.Fatalf("InsertResourceEvent: %v", err)
	}
	var kind string
	var gotGen int64
	if err := s.Pool().QueryRow(ctx,
		`SELECT event_kind, connection_generation FROM node_resource_events WHERE node_id=$1`, id).
		Scan(&kind, &gotGen); err != nil {
		t.Fatalf("读取报告流水: %v", err)
	}
	if kind != "resource" || gotGen != gen {
		t.Fatalf("流水应为 resource/%d，得到 %s/%d", gen, kind, gotGen)
	}
	var status, resKind string
	if err := s.Pool().QueryRow(ctx,
		`SELECT status, resource_kind FROM drift_records WHERE node_id=$1 AND resource_id=$2`, id, resourceID).
		Scan(&status, &resKind); err != nil {
		t.Fatalf("读取漂移登记: %v", err)
	}
	if status != "open" || resKind != "instance" {
		t.Fatalf("漂移应为 open/instance，得到 %s/%s", status, resKind)
	}
}

func TestResourceConfigVersion(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustChannelNode(t, s)
	// 直接以 SQL 建立 user/project/instance/volume 夹具（含存储池）。
	var userID, projectID, instanceID, poolID, volumeID uuid.UUID
	if err := s.Pool().QueryRow(ctx, `
		INSERT INTO users (zitadel_issuer, zitadel_subject, username)
		VALUES ('https://issuer.test', 'sub-1', 'u1') RETURNING id`).Scan(&userID); err != nil {
		t.Fatalf("建立 user: %v", err)
	}
	if err := s.Pool().QueryRow(ctx, `
		INSERT INTO projects (node_id, user_id, incus_name)
		VALUES ($1, $2, 'p1') RETURNING id`, nodeID, userID).Scan(&projectID); err != nil {
		t.Fatalf("建立 project: %v", err)
	}
	if err := s.Pool().QueryRow(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, config_version)
		VALUES ($1, $2, 'c1', '{}', 7) RETURNING id`, projectID, nodeID).Scan(&instanceID); err != nil {
		t.Fatalf("建立 instance: %v", err)
	}
	if err := s.Pool().QueryRow(ctx, `
		INSERT INTO storage_pools (node_id, name, driver) VALUES ($1, 'pool1', 'zfs') RETURNING id`, nodeID).
		Scan(&poolID); err != nil {
		t.Fatalf("建立 storage_pool: %v", err)
	}
	if err := s.Pool().QueryRow(ctx, `
		INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, config_version)
		VALUES ($1, $2, $3, 'v1', 1024, 3) RETURNING id`, projectID, nodeID, poolID).Scan(&volumeID); err != nil {
		t.Fatalf("建立 volume: %v", err)
	}

	if v, err := s.ResourceConfigVersion(ctx, "instance", instanceID); err != nil || v != 7 {
		t.Fatalf("instance 版本应为 7: v=%d err=%v", v, err)
	}
	if v, err := s.ResourceConfigVersion(ctx, "volume", volumeID); err != nil || v != 3 {
		t.Fatalf("volume 版本应为 3: v=%d err=%v", v, err)
	}
	if v, err := s.ResourceConfigVersion(ctx, "gpu", uuid.New()); err != nil || v != 0 {
		t.Fatalf("无版本化目标应为 0: v=%d err=%v", v, err)
	}
	if v, err := s.ResourceConfigVersion(ctx, "instance", uuid.New()); err != nil || v != 0 {
		t.Fatalf("不存在目标应为 0: v=%d err=%v", v, err)
	}
}
