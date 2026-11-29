package executor

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

// F12 复查 M4 验证测试：崩溃恢复不得把多步 Job 的最后操作成功当整体
// 成功；未决记录（含无操作 ID）经对账驱动续做入口推进，不永久滞留
// RUNNING。

// seedRecoveryInstance 播种指定初始化状态的实例（含镜像默认文件）。
func seedRecoveryInstance(f *fakeIncus, p CreateInstanceParams, jobID, initState string, status api.StatusCode) {
	statusStr := "Stopped"
	if status == api.Running {
		statusStr = "Running"
	}
	f.addInstance(api.Instance{
		InstancePut: api.InstancePut{
			Config: map[string]string{
				MetaInstanceID: p.InstanceID, MetaJobID: jobID, MetaConfigVersion: "1",
				MetaInitState: initState, MetaAccount: "alice:1000:1000",
				MetaNodeSSHPubkey: testNodeKey(), MetaImageFingerprint: testFingerprint,
				"security.idmap.isolated": "true",
			},
			Devices: map[string]map[string]string{
				"root": {"type": "disk", "pool": "pool-a", "path": "/", "size": "10737418240"},
				"home": {"type": "disk", "pool": "pool-a", "source": "home-vol", "path": "/home"},
			},
		},
		Name: p.Name, Project: p.Project, Type: "container",
		Status: statusStr, StatusCode: status,
	}, nil)
	f.mu.Lock()
	f.seedInstanceFiles(p.Project, p.Name)
	f.mu.Unlock()
}

// TestM4RecoveryCreateNoFalseSuccess 崩溃于 start 成功后、初始化完成前：
// 恢复不得虚报 Succeeded（Result 仅操作 metadata，无 host_public_keys/
// account）；须续做初始化完成后才落终态。修复前：start 操作 Success 即
// 置整体 Succeeded，实例以未初始化状态被报成功。
func TestM4RecoveryCreateNoFalseSuccess(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	p := testCreateParams()
	jobID := uuid.NewString()
	seedRecoveryInstance(f, p, jobID, InitPending, api.Running)
	f.mu.Lock()
	f.operations["op-start"] = &api.Operation{ID: "op-start", StatusCode: api.Success}
	f.mu.Unlock()
	intent, _ := json.Marshal(p)
	steps, _ := json.Marshal([]ExecutionStep{{Step: "create", OK: true, At: time.Now()}, {Step: "start", OK: true, At: time.Now()}})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID, Kind: KindInstanceCreate, OperationID: "op-start",
		Status: StatusRunning, Submitted: true, Intent: intent, ConfigVersion: 1, Steps: steps,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusSucceeded {
		t.Fatalf("续做完成后应落 Succeeded: %+v", rec)
	}
	f.mu.Lock()
	inst := f.findInstance(p.Project, p.Name)
	f.mu.Unlock()
	if inst == nil || inst.Config[MetaInitState] != InitReady {
		t.Fatal("M4：恢复虚报成功——实例初始化未完成（init_state 应为 ready）")
	}
	var result struct {
		HostKeys []HostKey      `json:"host_public_keys"`
		Account  AccountMapping `json:"account"`
	}
	if err := json.Unmarshal(rec.Result, &result); err != nil {
		t.Fatalf("结果 JSON: %v", err)
	}
	if len(result.HostKeys) == 0 || result.Account.Username != "alice" {
		t.Fatalf("M4：恢复结果须含 Host 公钥/账户（供 SSH 期望配置）: %s", rec.Result)
	}
}

// TestM4RecoveryCreateNoOperationID 无操作 ID 的未决创建记录（崩溃于
// 提交前/提交传输错误）：续做入口可达，不永久滞留 RUNNING。修复前：
// 恢复 skip 无操作 ID 记录，重放恒回 RUNNING，续做分支不可达。
func TestM4RecoveryCreateNoOperationID(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	p := testCreateParams()
	jobID := uuid.NewString()
	intent, _ := json.Marshal(p)
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID, Kind: KindInstanceCreate, Status: StatusRunning,
		Intent: intent, ConfigVersion: 1,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusSucceeded {
		t.Fatalf("M4：无操作 ID 未决记录应经续做落终态: %+v", rec)
	}
	f.mu.Lock()
	inst := f.findInstance(p.Project, p.Name)
	f.mu.Unlock()
	if inst == nil || inst.Config[MetaInitState] != InitReady {
		t.Fatal("续做应创建并完整初始化实例")
	}
}

// TestM4RecoveryRebuildRegistrationUnconfirmed 重建操作成功但 init_state
// 登记未确认（仍 ready）：不得虚报 Succeeded（根盘已替换而元数据声称
// 已初始化，下次启动跳过补做初始化）。修复前：操作 Success 即 Succeeded。
func TestM4RecoveryRebuildRegistrationUnconfirmed(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	p := testCreateParams()
	jobID := uuid.NewString()
	seedRecoveryInstance(f, p, uuid.NewString(), InitReady, api.Stopped)
	f.mu.Lock()
	f.operations["op-rebuild"] = &api.Operation{ID: "op-rebuild", StatusCode: api.Success}
	f.mu.Unlock()
	intent, _ := json.Marshal(RebuildParams{
		InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, ImageFingerprint: testFingerprint,
	})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID, Kind: KindInstanceRebuild, OperationID: "op-rebuild",
		Status: StatusRunning, Submitted: true, Intent: intent, ConfigVersion: 1,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status == StatusSucceeded {
		t.Fatalf("M4：登记未确认不得虚报 Succeeded: %+v", rec)
	}
	if rec.Status != StatusUnknown {
		t.Fatalf("登记未确认应记 Unknown（结果不可核验）: %+v", rec)
	}
}

// TestM4RecoveryPowerStartReinit 启动操作成功但补做初始化未完成
// （init_state=pending）：恢复续做补做初始化后才落终态。修复前：操作
// Success 即 Succeeded，实例以无账户/公钥根盘运行被报成功。
func TestM4RecoveryPowerStartReinit(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	p := testCreateParams()
	jobID := uuid.NewString()
	seedRecoveryInstance(f, p, uuid.NewString(), InitPending, api.Running)
	f.mu.Lock()
	f.operations["op-power"] = &api.Operation{ID: "op-power", StatusCode: api.Success}
	f.mu.Unlock()
	intent, _ := json.Marshal(PowerParams{
		InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, Action: "start", Volume: p.Volume,
	})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID, Kind: KindInstancePower, OperationID: "op-power",
		Status: StatusRunning, Submitted: true, Intent: intent, ConfigVersion: 1,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusSucceeded {
		t.Fatalf("续做完成后应落 Succeeded: %+v", rec)
	}
	f.mu.Lock()
	inst := f.findInstance(p.Project, p.Name)
	f.mu.Unlock()
	if inst == nil || inst.Config[MetaInitState] != InitReady {
		t.Fatal("M4：启动恢复虚报成功——补做初始化未完成")
	}
	var result struct {
		HostKeys []HostKey `json:"host_public_keys"`
	}
	_ = json.Unmarshal(rec.Result, &result)
	if len(result.HostKeys) == 0 {
		t.Fatalf("M4：启动恢复结果须含新 Host 公钥: %s", rec.Result)
	}
}

// TestM4RecoveryDeleteIncomplete 删除种类最后操作为停止阶段成功（实例
// 仍存在）：不得虚报删除成功，保留 RUNNING。
func TestM4RecoveryDeleteIncomplete(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedLifecycle(f)
	p := testCreateParams()
	createJob := uuid.NewString()
	seedRecoveryInstance(f, p, createJob, InitReady, api.Stopped)
	f.mu.Lock()
	f.operations["op-stop"] = &api.Operation{ID: "op-stop", StatusCode: api.Success}
	f.mu.Unlock()
	jobID := uuid.NewString()
	intent, _ := json.Marshal(CleanupParams{
		InstanceID: p.InstanceID, Project: p.Project, Name: p.Name, CreationJobID: createJob,
	})
	if err := e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID, Kind: KindInstanceDelete, OperationID: "op-stop",
		Status: StatusRunning, Submitted: true, Intent: intent,
	}); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := e.RecoverExecutions(context.Background()); err != nil {
		t.Fatalf("RecoverExecutions: %v", err)
	}
	rec, _ := e.store.Execution(jobID)
	if rec == nil || rec.Status != StatusRunning {
		t.Fatalf("M4：删除未完成应保留 RUNNING: %+v", rec)
	}
	f.mu.Lock()
	inst := f.findInstance(p.Project, p.Name)
	f.mu.Unlock()
	if inst == nil {
		t.Fatal("恢复核验不应删除实例")
	}
}
