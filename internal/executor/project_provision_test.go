package executor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// project_provision 执行面（设计 §5.1）：Execute 路由 → EnsureProject
// 幂等开通（固定隔离配置 + 可选键），参数传递/结果上报/错误分类/幂等辨别。

func seedProvisionPools(f *fakeIncus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pools = []api.StoragePool{
		{Name: "pool-a", Driver: "zfs", Status: "Created"},
		{Name: "pool-b", Driver: "zfs", Status: "Created"},
	}
}

type provisionResult struct {
	ProjectName string `json:"project_name"`
	Created     bool   `json:"created"`
	Updated     bool   `json:"updated"`
}

// TestExecuteProjectProvision Execute 按 kind 路由到 EnsureProject：
// 参数传递（internal_id/limits_containers/允许清单）、结果上报、配置生效。
func TestExecuteProjectProvision(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedProvisionPools(f)
	s := &grpcServer{e: e}
	ctx := context.Background()
	userID := uuid.NewString()
	params, _ := json.Marshal(ProjectProvisionParams{
		InternalID:          userID,
		LimitsContainers:    5,
		AllowedNetworks:     []string{"scbr0"},
		AllowedStoragePools: []string{"pool-a", "pool-b"},
	})

	resp, err := s.Execute(ctx, executeReq(uuid.NewString(), KindProjectProvision, params, 0))
	if err != nil {
		t.Fatalf("Execute project_provision: %v", err)
	}
	if resp.GetStatus() != executeStatusProto(StatusSucceeded) || !resp.GetSubmitted() {
		t.Fatalf("执行结果不符: %+v", resp)
	}
	var rr provisionResult
	if err := json.Unmarshal(resp.GetResult(), &rr); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	wantName := "fornax-u-" + strings.ReplaceAll(userID, "-", "")
	if rr.ProjectName != wantName || !rr.Created || rr.Updated {
		t.Fatalf("首次开通应 created=true: %+v（期望名 %s）", rr, wantName)
	}

	// 固定隔离配置 + 可选键实际生效。
	f.mu.Lock()
	cfg := f.projects[wantName].Config
	f.mu.Unlock()
	for k, v := range projectIsolationConfig() {
		if cfg[k] != v {
			t.Fatalf("隔离配置键 %s = %q，期望 %q", k, cfg[k], v)
		}
	}
	if cfg["limits.containers"] != "5" || cfg["restricted.networks.access"] != "scbr0" ||
		cfg["restricted.storage-pools.access"] != "pool-a,pool-b" {
		t.Fatalf("可选键未生效: %v", cfg)
	}

	// 新任务同用户重复开通：幂等（不创建不更新）。
	resp2, err := s.Execute(ctx, executeReq(uuid.NewString(), KindProjectProvision, params, 0))
	if err != nil {
		t.Fatalf("重复开通: %v", err)
	}
	var rr2 provisionResult
	if err := json.Unmarshal(resp2.GetResult(), &rr2); err != nil {
		t.Fatalf("解析结果: %v", err)
	}
	if rr2.ProjectName != wantName || rr2.Created || rr2.Updated {
		t.Fatalf("重复开通应幂等: %+v", rr2)
	}

	// 参数非法 → InvalidArgument（JSON 非法/缺失）。
	if _, err := s.Execute(ctx, executeReq(uuid.NewString(), KindProjectProvision, []byte("{bad"), 0)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("非法 JSON 应 InvalidArgument: %v", err)
	}
	if _, err := s.Execute(ctx, executeReq(uuid.NewString(), KindProjectProvision, nil, 0)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("缺失参数应 InvalidArgument: %v", err)
	}
}

// TestProvisionProjectValidation 入参 fail-closed（ErrCondition 口径，
// 未提交失败）：job_id/internal_id 非法、负上限、清单条目注入。
func TestProvisionProjectValidation(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	ctx := context.Background()
	valid := ProjectProvisionParams{InternalID: uuid.NewString()}

	cases := []struct {
		name   string
		jobID  string
		mutate func(*ProjectProvisionParams)
	}{
		{"job_id 非法", "not-a-uuid", func(*ProjectProvisionParams) {}},
		{"internal_id 非法", uuid.NewString(), func(p *ProjectProvisionParams) { p.InternalID = "bad" }},
		{"internal_id Nil", uuid.NewString(), func(p *ProjectProvisionParams) { p.InternalID = uuid.Nil.String() }},
		{"负上限", uuid.NewString(), func(p *ProjectProvisionParams) { p.LimitsContainers = -1 }},
		{"池名含逗号", uuid.NewString(), func(p *ProjectProvisionParams) { p.AllowedStoragePools = []string{"a,b"} }},
		{"网络名空白", uuid.NewString(), func(p *ProjectProvisionParams) { p.AllowedNetworks = []string{"a b"} }},
		{"池名空串", uuid.NewString(), func(p *ProjectProvisionParams) { p.AllowedStoragePools = []string{""} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := valid
			c.mutate(&p)
			out := e.ProvisionProject(ctx, c.jobID, p)
			if out.Status != StatusFailed || out.Submitted {
				t.Fatalf("入参非法应未提交失败: %+v", out)
			}
			if !strings.Contains(out.Error, ErrCondition.Error()) {
				t.Fatalf("错误应为 ErrCondition 口径: %s", out.Error)
			}
		})
	}
}

// TestProvisionProjectPoolMissing 获准池不存在 → 明确失败（fail-closed，
// 与卷创建池核验同口径）。
func TestProvisionProjectPoolMissing(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	seedProvisionPools(f)
	out := e.ProvisionProject(context.Background(), uuid.NewString(), ProjectProvisionParams{
		InternalID:          uuid.NewString(),
		AllowedStoragePools: []string{"pool-absent"},
	})
	if out.Status != StatusFailed || out.Submitted {
		t.Fatalf("池不存在应未提交失败: %+v", out)
	}
	if !strings.Contains(out.Error, "存储池不存在") {
		t.Fatalf("错误应指明池不存在: %s", out.Error)
	}
}

// TestProvisionProjectReplay 幂等辨别：终态记录重放既有结果；未终态记录
// 允许续做复核（EnsureProject 幂等，同步操作无 Incus 操作 ID）。
func TestProvisionProjectReplay(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	ctx := context.Background()
	jobID := uuid.NewString()
	p := ProjectProvisionParams{InternalID: uuid.NewString()}

	out := e.ProvisionProject(ctx, jobID, p)
	if out.Status != StatusSucceeded {
		t.Fatalf("首次开通: %+v", out)
	}
	// 终态重放：同 job 再执行返回既有结果（不重新创建）。
	out2 := e.ProvisionProject(ctx, jobID, p)
	if out2.Status != StatusSucceeded || string(out2.Result) != string(out.Result) {
		t.Fatalf("终态重放不符: %+v", out2)
	}

	// 未终态记录：续做复核可达（幂等 EnsureProject 完成开通）。
	jobID2 := uuid.NewString()
	_ = e.store.UpsertExecution(&ExecutionRecord{
		JobID: jobID2, Kind: KindProjectProvision, Status: StatusRunning, StartedAt: time.Now(),
	})
	out3 := e.ProvisionProject(ctx, jobID2, p)
	if out3.Status != StatusSucceeded {
		t.Fatalf("未终态续做应完成: %+v", out3)
	}
}

// TestProvisionProjectUncertain 传输错误/取消 → 结果不明保留 RUNNING
// （待对账，不误判终态）。
func TestProvisionProjectUncertain(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := e.ProvisionProject(ctx, uuid.NewString(), ProjectProvisionParams{
		InternalID: uuid.NewString(),
	})
	if out.Status != StatusRunning {
		t.Fatalf("取消上下文应结果不明保留 RUNNING: %+v", out)
	}
}
