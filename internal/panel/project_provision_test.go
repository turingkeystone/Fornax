package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/auth"
)

// POST /api/projects 管理员显式开通受管 Project（设计 §5.1）：
// 鉴权（会话 + platform_admin）、请求校验、受理建行 + 任务、审计、幂等重放。

func panelPost(t *testing.T, srv *httptest.Server, path, token string, body any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", srv.URL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://panel.example.test")
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// setNodeAvailable 置节点为可用（enabled + online + synced，受理三字段判定）。
func (f *fixture) setNodeAvailable(t *testing.T) {
	t.Helper()
	if _, err := f.st.Pool().Exec(context.Background(),
		`UPDATE nodes SET state = 'enabled', connection_status = 'online', sync_status = 'synced' WHERE id = $1`, f.node); err != nil {
		t.Fatalf("置节点可用: %v", err)
	}
}

type provisionResponse struct {
	Project  projectJSON `json:"project"`
	JobID    string      `json:"job_id"`
	Replayed bool        `json:"replayed"`
}

func decodeProvision(t *testing.T, resp *http.Response) provisionResponse {
	t.Helper()
	var out provisionResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("解码开通响应: %v", err)
	}
	return out
}

// TestProvisionProjectEndpoint 鉴权矩阵 + 成功开通（建行/任务/审计/列表可见）。
func TestProvisionProjectEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	f.setNodeAvailable(t)
	target := f.mustUser(t)
	limit := int32(6)
	body := map[string]any{"node_id": f.node.String(), "user_id": target.String(), "instance_limit": limit}

	// 未认证 401；非管理员 403（grant_manage 门控）。
	if resp := panelPost(t, srv, "/api/projects", "", body); resp.StatusCode != 401 {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	if resp := panelPost(t, srv, "/api/projects", f.sessionFor(t, f.userA), body); resp.StatusCode != 403 {
		t.Fatalf("非管理员应 403: %d", resp.StatusCode)
	}

	// 管理员开通：202 + project JSON + 任务 ID。
	resp := panelPost(t, srv, "/api/projects", f.sessionFor(t, f.admin), body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("管理员开通应 202: %d", resp.StatusCode)
	}
	out := decodeProvision(t, resp)
	wantName := "fornax-u-" + strings.ReplaceAll(target.String(), "-", "")
	if out.Project.ID == "" || out.Project.NodeID != f.node.String() || out.Project.UserID != target.String() ||
		out.Project.IncusName != wantName || out.Project.InstanceLimit == nil || *out.Project.InstanceLimit != 6 {
		t.Fatalf("project JSON 不符: %+v（期望名 %s）", out.Project, wantName)
	}
	if out.JobID == "" || out.Replayed {
		t.Fatalf("任务标识/重放标记不符: %+v", out)
	}

	// 任务行：kind project_provision，目标即 projects 行。
	job, err := f.st.GetJob(context.Background(), uuid.MustParse(out.JobID))
	if err != nil {
		t.Fatalf("读取任务: %v", err)
	}
	if job.Kind != "project_provision" || job.TargetKind != "project" ||
		job.TargetID == nil || job.TargetID.String() != out.Project.ID {
		t.Fatalf("任务行不符: %+v", job)
	}

	// 列表可见（admin 全量）。
	ids := decodeIDs(t, panelDo(t, srv, "GET", "/api/projects", f.sessionFor(t, f.admin)), "projects")
	if !contains(ids, out.Project.ID) {
		t.Fatalf("开通后列表应可见: %v", ids)
	}

	// 审计：管理员开通动作 + 任务受理（操作者/目标/任务标识）。
	var action, targetKind string
	var actorID, targetID, jobID uuid.UUID
	err = f.st.Pool().QueryRow(context.Background(), `
		SELECT action, actor_id, target_kind, target_id, job_id FROM audit_events
		WHERE action = 'project_provision'`,
	).Scan(&action, &actorID, &targetKind, &targetID, &jobID)
	if err != nil {
		t.Fatalf("开通审计缺失: %v", err)
	}
	if actorID != f.admin || targetKind != "project" || targetID.String() != out.Project.ID || jobID.String() != out.JobID {
		t.Fatalf("审计字段不符: actor=%s target=%s/%s job=%s", actorID, targetKind, targetID, jobID)
	}
	var accepts int
	if err := f.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = 'job_accept'`).Scan(&accepts); err != nil || accepts != 1 {
		t.Fatalf("任务受理审计不符: n=%d err=%v", accepts, err)
	}
}

// TestProvisionProjectValidation 请求校验与受理错误映射（F03 JSON 错误格式）。
func TestProvisionProjectValidation(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	f.setNodeAvailable(t)
	target := f.mustUser(t)
	token := f.sessionFor(t, f.admin)

	cases := []struct {
		name   string
		body   map[string]any
		status int
		code   string
	}{
		{"node_id 非法", map[string]any{"node_id": "bad", "user_id": target.String()}, 400, "invalid_request"},
		{"user_id 缺失", map[string]any{"node_id": f.node.String()}, 400, "invalid_request"},
		{"未知字段", map[string]any{"node_id": f.node.String(), "user_id": target.String(), "incus_name": "custom"}, 400, "invalid_request"},
		{"节点不存在", map[string]any{"node_id": uuid.NewString(), "user_id": target.String()}, 404, "not_found"},
		{"用户不存在", map[string]any{"node_id": f.node.String(), "user_id": uuid.NewString()}, 404, "not_found"},
		{"上限非正", map[string]any{"node_id": f.node.String(), "user_id": target.String(), "instance_limit": 0}, 400, "invalid_request"},
		{"池标识非法", map[string]any{"node_id": f.node.String(), "user_id": target.String(), "pool_ids": []string{"bad"}}, 400, "invalid_request"},
		{"池不存在", map[string]any{"node_id": f.node.String(), "user_id": target.String(), "pool_ids": []string{uuid.NewString()}}, 404, "not_found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := panelPost(t, srv, "/api/projects", token, c.body)
			if resp.StatusCode != c.status {
				t.Fatalf("状态期望 %d，得到 %d", c.status, resp.StatusCode)
			}
			var errBody struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&errBody); err != nil {
				t.Fatalf("解码错误: %v", err)
			}
			if errBody.Error.Code != c.code {
				t.Fatalf("错误码期望 %s，得到 %s", c.code, errBody.Error.Code)
			}
		})
	}

	// 节点离线 → 409 node_unavailable。
	if _, err := f.st.Pool().Exec(context.Background(),
		`UPDATE nodes SET connection_status = 'offline' WHERE id = $1`, f.node); err != nil {
		t.Fatalf("置离线: %v", err)
	}
	resp := panelPost(t, srv, "/api/projects", token, map[string]any{"node_id": f.node.String(), "user_id": target.String()})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("节点离线应 409: %d", resp.StatusCode)
	}
	var errBody struct {
		Error struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&errBody); err != nil {
		t.Fatalf("解码错误: %v", err)
	}
	if errBody.Error.Code != "node_unavailable" {
		t.Fatalf("错误码期望 node_unavailable，得到 %s", errBody.Error.Code)
	}

	// 拒绝受理不留任务。
	var n int
	if err := f.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM jobs`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("拒绝受理不应留任务: n=%d err=%v", n, err)
	}
}

// TestProvisionProjectPoolGrants 开通携带池清单：获准池落库且属于目标节点。
func TestProvisionProjectPoolGrants(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	f.setNodeAvailable(t)
	target := f.mustUser(t)
	pool := f.mustPool(t)
	token := f.sessionFor(t, f.admin)

	resp := panelPost(t, srv, "/api/projects", token, map[string]any{
		"node_id": f.node.String(), "user_id": target.String(), "pool_ids": []string{pool.String()},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("开通应 202: %d", resp.StatusCode)
	}
	out := decodeProvision(t, resp)
	grants, err := f.st.ListProjectPoolGrants(context.Background(), uuid.MustParse(out.Project.ID))
	if err != nil || len(grants) != 1 || grants[0] != pool {
		t.Fatalf("获准池清单不符: %v %v", grants, err)
	}

	// 其他节点的池 → 409 precondition_failed。
	otherNode := uuid.New()
	if _, err := f.st.Pool().Exec(context.Background(), `INSERT INTO nodes (id, name) VALUES ($1, $2)`,
		otherNode, "node-other-"+uuid.NewString()[:8]); err != nil {
		t.Fatalf("创建其他节点: %v", err)
	}
	var otherPool uuid.UUID
	if err := f.st.Pool().QueryRow(context.Background(),
		`INSERT INTO storage_pools (node_id, name, driver) VALUES ($1, $2, 'zfs') RETURNING id`,
		otherNode, "pool-other-"+uuid.NewString()[:8]).Scan(&otherPool); err != nil {
		t.Fatalf("创建其他节点池: %v", err)
	}
	resp = panelPost(t, srv, "/api/projects", token, map[string]any{
		"node_id": f.node.String(), "user_id": target.String(), "pool_ids": []string{otherPool.String()},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("跨节点池应 409: %d", resp.StatusCode)
	}
}

// TestProvisionProjectIdempotentReplay 幂等键重放：200 + 原任务，不重复建行。
func TestProvisionProjectIdempotentReplay(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	f.setNodeAvailable(t)
	target := f.mustUser(t)
	token := f.sessionFor(t, f.admin)
	body := map[string]any{"node_id": f.node.String(), "user_id": target.String()}

	post := func() *http.Response {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, err := http.NewRequest("POST", srv.URL+"/api/projects", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://panel.example.test")
		req.Header.Set("Idempotency-Key", "prov-panel-key")
		req.AddCookie(&http.Cookie{Name: auth.DefaultCookieName, Value: token})
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	first := post()
	if first.StatusCode != http.StatusAccepted {
		t.Fatalf("首次应 202: %d", first.StatusCode)
	}
	out1 := decodeProvision(t, first)
	second := post()
	if second.StatusCode != http.StatusOK {
		t.Fatalf("重放应 200: %d", second.StatusCode)
	}
	out2 := decodeProvision(t, second)
	if !out2.Replayed || out2.JobID != out1.JobID || out2.Project.ID != out1.Project.ID {
		t.Fatalf("重放应返回原任务/行: %+v vs %+v", out2, out1)
	}
	var n int
	if err := f.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM jobs`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("重放不应新增任务: n=%d err=%v", n, err)
	}
}
