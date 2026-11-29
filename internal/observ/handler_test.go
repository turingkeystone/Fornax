package observ

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// TestMetricsAPIAuthz 验证指标查询 API 授权（节点 node_manage；实例 view）。
func TestMetricsAPIAuthz(t *testing.T) {
	f := newFixture(t)
	srv := f.observServer(t)
	adminToken := f.sessionFor(t, f.admin)
	userToken := f.sessionFor(t, f.user)
	proj := f.mustProject(t, f.user)
	inst := f.mustInstance(t, proj, `{"cpu_limit":2}`)

	// 节点指标：未认证 401；非管理员 403；管理员 200。
	if resp := observDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/metrics", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("节点指标未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/metrics", userToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("节点指标非管理员应 403，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/nodes/"+f.node.String()+"/metrics", adminToken, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("节点指标管理员应 200，得到 %d", resp.StatusCode)
	}
	// 不存在节点 404。
	if resp := observDo(t, srv, "GET", "/api/nodes/"+uuid.NewString()+"/metrics", adminToken, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点应 404，得到 %d", resp.StatusCode)
	}

	// 实例指标：未认证 401；无 view 授权 403；管理员 200。
	if resp := observDo(t, srv, "GET", "/api/instances/"+inst.String()+"/metrics", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("实例指标未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/instances/"+inst.String()+"/metrics", userToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("实例指标无 view 应 403，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/instances/"+inst.String()+"/metrics", adminToken, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("实例指标管理员应 200，得到 %d", resp.StatusCode)
	}
	// 授予 Project view 后用户可见（E4 派生）。
	grant(t, f.st, f.user, store.ScopeProject, &proj, store.PermissionView)
	if resp := observDo(t, srv, "GET", "/api/instances/"+inst.String()+"/metrics", userToken, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("实例指标 Project view 派生应 200，得到 %d", resp.StatusCode)
	}
}

// TestAlertsAPI 验证告警列表/确认/处置 API 授权与状态流转。
func TestAlertsAPI(t *testing.T) {
	f := newFixture(t)
	srv := f.observServer(t)
	ctx := context.Background()
	adminToken := f.sessionFor(t, f.admin)
	userToken := f.sessionFor(t, f.user)
	f.configureCPUPressure(t, nil, "gte", 80)
	f.insertSample(t, f.node, store.MetricCPUPressure, psiPayload(85), time.Now())
	if err := f.alerts.EvaluateNode(ctx, f.node); err != nil {
		t.Fatalf("评估: %v", err)
	}
	alerts, _ := f.st.ListAlerts(ctx, store.AlertFilter{NodeID: &f.node})
	alertID := alerts[0].ID.String()

	// 列表授权。
	if resp := observDo(t, srv, "GET", "/api/alerts", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("告警列表未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/alerts", userToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("告警列表非管理员应 403，得到 %d", resp.StatusCode)
	}
	resp := observDo(t, srv, "GET", "/api/alerts?status=firing", adminToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("告警列表管理员应 200，得到 %d", resp.StatusCode)
	}
	var listBody struct {
		Alerts []alertJSON `json:"alerts"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listBody)
	if len(listBody.Alerts) != 1 {
		t.Fatalf("应列出 1 条 firing 告警，得到 %d", len(listBody.Alerts))
	}
	// 非法 status 400。
	if resp := observDo(t, srv, "GET", "/api/alerts?status=bogus", adminToken, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法 status 应 400，得到 %d", resp.StatusCode)
	}

	// 确认：非管理员 403；管理员 200 → acknowledged。
	if resp := observDo(t, srv, "POST", "/api/alerts/"+alertID+"/ack", userToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("确认非管理员应 403，得到 %d", resp.StatusCode)
	}
	resp = observDo(t, srv, "POST", "/api/alerts/"+alertID+"/ack", adminToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("确认管理员应 200，得到 %d", resp.StatusCode)
	}
	var ackBody struct {
		Alert alertJSON `json:"alert"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&ackBody)
	if ackBody.Alert.Status != store.AlertAcknowledged {
		t.Fatalf("确认后应 acknowledged，得到 %s", ackBody.Alert.Status)
	}

	// 处置附备注 → resolved。
	resp = observDo(t, srv, "POST", "/api/alerts/"+alertID+"/resolve", adminToken, map[string]any{"note": "已处理"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("处置应 200，得到 %d", resp.StatusCode)
	}
	var resBody struct {
		Alert alertJSON `json:"alert"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&resBody)
	if resBody.Alert.Status != store.AlertResolved || resBody.Alert.ResolutionNote == nil || *resBody.Alert.ResolutionNote != "已处理" {
		t.Fatalf("处置后应 resolved 含备注，得到 %+v", resBody.Alert)
	}
	// 已恢复再确认 → 409。
	if resp := observDo(t, srv, "POST", "/api/alerts/"+alertID+"/ack", adminToken, nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("已恢复告警确认应 409，得到 %d", resp.StatusCode)
	}
}

// TestThresholdConfigAPI 验证阈值配置 API（管理员；非法参数 400；删除 204）。
func TestThresholdConfigAPI(t *testing.T) {
	f := newFixture(t)
	srv := f.observServer(t)
	adminToken := f.sessionFor(t, f.admin)
	userToken := f.sessionFor(t, f.user)

	body := map[string]any{"metric_type": "cpu_pressure", "metric_field": "some_avg10", "comparator": "gte", "threshold_value": 80}
	if resp := observDo(t, srv, "POST", "/api/alert-thresholds", userToken, body); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("阈值配置非管理员应 403，得到 %d", resp.StatusCode)
	}
	resp := observDo(t, srv, "POST", "/api/alert-thresholds", adminToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("阈值配置管理员应 200，得到 %d", resp.StatusCode)
	}
	var thBody struct {
		Threshold thresholdJSON `json:"threshold"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&thBody)
	if thBody.Threshold.ID == "" || thBody.Threshold.NodeID != nil {
		t.Fatalf("应返回全局阈值，得到 %+v", thBody.Threshold)
	}
	// 非法字段 400。
	bad := map[string]any{"metric_type": "cpu_pressure", "metric_field": "bogus", "comparator": "gte", "threshold_value": 80}
	if resp := observDo(t, srv, "POST", "/api/alert-thresholds", adminToken, bad); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法字段应 400，得到 %d", resp.StatusCode)
	}
	// 列表。
	if resp := observDo(t, srv, "GET", "/api/alert-thresholds", adminToken, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("阈值列表应 200，得到 %d", resp.StatusCode)
	}
	// 删除 204。
	if resp := observDo(t, srv, "DELETE", "/api/alert-thresholds/"+thBody.Threshold.ID, adminToken, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("删除阈值应 204，得到 %d", resp.StatusCode)
	}
	// 删除不存在 404。
	if resp := observDo(t, srv, "DELETE", "/api/alert-thresholds/"+uuid.NewString(), adminToken, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("删除不存在阈值应 404，得到 %d", resp.StatusCode)
	}
}

// TestAuditQueryAPI 验证审计查询 API 授权与过滤（操作者/节点/目标/动作/时间）。
func TestAuditQueryAPI(t *testing.T) {
	f := newFixture(t)
	srv := f.observServer(t)
	ctx := context.Background()
	adminToken := f.sessionFor(t, f.admin)
	userToken := f.sessionFor(t, f.user)
	otherNode := f.mustNode(t)
	base := time.Now().UTC().Truncate(time.Second)

	// 写入多条审计事件（不同操作者/节点/动作/目标/时间）。
	events := []store.AuditEvent{
		{ActorID: &f.admin, NodeID: &f.node, TargetKind: "node", TargetID: &f.node, Action: store.AuditNodeRegister, AuthorizationResult: store.AuditAuthAllowed},
		{ActorID: &f.admin, NodeID: &f.node, TargetKind: "instance", TargetID: ptrUUID(uuid.New()), Action: store.AuditJobAccept, AuthorizationResult: store.AuditAuthAllowed},
		{ActorID: &f.user, NodeID: &otherNode, TargetKind: "node", TargetID: &otherNode, Action: store.AuditNodeDisable, AuthorizationResult: store.AuditAuthAllowed},
		{NodeID: &f.node, TargetKind: "node", TargetID: &f.node, Action: store.AuditNodeEnroll, AuthorizationResult: store.AuditAuthNotApplicable},
	}
	for i := range events {
		if err := f.st.InsertAuditEvent(ctx, events[i]); err != nil {
			t.Fatalf("写入审计: %v", err)
		}
	}
	// 调整 created_at 以测试时间过滤（第 1 条较早）。
	if _, err := f.st.Pool().Exec(ctx, `UPDATE audit_events SET created_at = $2 WHERE action = $1`,
		store.AuditNodeRegister, base.Add(-2*time.Hour)); err != nil {
		t.Fatalf("调整时间: %v", err)
	}

	// 授权：未认证 401；非管理员 403。
	if resp := observDo(t, srv, "GET", "/api/audit-events", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("审计未认证应 401，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/audit-events", userToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("审计非管理员应 403，得到 %d", resp.StatusCode)
	}

	query := func(q string) []auditJSON {
		t.Helper()
		resp := observDo(t, srv, "GET", "/api/audit-events"+q, adminToken, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("审计查询 %s 应 200，得到 %d", q, resp.StatusCode)
		}
		var body struct {
			Events []auditJSON `json:"events"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return body.Events
	}

	if all := query(""); len(all) != 4 {
		t.Fatalf("全量应 4 条，得到 %d", len(all))
	}
	if byActor := query("?actor_id=" + f.admin.String()); len(byActor) != 2 {
		t.Fatalf("按操作者过滤应 2 条，得到 %d", len(byActor))
	}
	if byNode := query("?node_id=" + f.node.String()); len(byNode) != 3 {
		t.Fatalf("按节点过滤应 3 条，得到 %d", len(byNode))
	}
	if byAction := query("?action=" + store.AuditJobAccept); len(byAction) != 1 {
		t.Fatalf("按动作过滤应 1 条，得到 %d", len(byAction))
	}
	if byKind := query("?target_kind=instance"); len(byKind) != 1 {
		t.Fatalf("按目标种类过滤应 1 条，得到 %d", len(byKind))
	}
	// 时间过滤：since=base-1h 排除较早的 node_register。
	if byTime := query("?since=" + base.Add(-1*time.Hour).Format(time.RFC3339)); len(byTime) != 3 {
		t.Fatalf("since 过滤应 3 条，得到 %d", len(byTime))
	}
	// 非法参数 400。
	if resp := observDo(t, srv, "GET", "/api/audit-events?actor_id=bad", adminToken, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法 actor_id 应 400，得到 %d", resp.StatusCode)
	}
	if resp := observDo(t, srv, "GET", "/api/audit-events?since=bad", adminToken, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法 since 应 400，得到 %d", resp.StatusCode)
	}
}

// TestRecorder 验证审计写入钩子（尽力执行）落库。
func TestRecorder(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	rec := NewRecorder(f.st)
	rec.RecordAudit(ctx, store.AuditEvent{
		ActorID: &f.admin, NodeID: &f.node, TargetKind: "node", TargetID: &f.node,
		Action: store.AuditNodeEnable, AuthorizationResult: store.AuditAuthAllowed,
	})
	if n := countTable(t, f.st, "audit_events", "action=$1", store.AuditNodeEnable); n != 1 {
		t.Fatalf("审计钩子应写入 1 条，得到 %d", n)
	}
	// 空授权结果按 not_applicable 落库。
	rec.RecordAudit(ctx, store.AuditEvent{NodeID: &f.node, Action: store.AuditNodeRenew})
	var authResult string
	if err := f.st.Pool().QueryRow(ctx, `SELECT authorization_result FROM audit_events WHERE action=$1`, store.AuditNodeRenew).Scan(&authResult); err != nil {
		t.Fatalf("查询: %v", err)
	}
	if authResult != store.AuditAuthNotApplicable {
		t.Fatalf("空授权结果应按 not_applicable，得到 %s", authResult)
	}
}

func ptrUUID(id uuid.UUID) *uuid.UUID { return &id }

// TestThresholdUnknownTypeBadRequest 验证未知 metric_type 映射 400 invalid_request
// （复查 M1：不得误映射 404 node_not_found）。
func TestThresholdUnknownTypeBadRequest(t *testing.T) {
	f := newFixture(t)
	srv := f.observServer(t)
	adminToken := f.sessionFor(t, f.admin)
	body := map[string]any{"metric_type": "bogus", "metric_field": "some_avg10", "comparator": "gte", "threshold_value": 1}
	resp := observDo(t, srv, "POST", "/api/alert-thresholds", adminToken, body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("未知 metric_type 应 400，得到 %d", resp.StatusCode)
	}
	var errBody struct {
		Error struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		} `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	if errBody.Error.Code != "invalid_request" || errBody.Error.Reason == "node_not_found" {
		t.Fatalf("应为 invalid_request（非 node_not_found），得到 %+v", errBody.Error)
	}
	// 节点不存在仍 404 node_not_found（保留正确映射）。
	missing := map[string]any{"node_id": uuid.NewString(), "metric_type": "cpu_pressure", "metric_field": "some_avg10", "comparator": "gte", "threshold_value": 1}
	if resp := observDo(t, srv, "POST", "/api/alert-thresholds", adminToken, missing); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点应 404，得到 %d", resp.StatusCode)
	}
}

// TestThresholdConfigDBErrorInternal 验证阈值配置 DB 错误映射 500 internal_error
// 且不回显错误原文（复查 M2：不得兜底 400 + 泄露内部细节）。
func TestThresholdConfigDBErrorInternal(t *testing.T) {
	f := newFixture(t)
	h, err := NewHandler(f.st, f.metric, f.alerts)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	ctx := context.Background()
	// 真实 DB 错误：created_by 外键指向不存在用户（FK 违例）。
	_, dbErr := f.st.UpsertAlertThreshold(ctx, store.AlertThresholdParams{
		MetricType: store.MetricCPUPressure, MetricField: "some_avg10", Comparator: "gte",
		ThresholdValue: 1, Enabled: true, CreatedBy: ptrUUID(uuid.New()),
	})
	if dbErr == nil {
		t.Fatal("应产生 DB 外键错误")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/alert-thresholds", nil)
	h.writeConfigError(w, r, dbErr)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("DB 错误应 500，得到 %d（body=%s）", w.Code, w.Body.String())
	}
	var errBody struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(w.Body).Decode(&errBody)
	if errBody.Error.Code != "internal_error" {
		t.Fatalf("应 internal_error，得到 %+v", errBody.Error)
	}
	// 不得回显内部细节（表名/约束/存储层前缀）。
	for _, leak := range []string{"alert_thresholds", "foreign key", "store:", "ERROR:"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("响应不得回显内部细节 %q：%s", leak, w.Body.String())
		}
	}
}
