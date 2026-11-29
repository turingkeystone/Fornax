package enroll

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

type captureRecorder struct{ events []store.AuditEvent }

func (r *captureRecorder) RecordAudit(_ context.Context, ev store.AuditEvent) {
	r.events = append(r.events, ev)
}

func (r *captureRecorder) byAction(action string) []store.AuditEvent {
	var out []store.AuditEvent
	for _, ev := range r.events {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

// TestAuditNodeEnrollEvents 验证注册/续期/恢复节点侧运维事件审计（操作者空、not_applicable）。
func TestAuditNodeEnrollEvents(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	rec := &captureRecorder{}
	f.svc.SetAuditRecorder(rec)

	// 注册 → node_enroll。
	nodeID, jwtKey := f.mustNodeWithKey(t)
	csrPEM, digest := gatewayCSR(t, nodeID, newGatewayKey(t))
	tok := nodeToken(t, jwtKey, nodeID, store.JWTRegister, digest)
	if _, err := f.svc.Register(ctx, Request{NodeID: nodeID, CSRPEM: csrPEM, Token: tok}); err != nil {
		t.Fatalf("注册: %v", err)
	}
	enrolls := rec.byAction(store.AuditNodeEnroll)
	if len(enrolls) != 1 {
		t.Fatalf("应记录 1 条 node_enroll，得到 %d", len(enrolls))
	}
	if enrolls[0].ActorID != nil || enrolls[0].AuthorizationResult != store.AuditAuthNotApplicable {
		t.Fatalf("节点侧事件应操作者空/not_applicable: %+v", enrolls[0])
	}
	if enrolls[0].NodeID == nil || *enrolls[0].NodeID != nodeID {
		t.Fatalf("node_enroll 节点不符: %+v", enrolls[0])
	}

	// 续期 → node_renew。
	csrPEM2, _ := gatewayCSR(t, nodeID, newGatewayKey(t))
	if _, err := f.svc.Renew(ctx, nodeID, csrPEM2); err != nil {
		t.Fatalf("续期: %v", err)
	}
	if n := len(rec.byAction(store.AuditNodeRenew)); n != 1 {
		t.Fatalf("应记录 1 条 node_renew，得到 %d", n)
	}

	// 恢复（无有效旧证书 → 自动恢复）→ node_recover。
	recNodeID, recKey := f.mustNodeWithKey(t)
	recCSR, recDigest := gatewayCSR(t, recNodeID, newGatewayKey(t))
	recTok := nodeToken(t, recKey, recNodeID, store.JWTRecover, recDigest)
	if _, err := f.svc.Recover(ctx, Request{NodeID: recNodeID, CSRPEM: recCSR, Token: recTok}); err != nil {
		t.Fatalf("恢复: %v", err)
	}
	recovers := rec.byAction(store.AuditNodeRecover)
	if len(recovers) != 1 || recovers[0].NodeID == nil || *recovers[0].NodeID != recNodeID {
		t.Fatalf("应记录 1 条 node_recover 关联恢复节点，得到 %+v", recovers)
	}
}

// TestAuditAdminNodeOps 验证管理员节点操作审计（登记/禁用/JWT 轮换/证书撤销/恢复批准）。
func TestAuditAdminNodeOps(t *testing.T) {
	f := newFixture(t)
	rec := &captureRecorder{}
	f.audit = rec
	as := newAdminServer(t, f)
	token, adminID := as.session(t, true)

	// 登记节点 → node_register。
	resp := as.do(t, http.MethodPost, "/api/nodes", token, map[string]any{"name": "audit-node"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("登记节点应 201，得到 %d", resp.StatusCode)
	}
	var created struct {
		Node struct {
			ID string `json:"id"`
		} `json:"node"`
	}
	decodeJSON(t, resp, &created)
	nodeID := created.Node.ID
	regs := rec.byAction(store.AuditNodeRegister)
	if len(regs) != 1 || regs[0].ActorID == nil || *regs[0].ActorID != adminID {
		t.Fatalf("应记录 node_register 含操作者，得到 %+v", regs)
	}
	if regs[0].AuthorizationResult != store.AuditAuthAllowed {
		t.Fatalf("管理员操作应 allowed: %+v", regs[0])
	}

	// 禁用 → node_disable。
	resp = as.do(t, http.MethodPatch, "/api/nodes/"+nodeID, token, map[string]any{"state": "disabled"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("禁用应 200，得到 %d", resp.StatusCode)
	}
	if n := len(rec.byAction(store.AuditNodeDisable)); n != 1 {
		t.Fatalf("应记录 1 条 node_disable，得到 %d", n)
	}
	// 启用 → node_enable。
	resp = as.do(t, http.MethodPatch, "/api/nodes/"+nodeID, token, map[string]any{"state": "enabled"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("启用应 200，得到 %d", resp.StatusCode)
	}
	if n := len(rec.byAction(store.AuditNodeEnable)); n != 1 {
		t.Fatalf("应记录 1 条 node_enable，得到 %d", n)
	}

	// JWT 轮换 → jwt_key_rotate。
	resp = as.do(t, http.MethodPost, "/api/nodes/"+nodeID+"/jwt-key/rotate", token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("轮换应 200，得到 %d", resp.StatusCode)
	}
	if n := len(rec.byAction(store.AuditJWTKeyRotate)); n != 1 {
		t.Fatalf("应记录 1 条 jwt_key_rotate，得到 %d", n)
	}

	// 证书撤销 → cert_revoke。
	nid, err := uuid.Parse(nodeID)
	if err != nil {
		t.Fatalf("解析节点 UUID: %v", err)
	}
	_, certRec := f.mustGatewayCert(t, nid, newGatewayKey(t), time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
	resp = as.do(t, http.MethodPost, "/api/nodes/"+nodeID+"/certs/"+certRec.SerialNumber+"/revoke", token, map[string]any{"reason": "运维轮换"})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("撤销应 204，得到 %d", resp.StatusCode)
	}
	revokes := rec.byAction(store.AuditCertRevoke)
	if len(revokes) != 1 {
		t.Fatalf("应记录 1 条 cert_revoke，得到 %d", len(revokes))
	}

	// 恢复批准 → recovery_approve。
	resp = as.do(t, http.MethodPost, "/api/nodes/"+nodeID+"/recovery-approvals", token, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("恢复批准应 201，得到 %d", resp.StatusCode)
	}
	if n := len(rec.byAction(store.AuditRecoveryApprove)); n != 1 {
		t.Fatalf("应记录 1 条 recovery_approve，得到 %d", n)
	}
}
