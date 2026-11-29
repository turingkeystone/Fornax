package sshgen

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// HTTP API：公钥管理（本人/属主限定/撤销即时性）、实例 SSH 就绪与连接信息
// 按授权可见、节点 ssh-status 管理员门控、节点入口登记。

func TestKeyEndpoints(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	srv, _ := f.panelServer(t, pusher)
	token := sessionFor(t, f.st, f.owner)

	// 未认证 401。
	if resp := panelDo(t, srv, "GET", "/api/me/ssh-keys", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	// 列表含 fixture 公钥。
	var list struct {
		Keys []keyJSON `json:"keys"`
	}
	resp := panelDo(t, srv, "GET", "/api/me/ssh-keys", token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("列表应 200: %d", resp.StatusCode)
	}
	decodeJSON(t, resp, &list)
	if len(list.Keys) != 1 || list.Keys[0].Status != "active" {
		t.Fatalf("列表不符: %+v", list.Keys)
	}

	// 登记新公钥 → 201 + 即时快照更新。
	baseCalls := pusher.callCount()
	newLine := testHostKeyLine(t)
	resp = panelDo(t, srv, "POST", "/api/me/ssh-keys", token,
		`{"public_key":"`+newLine+`","comment":"phone"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("登记应 201: %d", resp.StatusCode)
	}
	var created struct {
		Key keyJSON `json:"key"`
	}
	decodeJSON(t, resp, &created)
	if created.Key.Status != "active" || created.Key.Comment != "phone" {
		t.Fatalf("登记响应不符: %+v", created.Key)
	}
	if pusher.callCount() != baseCalls+1 {
		t.Fatal("登记应即时触发快照下发")
	}

	// 非法公钥 → 400。
	resp = panelDo(t, srv, "POST", "/api/me/ssh-keys", token, `{"public_key":"garbage"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法公钥应 400: %d", resp.StatusCode)
	}
	// 重复指纹 → 409。
	resp = panelDo(t, srv, "POST", "/api/me/ssh-keys", token, `{"public_key":"`+newLine+`"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("重复指纹应 409: %d", resp.StatusCode)
	}
	// 未知字段 → 400。
	resp = panelDo(t, srv, "POST", "/api/me/ssh-keys", token, `{"public_key":"`+newLine+`","extra":1}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("未知字段应 400: %d", resp.StatusCode)
	}

	// 撤销本人 → 204 + 即时快照更新。
	baseCalls = pusher.callCount()
	resp = panelDo(t, srv, "DELETE", "/api/me/ssh-keys/"+created.Key.ID, token, "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("撤销应 204: %d", resp.StatusCode)
	}
	if pusher.callCount() != baseCalls+1 {
		t.Fatal("撤销应即时触发快照下发")
	}
	// 重复撤销 → 404。
	resp = panelDo(t, srv, "DELETE", "/api/me/ssh-keys/"+created.Key.ID, token, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("重复撤销应 404: %d", resp.StatusCode)
	}
	// 他人密钥 → 404（属主限定）。
	bob := mustUser(t, f.st, "bob")
	bobToken := sessionFor(t, f.st, bob)
	resp = panelDo(t, srv, "DELETE", "/api/me/ssh-keys/"+list.Keys[0].ID, bobToken, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("他人密钥应 404: %d", resp.StatusCode)
	}
	// bob 列表为空（本人范围）。
	resp = panelDo(t, srv, "GET", "/api/me/ssh-keys", bobToken, "")
	decodeJSON(t, resp, &list)
	if len(list.Keys) != 0 {
		t.Fatalf("他人列表应为空: %+v", list.Keys)
	}
}

func TestInstanceSSHEndpointVisibility(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	srv, _ := f.panelServer(t, pusher)
	ctx := context.Background()
	svc := newService(t, f.st, pusher)
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}

	ownerToken := sessionFor(t, f.st, f.owner)
	path := "/api/instances/" + f.instance.String() + "/ssh"

	// 未认证 401。
	if resp := panelDo(t, srv, "GET", path, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	// 无关用户 403。
	bob := mustUser(t, f.st, "bob")
	bobToken := sessionFor(t, f.st, bob)
	if resp := panelDo(t, srv, "GET", path, bobToken, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("无关用户应 403: %d", resp.StatusCode)
	}
	// ssh 授权持有者：就绪 + 连接信息。
	var out instanceSSHJSON
	resp := panelDo(t, srv, "GET", path, ownerToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("授权用户应 200: %d", resp.StatusCode)
	}
	decodeJSON(t, resp, &out)
	if !out.Ready || out.Connection == nil || out.Connection.Username != "alice" {
		t.Fatalf("授权用户应见就绪与连接信息: %+v", out)
	}

	// Project view 用户：可见就绪但无连接信息（查看不隐含 SSH）。
	carol := mustUser(t, f.st, "carol")
	mustGrant(t, f.st, carol, store.ScopeProject, &f.project, store.PermissionView)
	carolToken := sessionFor(t, f.st, carol)
	resp = panelDo(t, srv, "GET", path, carolToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Project view 应 200: %d", resp.StatusCode)
	}
	decodeJSON(t, resp, &out)
	if !out.Ready || out.Connection != nil {
		t.Fatalf("查看用户应见就绪但无连接信息: %+v", out)
	}

	// 管理员：连接信息可见。
	admin := mustUser(t, f.st, "admin")
	mustGrant(t, f.st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	adminToken := sessionFor(t, f.st, admin)
	resp = panelDo(t, srv, "GET", path, adminToken, "")
	decodeJSON(t, resp, &out)
	if resp.StatusCode != http.StatusOK || out.Connection == nil {
		t.Fatalf("管理员应见连接信息: %d %+v", resp.StatusCode, out)
	}

	// 不存在实例 404。
	resp = panelDo(t, srv, "GET", "/api/instances/"+uuid.NewString()+"/ssh", adminToken, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在实例应 404: %d", resp.StatusCode)
	}
	// 非法路径参数 400。
	resp = panelDo(t, srv, "GET", "/api/instances/not-a-uuid/ssh", adminToken, "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法标识应 400: %d", resp.StatusCode)
	}
}

func TestNodeSSHStatusEndpoint(t *testing.T) {
	f := newReadyFixture(t)
	pusher := &fakePusher{st: f.st, autoConfirm: true}
	srv, _ := f.panelServer(t, pusher)
	ctx := context.Background()
	svc := newService(t, f.st, pusher)
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatal(err)
	}

	admin := mustUser(t, f.st, "admin")
	mustGrant(t, f.st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	adminToken := sessionFor(t, f.st, admin)
	userToken := sessionFor(t, f.st, f.owner)
	path := "/api/nodes/" + f.node.String() + "/ssh-status"

	if resp := panelDo(t, srv, "GET", path, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未认证应 401: %d", resp.StatusCode)
	}
	if resp := panelDo(t, srv, "GET", path, userToken, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员应 403: %d", resp.StatusCode)
	}
	var out nodeSSHStatusJSON
	resp := panelDo(t, srv, "GET", path, adminToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("管理员应 200: %d", resp.StatusCode)
	}
	decodeJSON(t, resp, &out)
	if out.DesiredVersion != 1 || out.AppliedVersion == nil || *out.AppliedVersion != 1 ||
		out.LastValidVersion == nil || *out.LastValidVersion != 1 {
		t.Fatalf("版本状态不符: %+v", out)
	}
	// 不存在节点 404。
	resp = panelDo(t, srv, "GET", "/api/nodes/"+uuid.NewString()+"/ssh-status", adminToken, "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在节点应 404: %d", resp.StatusCode)
	}
}

func TestNodeEndpointAdmin(t *testing.T) {
	f := newReadyFixture(t)
	srv, _ := f.panelServer(t, &fakePusher{st: f.st})
	admin := mustUser(t, f.st, "admin")
	mustGrant(t, f.st, admin, store.ScopePlatform, nil, store.PermissionPlatformAdmin)
	adminToken := sessionFor(t, f.st, admin)
	userToken := sessionFor(t, f.st, f.owner)
	path := "/api/nodes/" + f.node.String() + "/ssh-endpoint"

	if resp := panelDo(t, srv, "PUT", path, userToken, `{"host":"h.example.test","port":2222}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非管理员应 403: %d", resp.StatusCode)
	}
	resp := panelDo(t, srv, "PUT", path, adminToken, `{"host":"wg.example.test","port":2200}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("管理员登记应 200: %d", resp.StatusCode)
	}
	host, port, err := f.st.NodeSSHEndpoint(context.Background(), f.node)
	if err != nil || host != "wg.example.test" || port != 2200 {
		t.Fatalf("落库不符: %s %d %v", host, port, err)
	}
	// 非法端口/主机 → 400。
	for _, body := range []string{
		`{"host":"h.example.test","port":0}`,
		`{"host":"h.example.test","port":70000}`,
		`{"host":"","port":22}`,
		`{"host":"bad host","port":22}`,
	} {
		if resp := panelDo(t, srv, "PUT", path, adminToken, body); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("非法入口应 400: %s → %d", body, resp.StatusCode)
		}
	}
	// IP 地址合法。
	resp = panelDo(t, srv, "PUT", path, adminToken, `{"host":"192.0.2.10","port":22}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("IP 入口应 200: %d", resp.StatusCode)
	}
}
