package nodemgr

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/turingkeystone/fornax/internal/store"
)

// TestDriftListProjectID（F16 复查 M4）：漂移列表附带资源归属 Project，
// 前端据此直接判定卷漂移处置授权（volume_manage），不再依赖分页卷列表
// 反查（卷不在列表首页/列表过滤残留时处置按钮被误隐藏）。
func TestDriftListProjectID(t *testing.T) {
	f := newFixture(t)
	srv := f.panelServer(t)
	nodeID := f.mustNode(t)
	owner := f.mustUser(t)
	proj := f.mustProject(t, nodeID, owner)
	pool := f.mustPool(t, nodeID)
	vol := f.mustVolume(t, proj, nodeID, pool)
	inst := f.mustInstance(t, proj, nodeID, "running")
	f.insertDrift(t, nodeID, "volume", vol, json.RawMessage(`{"size_bytes":1}`), json.RawMessage(`{"size_bytes":2}`))
	f.insertDrift(t, nodeID, "instance", inst, json.RawMessage(`{}`), json.RawMessage(`{"a":1}`))
	// view+volume_manage 用户：漂移行按 view 可见；后端 authorizeResolve 对
	// volume 漂移按归属 Project 的 volume_manage 授权（ActionVolumeResize）。
	user := f.mustUser(t)
	f.grantProject(t, user, proj, store.PermissionView)
	f.grantProject(t, user, proj, store.PermissionVolumeManage)
	tok := f.sessionFor(t, user)

	resp := panelDo(t, srv, http.MethodGet, "/api/nodes/"+nodeID.String()+"/drift", tok, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("持 view 用户漂移列表应 200，得到 %d", resp.StatusCode)
	}
	var body struct {
		Drifts []struct {
			ResourceKind string  `json:"resource_kind"`
			ResourceID   string  `json:"resource_id"`
			ProjectID    *string `json:"project_id"`
		} `json:"drifts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解析漂移列表: %v", err)
	}
	if len(body.Drifts) != 2 {
		t.Fatalf("两条漂移行均应可见: %+v", body.Drifts)
	}
	for _, d := range body.Drifts {
		if d.ProjectID == nil || *d.ProjectID != proj.String() {
			t.Fatalf("漂移行应附带资源归属 Project %s（kind=%s）: %+v", proj, d.ResourceKind, d)
		}
	}
}
