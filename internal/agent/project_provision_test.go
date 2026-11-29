package agent

import (
	"testing"
	"time"

	"github.com/google/uuid"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// project_provision 路由（设计 §5.1）：管理员开通受管 Project 任务经
// route 透传到 Executor.Execute（kind/params 原样），成功回执上报。
func TestRouteProjectProvision(t *testing.T) {
	f := newAgentFixture(t, nil)
	f.run(t)
	f.waitConnected(t)
	jobID := uuid.NewString()
	params := `{"internal_id":"` + uuid.NewString() + `","limits_containers":5}`
	if err := f.fc.send(dispatchMsg(jobID, "project_provision", params)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return f.exec.CallCount() == 1 }, "project_provision 路由到 Executor")
	f.exec.mu.Lock()
	call := f.exec.Calls[0]
	f.exec.mu.Unlock()
	if call.JobID != jobID || call.Kind != "project_provision" || string(call.Params) != params {
		t.Fatalf("透传字段不符: %+v", call)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, r := range f.fc.snapshotReceipts() {
			if r.GetJobId() == jobID && r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED {
				return true
			}
		}
		return false
	}, "成功回执")
}
