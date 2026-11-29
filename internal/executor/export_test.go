package executor

import (
	"testing"

	"github.com/lxc/incus/v7/shared/api"
)

// 供外部测试包 executor_test 使用的内部夹具出口。F05 接通 project_provision
// 后 internal/jobs 导入 internal/executor（派生 Project 名），executor 的
// 内部测试若再导入 jobs 会形成测试导入环；端到端富化测试改为 executor_test
// 外部包，经此出口访问 fake Incus 与执行服务端（不改动其余内部测试基建）。

func E2ENewFakeIncus(t *testing.T) *fakeIncus                 { return newFakeIncus(t) }
func E2ESeedLifecycle(f *fakeIncus)                           { seedLifecycle(f) }
func E2ENewTestExecutor(t *testing.T, f *fakeIncus) *Executor { return newTestExecutor(t, f) }
func E2EGRPCServer(e *Executor) *grpcServer                   { return &grpcServer{e: e} }

const E2ETestProject = testProject
const E2ETestFingerprint = testFingerprint

func E2ETestNodeKey() string { return testNodeKey() }

func E2ELock(f *fakeIncus)   { f.mu.Lock() }
func E2EUnlock(f *fakeIncus) { f.mu.Unlock() }

func E2EFindInstance(f *fakeIncus, project, name string) *api.Instance {
	return f.findInstance(project, name)
}

func E2EVolumeExists(f *fakeIncus, pool, name string) bool {
	for _, v := range f.volumes[pool] {
		if v.Name == name {
			return true
		}
	}
	return false
}
