package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lxc/incus/v7/shared/api"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// F18-fix 监控采样测试：fake procfs（临时目录，PSI 官方格式/缺失降级）、
// fake Incus 状态/用量（fakeIncus REST）、fake GPU 采集器与 fake nvidia-smi
// 命令脚本（构建机无 GPU）。不依赖真实 /proc 以外的系统探测。

// writeFakeProc 在临时目录布置 procfs 采样文件（官方格式）。
// cpuFull=false 模拟 5.13 前内核（cpu 无 full 行）。
func writeFakeProc(t *testing.T, cpuFull bool) string {
	t.Helper()
	root := t.TempDir()
	pressure := filepath.Join(root, "pressure")
	if err := os.MkdirAll(pressure, 0o755); err != nil {
		t.Fatalf("创建 pressure 目录: %v", err)
	}
	cpu := "some avg10=1.50 avg60=0.80 avg300=0.20 total=1000\n"
	if cpuFull {
		cpu += "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	}
	files := map[string]string{
		"pressure/cpu":    cpu,
		"pressure/memory": "some avg10=0.10 avg60=0.05 avg300=0.01 total=2000\nfull avg10=0.02 avg60=0.01 avg300=0.00 total=300\n",
		"pressure/io":     "some avg10=2.00 avg60=1.00 avg300=0.50 total=4000\nfull avg10=0.50 avg60=0.25 avg300=0.10 total=500\n",
		"meminfo":         "MemTotal:       16384 kB\nMemFree:         1024 kB\nMemAvailable:    8192 kB\n",
		"vmstat":          "nr_free_pages 1024\noom_kill 3\npgfault 999\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatalf("写 %s: %v", name, err)
		}
	}
	return root
}

func TestProcSamplePSIAndMemory(t *testing.T) {
	root := writeFakeProc(t, true)
	s := procFS{root: root}.SampleProc(context.Background())
	if len(s.Degraded) != 0 {
		t.Fatalf("完整 procfs 不应降级: %v", s.Degraded)
	}
	// CPU some（官方格式：百分比 + 累计微秒）。
	if s.CPU == nil || s.CPU.Some == nil {
		t.Fatalf("CPU 压力缺失: %+v", s.CPU)
	}
	if s.CPU.Some.Avg10 != 1.5 || s.CPU.Some.Avg60 != 0.8 || s.CPU.Some.Avg300 != 0.2 || s.CPU.Some.TotalUs != 1000 {
		t.Fatalf("CPU some 解析错误: %+v", s.CPU.Some)
	}
	if s.CPU.Full == nil || s.CPU.Full.TotalUs != 0 {
		t.Fatalf("CPU full（5.13 起报告零值）解析错误: %+v", s.CPU.Full)
	}
	// memory/io some+full。
	if s.Memory == nil || s.Memory.Full == nil || s.Memory.Full.Avg10 != 0.02 || s.Memory.Full.TotalUs != 300 {
		t.Fatalf("内存压力解析错误: %+v", s.Memory)
	}
	if s.IO == nil || s.IO.Some.Avg10 != 2.0 || s.IO.Full.TotalUs != 500 {
		t.Fatalf("IO 压力解析错误: %+v", s.IO)
	}
	// 内存总量/可用/实际（kB → 字节，used = total - available）。
	if s.MemoryUsage == nil {
		t.Fatal("内存用量缺失")
	}
	if s.MemoryUsage.TotalBytes != 16384*1024 || s.MemoryUsage.AvailableBytes != 8192*1024 || s.MemoryUsage.UsedBytes != 8192*1024 {
		t.Fatalf("内存用量解析错误: %+v", s.MemoryUsage)
	}
	// OOM 累计击杀（vmstat oom_kill）；最近事件时间不可得出保持 nil。
	if s.OOM == nil || s.OOM.KillCount != 3 || s.OOM.LastEventAt != nil {
		t.Fatalf("OOM 解析错误: %+v", s.OOM)
	}
}

func TestProcSampleCPUWithoutFullLine(t *testing.T) {
	root := writeFakeProc(t, false)
	s := procFS{root: root}.SampleProc(context.Background())
	if s.CPU == nil || s.CPU.Some == nil {
		t.Fatalf("CPU some 应解析: %+v", s.CPU)
	}
	if s.CPU.Full != nil {
		t.Fatalf("5.13 前内核 cpu 无 full 行，Full 应为 nil: %+v", s.CPU.Full)
	}
}

func TestProcSampleMissingSourcesDegraded(t *testing.T) {
	root := t.TempDir() // 空目录：全部来源缺失
	s := procFS{root: root}.SampleProc(context.Background())
	if s.CPU != nil || s.Memory != nil || s.IO != nil || s.MemoryUsage != nil || s.OOM != nil {
		t.Fatalf("缺失来源不得伪造数据: %+v", s)
	}
	// 3 路 PSI + meminfo + vmstat 各一条降级标注。
	if len(s.Degraded) != 5 {
		t.Fatalf("应 5 条降级标注: %v", s.Degraded)
	}
	for _, want := range []string{"procfs/pressure/cpu", "procfs/pressure/memory", "procfs/pressure/io", "procfs/meminfo", "procfs/vmstat"} {
		found := false
		for _, d := range s.Degraded {
			if strings.HasPrefix(d, want+":") {
				found = true
			}
		}
		if !found {
			t.Fatalf("缺少降级标注 %s: %v", want, s.Degraded)
		}
	}
}

func TestProcSampleMalformedPSI(t *testing.T) {
	root := t.TempDir()
	pressure := filepath.Join(root, "pressure")
	if err := os.MkdirAll(pressure, 0o755); err != nil {
		t.Fatalf("创建目录: %v", err)
	}
	// some 行缺 total 字段 → 非法，不伪造。
	if err := os.WriteFile(filepath.Join(pressure, "cpu"), []byte("some avg10=1.0 avg60=0.5 avg300=0.1\n"), 0o644); err != nil {
		t.Fatalf("写文件: %v", err)
	}
	// meminfo 缺 MemAvailable → 不伪造。
	if err := os.WriteFile(filepath.Join(root, "meminfo"), []byte("MemTotal: 1024 kB\n"), 0o644); err != nil {
		t.Fatalf("写文件: %v", err)
	}
	// vmstat 无 oom_kill → 不伪造。
	if err := os.WriteFile(filepath.Join(root, "vmstat"), []byte("pgfault 1\n"), 0o644); err != nil {
		t.Fatalf("写文件: %v", err)
	}
	s := procFS{root: root}.SampleProc(context.Background())
	if s.CPU != nil || s.MemoryUsage != nil || s.OOM != nil {
		t.Fatalf("非法/缺失内容不得伪造: %+v", s)
	}
	if len(s.Degraded) != 5 {
		t.Fatalf("应 5 条降级标注: %v", s.Degraded)
	}
}

func TestParseNvidiaSMI(t *testing.T) {
	gpus, err := parseNvidiaSMI("0, GPU-aaaa-bbbb, 1024, 24576\n1, GPU-cccc, 0, 8192\n")
	if err != nil {
		t.Fatalf("parseNvidiaSMI: %v", err)
	}
	if len(gpus) != 2 {
		t.Fatalf("应 2 块 GPU: %+v", gpus)
	}
	if gpus[0].GpuId != "GPU-aaaa-bbbb" || gpus[0].Index != 0 ||
		gpus[0].MemoryUsedBytes != 1024*1024*1024 || gpus[0].MemoryTotalBytes != 24576*1024*1024 {
		t.Fatalf("GPU 0 解析错误（MiB→字节）: %+v", gpus[0])
	}
	if gpus[1].MemoryUsedBytes != 0 {
		t.Fatalf("GPU 1 空闲显存应为 0: %+v", gpus[1])
	}
	// N/A / 非法输出 → 错误（不伪造）。
	for _, bad := range []string{
		"0, GPU-x, [N/A], 24576\n",
		"0, [N/A], 10, 20\n",
		"0, GPU-x, 10\n",
		"abc, GPU-x, 10, 20\n",
		"0, GPU-x, 10, abc\n",
	} {
		if _, err := parseNvidiaSMI(bad); err == nil {
			t.Fatalf("非法输出应报错: %q", bad)
		}
	}
	// 空输出（无 GPU 行）→ 空列表。
	gpus, err = parseNvidiaSMI("\n")
	if err != nil || len(gpus) != 0 {
		t.Fatalf("空输出应空列表: %+v %v", gpus, err)
	}
}

// fakeGPUSource 为 GPU 采集测试替身。
type fakeGPUSource struct {
	gpus []*nodev1.GPUUsage
	err  error
}

func (f fakeGPUSource) SampleGPU(context.Context) ([]*nodev1.GPUUsage, error) {
	return f.gpus, f.err
}

func TestNvidiaSMICollectorCommand(t *testing.T) {
	// fake nvidia-smi 命令脚本（构建机无 GPU，经可执行脚本覆盖 exec 路径）。
	dir := t.TempDir()
	script := filepath.Join(dir, "nvidia-smi")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho '0, GPU-fake-uuid, 512, 16384'\n"), 0o700); err != nil {
		t.Fatalf("写脚本: %v", err)
	}
	gpus, err := nvidiaSMICollector{path: script}.SampleGPU(context.Background())
	if err != nil || len(gpus) != 1 {
		t.Fatalf("fake 命令采集: %+v %v", gpus, err)
	}
	if gpus[0].GpuId != "GPU-fake-uuid" || gpus[0].MemoryUsedBytes != 512*1024*1024 || gpus[0].MemoryTotalBytes != 16384*1024*1024 {
		t.Fatalf("fake 命令解析错误: %+v", gpus[0])
	}
	// 命令不存在 → 错误（调用方降级标注）。
	if _, err := (nvidiaSMICollector{path: filepath.Join(dir, "absent")}).SampleGPU(context.Background()); err == nil {
		t.Fatal("命令缺失应报错")
	}
	// 命令非零退出 → 错误。
	fail := filepath.Join(dir, "fail-smi")
	if err := os.WriteFile(fail, []byte("#!/bin/sh\necho 'No devices were found' >&2\nexit 6\n"), 0o700); err != nil {
		t.Fatalf("写脚本: %v", err)
	}
	if _, err := (nvidiaSMICollector{path: fail}).SampleGPU(context.Background()); err == nil {
		t.Fatal("非零退出应报错")
	}
}

// seedMetricsInstance 登记受管实例并播种实际状态（CPU/内存/磁盘）。
func seedMetricsInstance(f *fakeIncus, project, name, instanceID string, status api.StatusCode, state *api.InstanceState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	statusStr := "Stopped"
	if status == api.Running {
		statusStr = "Running"
	}
	f.instances = append(f.instances, api.Instance{
		InstancePut: api.InstancePut{
			Config:  map[string]string{MetaInstanceID: instanceID, MetaConfigVersion: "1"},
			Devices: map[string]map[string]string{"root": {"type": "disk", "pool": "pool-m", "path": "/"}},
		},
		Name: name, Project: project, Type: "container", Status: statusStr, StatusCode: status,
	})
	if state != nil {
		f.states[project+"/"+name] = state
	}
}

func TestCollectMetrics(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	e.proc = procFS{root: writeFakeProc(t, true)}
	e.gpu = fakeGPUSource{gpus: []*nodev1.GPUUsage{
		{GpuId: "GPU-dev-uuid", Index: 0, MemoryUsedBytes: 1 << 30, MemoryTotalBytes: 8 << 30},
	}}
	seedPool(f, "pool-m", "zfs", 1000, 400)
	runID, stopID := "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	seedMetricsInstance(f, "fornax-u-m", "inst-run", runID, api.Running, &api.InstanceState{
		Status: "Running", StatusCode: api.Running,
		CPU:    api.InstanceStateCPU{Usage: 5000000000},
		Memory: api.InstanceStateMemory{Usage: 1 << 20, Total: 2 << 20},
		Disk:   map[string]api.InstanceStateDisk{"root": {Usage: 1024}, "home": {Usage: 2048}},
	})
	// 停机实例：官方 renderState 磁盘使用可读，CPU/内存不填充。
	seedMetricsInstance(f, "fornax-u-m", "inst-stop", stopID, api.Stopped, &api.InstanceState{
		Status: "Stopped", StatusCode: api.Stopped,
		Disk: map[string]api.InstanceStateDisk{"root": {Usage: 512}},
	})
	// 未纳管实例（无平台元数据）不报告。
	seedMetricsInstance(f, "default", "foreign", "", api.Running, nil)

	resp := e.CollectMetrics(context.Background())
	if resp.SampledAt == nil {
		t.Fatal("应携带采样时刻")
	}
	if len(resp.DegradedSources) != 0 {
		t.Fatalf("完整来源不应降级: %v", resp.DegradedSources)
	}
	if resp.CpuPressure == nil || resp.Memory == nil || resp.Oom == nil || resp.Oom.KillCount != 3 {
		t.Fatalf("procfs 采样缺失: %+v", resp)
	}
	// 存储池（池名/驱动/容量/使用；平台 UUID 由 Controller 解析）。
	if len(resp.StoragePools) != 1 {
		t.Fatalf("应 1 个池采样: %+v", resp.StoragePools)
	}
	p := resp.StoragePools[0]
	if p.Name != "pool-m" || p.Driver != "zfs" || p.TotalBytes != 1000 || p.UsedBytes != 400 || p.PoolId != "" {
		t.Fatalf("池采样错误: %+v", p)
	}
	// GPU（设备稳定标识）。
	if len(resp.Gpus) != 1 || resp.Gpus[0].GpuId != "GPU-dev-uuid" {
		t.Fatalf("GPU 采样错误: %+v", resp.Gpus)
	}
	// 实例观测：仅受管 2 个。
	if len(resp.InstanceObservations) != 2 {
		t.Fatalf("应 2 条实例观测: %+v", resp.InstanceObservations)
	}
	byID := map[string]*nodev1.InstanceObservation{}
	for _, o := range resp.InstanceObservations {
		byID[o.InstanceId] = o
	}
	run := byID[runID]
	if run == nil || run.Status != "Running" || run.StatusCode != int32(api.Running) || run.Usage == nil {
		t.Fatalf("运行实例观测错误: %+v", run)
	}
	if run.Usage.CpuUsageNs != 5000000000 || run.Usage.MemoryUsageBytes != 1<<20 || run.Usage.MemoryTotalBytes != 2<<20 {
		t.Fatalf("运行实例用量错误: %+v", run.Usage)
	}
	if run.DiskUsageBytes["root"] != 1024 || run.DiskUsageBytes["home"] != 2048 {
		t.Fatalf("根盘/卷实际使用错误: %+v", run.DiskUsageBytes)
	}
	if run.ObservedAt == nil {
		t.Fatal("观测应携带时刻")
	}
	stop := byID[stopID]
	if stop == nil || stop.Status != "Stopped" || stop.Usage != nil {
		t.Fatalf("停机实例 CPU/内存不可观测（usage 应 nil）: %+v", stop)
	}
	if stop.DiskUsageBytes["root"] != 512 {
		t.Fatalf("停机实例磁盘使用应可读: %+v", stop.DiskUsageBytes)
	}
}

func TestCollectMetricsDegradedSources(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	e.proc = procFS{root: writeFakeProc(t, true)}
	// GPU 采集失败 → 降级标注，其余来源正常。
	e.gpu = fakeGPUSource{err: errors.New("nvidia-smi 不可用（fake）")}
	seedPool(f, "pool-m", "zfs", 1000, 400)

	resp := e.CollectMetrics(context.Background())
	if resp.CpuPressure == nil || len(resp.StoragePools) != 1 {
		t.Fatalf("procfs/Incus 采样应正常: %+v", resp)
	}
	if len(resp.Gpus) != 0 || len(resp.DegradedSources) != 1 || !strings.HasPrefix(resp.DegradedSources[0], "gpu:") {
		t.Fatalf("GPU 失败应降级标注不伪造: %+v", resp)
	}

	// Incus 不可达 → 池/实例降级，procfs 仍正常。
	f.srv.Close()
	resp = e.CollectMetrics(context.Background())
	if resp.CpuPressure == nil || resp.Memory == nil {
		t.Fatalf("procfs 采样不应受 Incus 失败影响: %+v", resp)
	}
	if len(resp.StoragePools) != 0 || len(resp.InstanceObservations) != 0 {
		t.Fatalf("Incus 失败不得伪造池/实例数据: %+v", resp)
	}
	var poolsDegraded, instancesDegraded bool
	for _, d := range resp.DegradedSources {
		if strings.HasPrefix(d, "incus/pools:") {
			poolsDegraded = true
		}
		if strings.HasPrefix(d, "incus/instances:") {
			instancesDegraded = true
		}
	}
	if !poolsDegraded || !instancesDegraded {
		t.Fatalf("Incus 失败应逐来源降级标注: %v", resp.DegradedSources)
	}
}

// TestCollectMetricsInstanceStateError 状态读取失败：保留列表状态观测 +
// 逐实例降级标注（不伪造用量）。
func TestCollectMetricsInstanceStateError(t *testing.T) {
	f := newFakeIncus(t)
	e := newTestExecutor(t, f)
	e.proc = procFS{root: writeFakeProc(t, true)}
	e.gpu = fakeGPUSource{}
	seedMetricsInstance(f, "fornax-u-m", "inst-x", "33333333-3333-3333-3333-333333333333", api.Running, nil)
	f.mu.Lock()
	f.stateReadErr = true
	f.mu.Unlock()

	resp := e.CollectMetrics(context.Background())
	if len(resp.InstanceObservations) != 1 {
		t.Fatalf("应保留列表状态观测: %+v", resp.InstanceObservations)
	}
	obs := resp.InstanceObservations[0]
	if obs.Status != "Running" || obs.Usage != nil || len(obs.DiskUsageBytes) != 0 {
		t.Fatalf("状态失败不得伪造用量: %+v", obs)
	}
	found := false
	for _, d := range resp.DegradedSources {
		if strings.HasPrefix(d, "incus/state fornax-u-m/inst-x:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应逐实例降级标注: %v", resp.DegradedSources)
	}
}
