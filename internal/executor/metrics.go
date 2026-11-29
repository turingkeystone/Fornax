package executor

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/protobuf/types/known/timestamppb"

	executorv1 "github.com/turingkeystone/fornax/internal/gen/executor/v1"
	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// 资源监控采样（设计 §10.1，任务 F18-fix；规格 docs/specs/F18-observability.md）。
// 三个采集来源接口化、路径可配置，缺失来源降级标注不伪造：
//   - procfs：/proc/pressure/{cpu,memory,io}（PSI）、/proc/meminfo（内存总量/
//     可用）、/proc/vmstat oom_kill（系统级累计 OOM 击杀）。格式经内核官方
//     文档与源码核对（psi.html：avg 百分比/total 累计微秒，cpu full 自 5.13
//     起报告；mm/oom_kill.c：count_vm_event(OOM_KILL) 每次击杀递增）。
//   - Incus：存储池容量/使用（GetStoragePools + GetStoragePoolResources，
//     F13 发现函数复用）、实例实际状态与用量（GetInstancesAllProjects +
//     GetInstanceState；官方 v7.0.2 renderState：CPU/内存仅运行中填充，
//     磁盘使用停机亦可读）。
//   - GPU：nvidia-smi 只读查询显存（--query-gpu=index,uuid,memory.used,
//     memory.total，MiB）；不可用（无驱动/无命令）降级标注。构建机无 GPU，
//     测试以 fake 采集器与 fake 命令脚本覆盖。

// ProcSample 为一次 procfs 采样（缺失来源对应字段 nil，Degraded 记录原因）。
type ProcSample struct {
	CPU         *nodev1.Pressure
	Memory      *nodev1.Pressure
	IO          *nodev1.Pressure
	MemoryUsage *nodev1.MemoryUsage
	OOM         *nodev1.OOMStats
	Degraded    []string
}

// ProcSource 为 procfs 采样来源（路径可配置，测试用临时目录）。
type ProcSource interface {
	SampleProc(ctx context.Context) ProcSample
}

// GPUSource 为 GPU 显存采样来源（构建机无 GPU，测试注入 fake）。
// 返回的 GPUUsage.GpuId 填设备稳定标识（NVIDIA UUID），平台 UUID 由
// Controller 按节点目录解析。
type GPUSource interface {
	SampleGPU(ctx context.Context) ([]*nodev1.GPUUsage, error)
}

// metricsIncus 为监控采样所需 Incus 读取能力（*IncusClient 实现；
// 测试经 fake Incus REST 覆盖）。
type metricsIncus interface {
	Pools(ctx context.Context) ([]api.StoragePool, error)
	PoolResources(ctx context.Context, pool string) (*api.ResourcesStoragePool, error)
	Instances(ctx context.Context) ([]api.Instance, error)
	InstanceState(ctx context.Context, project, name string) (*api.InstanceState, error)
}

// procFS 为真实 procfs 采集器（root 缺省 /proc，可配置）。
type procFS struct{ root string }

func (p procFS) SampleProc(ctx context.Context) ProcSample {
	var s ProcSample
	if err := ctx.Err(); err != nil {
		s.Degraded = append(s.Degraded, "procfs: "+err.Error())
		return s
	}
	root := p.root
	if root == "" {
		root = "/proc"
	}
	for _, item := range []struct {
		kind string
		dst  **nodev1.Pressure
	}{
		{"cpu", &s.CPU}, {"memory", &s.Memory}, {"io", &s.IO},
	} {
		pressure, err := readPSI(filepath.Join(root, "pressure", item.kind))
		if err != nil {
			s.Degraded = append(s.Degraded, "procfs/pressure/"+item.kind+": "+err.Error())
			continue
		}
		*item.dst = pressure
	}
	mem, err := readMeminfo(filepath.Join(root, "meminfo"))
	if err != nil {
		s.Degraded = append(s.Degraded, "procfs/meminfo: "+err.Error())
	} else {
		s.MemoryUsage = mem
	}
	oom, err := readOOMKill(filepath.Join(root, "vmstat"))
	if err != nil {
		s.Degraded = append(s.Degraded, "procfs/vmstat: "+err.Error())
	} else {
		s.OOM = oom
	}
	return s
}

// readPSI 解析单路 PSI 文件（官方格式：some/full 行，
// `avg10=<%> avg60=<%> avg300=<%> total=<us>`）。some 行必需；full 行
// 缺失时 Full=nil（cpu 在 5.13 前内核无 full 行；5.13 起报告零值）。
func readPSI(path string) (*nodev1.Pressure, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := &nodev1.Pressure{}
	var parseErr error
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		stall, err := parsePSIStall(fields[1:])
		if err != nil {
			parseErr = fmt.Errorf("%s 行非法: %w", fields[0], err)
			continue
		}
		switch fields[0] {
		case "some":
			out.Some = stall
		case "full":
			out.Full = stall
		default:
			parseErr = fmt.Errorf("未知行类型 %q", fields[0])
		}
	}
	if out.Some == nil {
		if parseErr != nil {
			return nil, parseErr
		}
		return nil, fmt.Errorf("缺少 some 行")
	}
	return out, nil
}

// parsePSIStall 解析 avg10/avg60/avg300（百分比）与 total（累计微秒）。
func parsePSIStall(fields []string) (*nodev1.PressureStall, error) {
	stall := &nodev1.PressureStall{}
	seen := map[string]bool{}
	for _, f := range fields {
		key, val, ok := strings.Cut(f, "=")
		if !ok {
			return nil, fmt.Errorf("字段 %q 非 key=value", f)
		}
		switch key {
		case "avg10", "avg60", "avg300":
			v, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return nil, fmt.Errorf("%s 非法: %w", key, err)
			}
			// avg 为 0–100 有限百分比（规格 §2.2）；NaN/Inf/负值/超 100
			// 按非法行降级，不伪造入库（复查 M4）。
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
				return nil, fmt.Errorf("%s 越界（须为 0–100 有限百分比）: %q", key, val)
			}
			switch key {
			case "avg10":
				stall.Avg10 = v
			case "avg60":
				stall.Avg60 = v
			case "avg300":
				stall.Avg300 = v
			}
		case "total":
			v, err := strconv.ParseUint(val, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("total 非法: %w", err)
			}
			stall.TotalUs = v
		default:
			return nil, fmt.Errorf("未知字段 %q", key)
		}
		seen[key] = true
	}
	for _, key := range []string{"avg10", "avg60", "avg300", "total"} {
		if !seen[key] {
			return nil, fmt.Errorf("缺少字段 %s", key)
		}
	}
	return stall, nil
}

// readMeminfo 解析内存总量/可用（kB → 字节）；实际使用 = 总量 − 可用
// （下限 0）。MemAvailable 缺失（极旧内核）不伪造，返回错误降级。
func readMeminfo(path string) (*nodev1.MemoryUsage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var total, available uint64
	var haveTotal, haveAvailable bool
	for _, line := range strings.Split(string(raw), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		v, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			if v > math.MaxUint64/1024 {
				return nil, fmt.Errorf("MemTotal kB 换算溢出: %d", v)
			}
			total, haveTotal = v*1024, true
		case "MemAvailable":
			if v > math.MaxUint64/1024 {
				return nil, fmt.Errorf("MemAvailable kB 换算溢出: %d", v)
			}
			available, haveAvailable = v*1024, true
		}
	}
	if !haveTotal || !haveAvailable {
		return nil, fmt.Errorf("缺少 MemTotal/MemAvailable")
	}
	used := uint64(0)
	if total > available {
		used = total - available
	}
	return &nodev1.MemoryUsage{TotalBytes: total, UsedBytes: used, AvailableBytes: available}, nil
}

// readOOMKill 解析 /proc/vmstat 的 oom_kill 累计计数（系统级，内核
// mm/oom_kill.c 每次 OOM 击杀 count_vm_event(OOM_KILL)）。最近事件时间
// 不可从该计数器得出，LastEventAt 保持 nil（不伪造）。
func readOOMKill(path string) (*nodev1.OOMStats, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "oom_kill" {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("oom_kill 非法: %w", err)
			}
			return &nodev1.OOMStats{KillCount: v}, nil
		}
	}
	return nil, fmt.Errorf("缺少 oom_kill 计数")
}

// nvidiaSMICollector 为真实 GPU 显存采集器（nvidia-smi 只读查询）。
// 命令不可用/执行失败/取值 N/A 返回错误，由调用方降级标注。
type nvidiaSMICollector struct{ path string }

func (n nvidiaSMICollector) SampleGPU(ctx context.Context) ([]*nodev1.GPUUsage, error) {
	path := n.path
	if path == "" {
		path = "nvidia-smi"
	}
	out, err := exec.CommandContext(ctx, path,
		"--query-gpu=index,uuid,memory.used,memory.total",
		"--format=csv,noheader,nounits").Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("nvidia-smi 查询失败: %w（%s）", err, strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("nvidia-smi 查询失败: %w", err)
	}
	return parseNvidiaSMI(string(out))
}

// parseNvidiaSMI 解析 nvidia-smi CSV 输出（index,uuid,memory.used,memory.total；
// noheader/nounits，显存单位 MiB）。任一字段非法/N/A 返回错误（不伪造）。
func parseNvidiaSMI(out string) ([]*nodev1.GPUUsage, error) {
	gpus := make([]*nodev1.GPUUsage, 0)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) != 4 {
			return nil, fmt.Errorf("nvidia-smi 输出列数非法: %q", line)
		}
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		index, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("nvidia-smi index 非法: %w", err)
		}
		uuid := fields[1]
		if uuid == "" || strings.EqualFold(uuid, "[N/A]") {
			return nil, fmt.Errorf("nvidia-smi GPU UUID 不可用")
		}
		usedMiB, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("nvidia-smi memory.used 非法: %w", err)
		}
		totalMiB, err := strconv.ParseUint(fields[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("nvidia-smi memory.total 非法: %w", err)
		}
		gpus = append(gpus, &nodev1.GPUUsage{
			GpuId:            uuid,
			Index:            uint32(index),
			MemoryUsedBytes:  usedMiB * 1024 * 1024,
			MemoryTotalBytes: totalMiB * 1024 * 1024,
		})
	}
	return gpus, nil
}

// CollectMetrics 采集一次节点监控采样（Metrics RPC 实现，F18-fix）。
// 逐来源尽力采集：缺失/失败来源降级标注（degraded_sources），已有来源
// 正常返回，不伪造数据。实例观测仅报告受管实例（user.fornax.instance_id
// 元数据存在）；运行中填 CPU/内存实际用量，磁盘使用停机亦可读（官方
// renderState 语义）；状态读取失败保留列表状态并降级标注。
func (e *Executor) CollectMetrics(ctx context.Context) *executorv1.MetricsResponse {
	sampledAt := time.Now()
	resp := &executorv1.MetricsResponse{SampledAt: timestamppb.New(sampledAt)}

	ps := e.proc.SampleProc(ctx)
	resp.CpuPressure, resp.MemoryPressure, resp.IoPressure = ps.CPU, ps.Memory, ps.IO
	resp.Memory, resp.Oom = ps.MemoryUsage, ps.OOM
	resp.DegradedSources = append(resp.DegradedSources, ps.Degraded...)

	pools, err := discoverPools(ctx, e.client)
	if err != nil {
		resp.DegradedSources = append(resp.DegradedSources, "incus/pools: "+err.Error())
	} else {
		for _, p := range pools {
			resp.StoragePools = append(resp.StoragePools, &nodev1.StoragePoolUsage{
				Name: p.Name, Driver: p.Driver, UsedBytes: p.UsedBytes, TotalBytes: p.TotalBytes,
			})
		}
	}

	instances, err := e.client.Instances(ctx)
	if err != nil {
		resp.DegradedSources = append(resp.DegradedSources, "incus/instances: "+err.Error())
	} else {
		for _, inst := range instances {
			iid, _, _ := metadataOf(inst.Config)
			if iid == "" {
				continue // 未纳管实例不报告
			}
			obs := &nodev1.InstanceObservation{
				InstanceId: iid, Project: inst.Project, Name: inst.Name,
				Status: inst.Status, StatusCode: int32(inst.StatusCode),
				ObservedAt: timestamppb.New(sampledAt),
			}
			state, err := e.client.InstanceState(ctx, inst.Project, inst.Name)
			if err != nil {
				resp.DegradedSources = append(resp.DegradedSources,
					"incus/state "+inst.Project+"/"+inst.Name+": "+err.Error())
			} else {
				obs.Status, obs.StatusCode = state.Status, int32(state.StatusCode)
				if len(state.Disk) > 0 {
					obs.DiskUsageBytes = make(map[string]int64, len(state.Disk))
					for dev, d := range state.Disk {
						obs.DiskUsageBytes[dev] = d.Usage
					}
				}
				if state.StatusCode == api.Running {
					obs.Usage = &nodev1.InstanceUsage{
						CpuUsageNs:       state.CPU.Usage,
						MemoryUsageBytes: state.Memory.Usage,
						MemoryTotalBytes: state.Memory.Total,
					}
				}
			}
			resp.InstanceObservations = append(resp.InstanceObservations, obs)
		}
	}

	gpus, err := e.gpu.SampleGPU(ctx)
	if err != nil {
		resp.DegradedSources = append(resp.DegradedSources, "gpu: "+err.Error())
	} else {
		resp.Gpus = gpus
	}
	return resp
}
