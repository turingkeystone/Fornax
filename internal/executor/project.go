package executor

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/lxc/incus/v7/shared/api"
)

// EnsureProject：每用户每节点一个 Incus Project（设计 §5.1）。名称源于
// 稳定内部标识；Restricted 模式、独立卷命名空间、受管网络/存储/设备、
// 默认内核保护、嵌套关闭。配置清单逐键经官方 config_options 核对
//（docs/specs/F11-executor-base.md §2）。幂等：不存在则创建，存在则逐键
// 核验修正（UpdateProject 携带 ETag），修正后重读核验。

// KindProjectProvision 为管理员显式开通受管 Project 的任务种类
// （与 F05 jobs.kind 一致；Controller 受理建行后经 Execute 下发）。
const KindProjectProvision = "project_provision"

// ProjectProvisionParams 为 Project 开通节点执行参数（Controller 受理参数
// 原样透传，字段均为节点本地标识，无需富化）。InternalID 为用户稳定内部
// 标识 UUID（Project 名 fornax-u-<32hex>）；LimitsContainers >0 时设置容器
// 数量上限；允许清单空=不限制。
type ProjectProvisionParams struct {
	InternalID          string   `json:"internal_id"`
	LimitsContainers    int64    `json:"limits_containers,omitempty"`
	AllowedNetworks     []string `json:"allowed_networks,omitempty"`
	AllowedStoragePools []string `json:"allowed_storage_pools,omitempty"`
}

// ProjectNamePrefix 为平台 Project 名前缀（名称 fornax-u-<32hex>，41 字符，
// 满足官方 validate.IsAPIName：≤64、首尾字母数字、无保留字符）。
const ProjectNamePrefix = "fornax-u-"

// ProjectName 由用户稳定内部标识 UUID 派生 Project 名（去横线小写 hex）。
func ProjectName(internalID string) (string, error) {
	id, err := uuid.Parse(internalID)
	if err != nil || id == uuid.Nil {
		return "", fmt.Errorf("%w: 内部标识必须为合法非 Nil UUID: %q", ErrCondition, internalID)
	}
	return ProjectNamePrefix + strings.ReplaceAll(id.String(), "-", ""), nil
}

// EnsureProjectOptions 为 EnsureProject 参数（可选键见规格 §2）。
type EnsureProjectOptions struct {
	InternalID          string
	LimitsContainers    int64    // >0 时设置容器数量上限
	AllowedNetworks     []string // 空=不限制
	AllowedStoragePools []string // 空=不限制（F05-fix J3 默认允许全部已登记池）
}

// projectIsolationConfig 为平台 managed 隔离配置键值（固定清单）。
func projectIsolationConfig() map[string]string {
	return map[string]string{
		"restricted":                           "true",
		"restricted.containers.privilege":      "isolated",
		"restricted.containers.nesting":        "block",
		"restricted.containers.lowlevel":       "block",
		"restricted.containers.interception":   "block",
		"restricted.virtual-machines.lowlevel": "block",
		"restricted.devices.disk":              "managed",
		"restricted.devices.nic":               "managed",
		"restricted.devices.gpu":               "allow",
		"restricted.devices.pci":               "block",
		"restricted.devices.proxy":             "block",
		"restricted.devices.infiniband":        "block",
		"restricted.devices.unix-block":        "block",
		"restricted.devices.unix-char":         "block",
		"restricted.devices.unix-hotplug":      "block",
		"restricted.devices.usb":               "block",
		"restricted.backups":                   "block",
		"restricted.snapshots":                 "block",
		"features.images":                      "false",
		"features.profiles":                    "true",
		"features.networks":                    "false",
		"features.networks.zones":              "false",
		"features.storage.buckets":             "false",
		"features.storage.volumes":             "true",
	}
}

// optionalProjectKeys 为可选键（未提供时从 Project 配置移除，回到默认）。
var optionalProjectKeys = []string{
	"limits.containers",
	"restricted.networks.access",
	"restricted.storage-pools.access",
}

// projectConfig 合成期望配置（固定隔离清单 + 可选键）。
func projectConfig(opts EnsureProjectOptions) map[string]string {
	cfg := projectIsolationConfig()
	if opts.LimitsContainers > 0 {
		cfg["limits.containers"] = fmt.Sprintf("%d", opts.LimitsContainers)
	}
	if len(opts.AllowedNetworks) > 0 {
		cfg["restricted.networks.access"] = strings.Join(opts.AllowedNetworks, ",")
	}
	if len(opts.AllowedStoragePools) > 0 {
		cfg["restricted.storage-pools.access"] = strings.Join(opts.AllowedStoragePools, ",")
	}
	return cfg
}

// EnsureProject 幂等创建/核验 Project。返回 Project 名与 created/updated
// 标记；最终重读核验全部 managed 键值（fail-closed）。
func (e *Executor) EnsureProject(ctx context.Context, opts EnsureProjectOptions) (name string, created, updated bool, err error) {
	name, err = ProjectName(opts.InternalID)
	if err != nil {
		return "", false, false, err
	}
	desired := projectConfig(opts)

	existing, etag, err := e.client.GetProject(ctx, name)
	if err != nil {
		if !IsNotFound(err) {
			return "", false, false, fmt.Errorf("executor: 读取 Project %s: %w", name, err)
		}
		post := api.ProjectsPost{
			ProjectPut: api.ProjectPut{
				Config:      desired,
				Description: "server-control managed project",
			},
			Name: name,
		}
		if cerr := e.client.CreateProject(ctx, post); cerr != nil {
			if !api.StatusErrorCheck(cerr, http.StatusConflict) {
				return "", false, false, fmt.Errorf("executor: 创建 Project %s: %w", name, cerr)
			}
			// 并发创建冲突（409）：重读 Project 走既有核验/修正路径
			//（幂等，复查 M7）。
			existing, etag, err = e.client.GetProject(ctx, name)
			if err != nil {
				return "", false, false, fmt.Errorf("executor: 读取 Project %s: %w", name, err)
			}
		} else {
			created = true
		}
	}
	if !created {
		merged := mergeProjectConfig(existing.Config, desired)
		if !configEqual(merged, existing.Config) {
			put := api.ProjectPut{Config: merged, Description: existing.Description}
			if err := e.client.UpdateProject(ctx, name, put, etag); err != nil {
				return "", false, false, fmt.Errorf("executor: 更新 Project %s: %w", name, err)
			}
			updated = true
		}
	}

	// 重读核验（创建/更新后实际配置必须满足全部 managed 键值）。
	final, _, err := e.client.GetProject(ctx, name)
	if err != nil {
		return "", false, false, fmt.Errorf("executor: 核验 Project %s: %w", name, err)
	}
	for k, v := range desired {
		if final.Config[k] != v {
			return "", false, false, fmt.Errorf("executor: Project %s 配置核验失败: %s=%q（期望 %q）", name, k, final.Config[k], v)
		}
	}
	for _, k := range optionalProjectKeys {
		if _, want := desired[k]; !want {
			if _, present := final.Config[k]; present {
				return "", false, false, fmt.Errorf("executor: Project %s 可选键未清除: %s", name, k)
			}
		}
	}
	return name, created, updated, nil
}

// mergeProjectConfig 以实际配置为底应用 managed 键值；未提供的可选键
// 移除（回到默认）。managed 键之外的既有键保留不动。
func mergeProjectConfig(actual, desired map[string]string) map[string]string {
	merged := make(map[string]string, len(actual)+len(desired))
	for k, v := range actual {
		merged[k] = v
	}
	for _, k := range optionalProjectKeys {
		delete(merged, k)
	}
	for k, v := range desired {
		merged[k] = v
	}
	return merged
}

func configEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// validateProjectAccessList 校验允许清单条目（受管网络/存储池名）：
// 非空且不含逗号/空白/控制字符（清单以逗号拼接为配置值，防列表注入）。
func validateProjectAccessList(field string, names []string) error {
	for _, n := range names {
		if n == "" || strings.ContainsAny(n, ", \t\r\n\x00") {
			return fmt.Errorf("%w: %s 清单条目非法: %q", ErrCondition, field, n)
		}
	}
	return nil
}

// ProvisionProject 开通受管 Project（设计 §5.1，Execute project_provision
// 分支）：复用 EnsureProject 幂等创建/核验（固定隔离配置 + 可选键，
// fail-closed 重读核验）。不走实例/卷锁序（无实例目标；同 Project 并发
// 开通由 Controller project:<id>:provision 资源锁串行化，EnsureProject
// 自身亦处理并发创建冲突）。执行记录幂等辨别沿用框架：终态重放既有结果；
// 未终态允许续做复核（同步操作无 Incus 操作 ID，EnsureProject 幂等）。
func (e *Executor) ProvisionProject(ctx context.Context, jobID string, p ProjectProvisionParams) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if !validUUID(p.InternalID) {
		return failedOutcome(fmt.Errorf("%w: internal_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if p.LimitsContainers < 0 {
		return failedOutcome(fmt.Errorf("%w: limits_containers 不得为负", ErrCondition), false)
	}
	if err := validateProjectAccessList("allowed_networks", p.AllowedNetworks); err != nil {
		return failedOutcome(err, false)
	}
	if err := validateProjectAccessList("allowed_storage_pools", p.AllowedStoragePools); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	rec, err := e.newRecord(jobID, KindProjectProvision, 0, p)
	if err != nil {
		return failedOutcome(err, false)
	}
	// 获准池存在性核验（节点本地已登记池，与卷创建同口径；空清单=不限制）。
	for _, name := range p.AllowedStoragePools {
		if _, err := e.client.Pool(ctx, name); err != nil {
			if IsNotFound(err) {
				return e.finish(rec, StatusFailed, nil, fmt.Sprintf("%s: 存储池不存在: %s", ErrCondition, name), false)
			}
			if uncertainErr(ctx, err) {
				return e.finish(rec, StatusRunning, nil, "核验存储池结果不明（保留待对账）: "+err.Error(), true)
			}
			return e.finish(rec, StatusFailed, nil, "核验存储池失败: "+err.Error(), false)
		}
	}
	e.recordStep(rec, "pools", true, "")

	name, created, updated, err := e.EnsureProject(ctx, EnsureProjectOptions{
		InternalID:          p.InternalID,
		LimitsContainers:    p.LimitsContainers,
		AllowedNetworks:     p.AllowedNetworks,
		AllowedStoragePools: p.AllowedStoragePools,
	})
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "开通 Project 结果不明（保留待对账）: "+err.Error(), true)
		}
		// EnsureProject 幂等，明确失败前可能已提交创建/更新（核验失败等）；
		// 保守上报 submitted=true（按已提交处置，不误判从未执行）。
		return e.finish(rec, StatusFailed, nil, "开通 Project 失败: "+err.Error(), true)
	}
	e.recordStep(rec, "ensure", true, "")
	return e.finish(rec, StatusSucceeded, map[string]any{
		"project_name": name, "created": created, "updated": updated,
	}, "", true)
}
