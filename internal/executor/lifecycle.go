package executor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// 实例生命周期执行（设计 §7，任务 F12；规格 docs/specs/F12-instance-lifecycle.md）：
// 创建与就绪（§7.2）、失败清理（§7.3）、重建（§7.4）、启停/重启。
// 持锁 + 新鲜实际状态核验 + 逐步执行记录 + 幂等辨别（executions[job_id]）；
// 提交后明确失败由原创建 Job 自动清理，结果不明保留记录待对账。

// F12 追加元数据键（F11 §3 规范之上；写入逻辑本功能）。
const (
	MetaImageFingerprint = "user.fornax.image_fingerprint" // 原镜像指纹（原样重建）
	MetaInitState        = "user.fornax.init_state"        // ready/pending（重建后启动补做初始化）
	MetaAccount          = "user.fornax.account"           // <用户名>:<UID>:<GID>（平台下发留档）
	MetaNodeSSHPubkey    = "user.fornax.node_ssh_pubkey"   // 本节点 SSH Client 公钥行（留档）
)

// 初始化状态取值。
const (
	InitReady   = "ready"
	InitPending = "pending"
)

// F17 受管网络 NIC 默认（设计 §8.1；规格 docs/specs/F17-network.md）：
// 创建实例即附带同桥受管 NIC，启用端口隔离与 IPv4/MAC 防伪。网桥名经
// Config.NetworkBridge 注入（缺省 incusbr0，与 deploy/node/network preseed
// 一致）；安全键写入实例 NIC 设备（官方 devices-nic_bridged 键名）。
const (
	DefaultNetworkBridge = "incusbr0" // 受管网桥缺省名
	nicDeviceName        = "eth0"     // 实例受管 NIC 设备名
)

// networkBridge 返回受管网桥名（零值配置回退缺省，便于测试与旧部署）。
func (e *Executor) networkBridge() string {
	if e.cfg.NetworkBridge != "" {
		return e.cfg.NetworkBridge
	}
	return DefaultNetworkBridge
}

// 任务种类（与 F05 jobs.kind 一致）。
const (
	KindInstanceCreate  = "instance_create"
	KindInstanceDelete  = "instance_delete"
	KindInstancePower   = "instance_power"
	KindInstanceRebuild = "instance_rebuild"
)

// VolumeRef 为独立卷引用（Incus 节点本地标识 + 平台卷 UUID）。
type VolumeRef struct {
	Pool     string `json:"pool"`
	Name     string `json:"name"`
	VolumeID string `json:"volume_id,omitempty"`
}

func (v *VolumeRef) lockID(project string) string { return v.Pool + "/" + project + "/" + v.Name }

// AccountMapping 为平台下发的 Linux 账户映射（Executor 复核，不自行分配）。
type AccountMapping struct {
	Username string `json:"username"`
	UID      int64  `json:"uid"`
	GID      int64  `json:"gid"`
}

// CreateInstanceParams 为创建执行参数（节点执行参数 schema，规格 §11）。
type CreateInstanceParams struct {
	InstanceID        string         `json:"instance_id"`
	Project           string         `json:"project"`
	Name              string         `json:"name"`
	ImageFingerprint  string         `json:"image_fingerprint"`
	IdmapSize         int64          `json:"idmap_size,omitempty"`
	CPULimit          int64          `json:"cpu_limit,omitempty"`
	MemoryLimitBytes  int64          `json:"memory_limit_bytes,omitempty"`
	RootDiskPool      string         `json:"root_disk_pool"`
	RootDiskSizeBytes int64          `json:"root_disk_size_bytes"`
	Volume            *VolumeRef     `json:"volume,omitempty"`
	Account           AccountMapping `json:"account"`
	NodeSSHPublicKey  string         `json:"node_ssh_public_key"`
}

// CleanupParams 为清理/删除执行参数（creation_job_id 限定清理范围）。
type CleanupParams struct {
	InstanceID    string     `json:"instance_id"`
	Project       string     `json:"project"`
	Name          string     `json:"name"`
	CreationJobID string     `json:"creation_job_id"`
	Volume        *VolumeRef `json:"volume,omitempty"`
}

// RebuildParams 为重建执行参数（原镜像指纹，平台期望配置记录）。
type RebuildParams struct {
	InstanceID       string     `json:"instance_id"`
	Project          string     `json:"project"`
	Name             string     `json:"name"`
	ImageFingerprint string     `json:"image_fingerprint"`
	Volume           *VolumeRef `json:"volume,omitempty"`
}

// PowerParams 为启停/重启执行参数。
type PowerParams struct {
	InstanceID string     `json:"instance_id"`
	Project    string     `json:"project"`
	Name       string     `json:"name"`
	Action     string     `json:"action"`
	Volume     *VolumeRef `json:"volume,omitempty"`
}

// Outcome 为一次执行的结果（回执来源；Status 编号与 F08 ReceiptStatus 一致）。
type Outcome struct {
	Status    int
	Result    []byte
	Error     string
	Submitted bool
}

func failedOutcome(err error, submitted bool) *Outcome {
	return &Outcome{Status: StatusFailed, Error: err.Error(), Submitted: submitted}
}

func outcomeOf(rec *ExecutionRecord) *Outcome {
	return &Outcome{Status: rec.Status, Result: rec.Result, Error: rec.Error, Submitted: rec.Submitted}
}

// --- 参数校验（fail-closed；注入尝试在入参层拒绝）---

// 实例名校验（与 F05 jobs.validName 同款正则，Executor 执行前复核）。
var instanceNameRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$|^[a-zA-Z]$`)

// 用户名校验（shadow-utils 惯例：小写字母/数字/_/-，1–32 字符）。
var usernameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

var fingerprintRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// 系统保留账户名（固定清单；systemd-* 前缀另行拒绝）。
var reservedUsernames = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"games": true, "man": true, "lp": true, "mail": true, "news": true,
	"uucp": true, "proxy": true, "www-data": true, "backup": true, "list": true,
	"irc": true, "gnats": true, "nobody": true, "nogroup": true, "sshd": true,
	"messagebus": true, "_apt": true, "systemd-network": true, "systemd-resolve": true,
	"systemd-timesync": true, "uuidd": true, "dnsmasq": true, "pollinate": true,
}

// 普通账户 UID/GID 范围（避开系统账户与 0；Debian 普通用户上限 60000）。
const (
	minAccountID = 1000
	maxAccountID = 60000
)

// SSH 公钥类型白名单（authorized_keys 格式，拒绝 options 前缀）。
var sshKeyTypeRE = regexp.MustCompile(`^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$`)

func validUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil
}

func validateAccount(a AccountMapping) error {
	if !usernameRE.MatchString(a.Username) {
		return fmt.Errorf("%w: 用户名非法（须匹配 %s）: %q", ErrCondition, usernameRE.String(), a.Username)
	}
	if reservedUsernames[a.Username] || strings.HasPrefix(a.Username, "systemd-") {
		return fmt.Errorf("%w: 系统保留用户名: %q", ErrCondition, a.Username)
	}
	if a.UID < minAccountID || a.UID > maxAccountID || a.GID < minAccountID || a.GID > maxAccountID {
		return fmt.Errorf("%w: UID/GID 须在 %d–%d（普通账户，避开系统账户）: %d/%d",
			ErrCondition, minAccountID, maxAccountID, a.UID, a.GID)
	}
	return nil
}

func validateNodeSSHPublicKey(key string) error {
	if key == "" || strings.ContainsAny(key, "\r\n\x00") {
		return fmt.Errorf("%w: 节点 SSH 公钥须为单行", ErrCondition)
	}
	fields := strings.Fields(key)
	if len(fields) < 2 || len(fields) > 3 {
		return fmt.Errorf("%w: 节点 SSH 公钥格式非法（<类型> <base64> [注释]）", ErrCondition)
	}
	if !sshKeyTypeRE.MatchString(fields[0]) {
		return fmt.Errorf("%w: 节点 SSH 公钥类型不在白名单（拒绝 options 前缀）: %q", ErrCondition, fields[0])
	}
	if _, err := base64.StdEncoding.DecodeString(fields[1]); err != nil {
		return fmt.Errorf("%w: 节点 SSH 公钥 base64 非法", ErrCondition)
	}
	return nil
}

func validateVolumeRef(v *VolumeRef) error {
	if v == nil {
		return nil
	}
	if v.Pool == "" || v.Name == "" || !instanceNameRE.MatchString(v.Name) {
		return fmt.Errorf("%w: 卷引用非法（pool/name 必填，name 须合法）", ErrCondition)
	}
	if v.VolumeID != "" && !validUUID(v.VolumeID) {
		return fmt.Errorf("%w: 卷标识非法 UUID", ErrCondition)
	}
	return nil
}

func validateCreateParams(p CreateInstanceParams, configVersion int64) error {
	if !validUUID(p.InstanceID) {
		return fmt.Errorf("%w: instance_id 须为合法非 Nil UUID", ErrCondition)
	}
	if p.Project == "" || !instanceNameRE.MatchString(p.Name) {
		return fmt.Errorf("%w: project 必填、实例名非法", ErrCondition)
	}
	if !fingerprintRE.MatchString(p.ImageFingerprint) {
		return fmt.Errorf("%w: 镜像指纹须为 64 位 hex", ErrCondition)
	}
	if p.RootDiskPool == "" || p.RootDiskSizeBytes <= 0 {
		return fmt.Errorf("%w: 根盘池必填、容量须为正", ErrCondition)
	}
	if p.IdmapSize < 0 || p.CPULimit < 0 || p.MemoryLimitBytes < 0 {
		return fmt.Errorf("%w: idmap_size/cpu_limit/memory_limit_bytes 不得为负", ErrCondition)
	}
	if configVersion < 0 {
		return fmt.Errorf("%w: config_version 不得为负", ErrCondition)
	}
	if err := validateVolumeRef(p.Volume); err != nil {
		return err
	}
	if err := validateAccount(p.Account); err != nil {
		return err
	}
	return validateNodeSSHPublicKey(p.NodeSSHPublicKey)
}

// --- 执行记录助手 ---

// replayOutcome 幂等辨别：终态记录重放既有结果；未终态回 RUNNING 不重新
// 提交（设计 §2.4，删除/重建/重启结果未明尤其禁止重新提交）。
// 读库错误 fail-closed（复查 M7）：不得视同无记录继续执行（库故障窗口内
// 重复执行破坏性操作），返回 RUNNING 错误回执拒绝本次执行。
// 创建种类未终态记录允许续做（复查 M4，规格 §4 步骤 4）：存在性复核 +
// 任务归属核验保证幂等（已存在仅续做初始化，不存在才创建），续做分支
// 在库记录存在时可达。同步卷种类（创建/删除/调整）未终态记录同样允许
// 续做核验（F13 复查 M2）：同步操作无 Incus 操作 ID，恢复/重分发一律
// 短路将永久滞留 RUNNING；各执行路径持锁后以新鲜实际状态辨别已完成
// 操作——创建存在性 + 任务归属复核；删除先核验 404 幂等成功，卷仍存在
// 且归属相符、未引用才提交（结果已核验，非结果未明重提交）；调整为
// 绝对值写入幂等。其余种类（实例删除/重建/启停 stop 等）未终态一律
// RUNNING 不重新提交。
func (e *Executor) replayOutcome(jobID string) *Outcome {
	rec, err := e.store.Execution(jobID)
	if err != nil {
		return &Outcome{Status: StatusRunning, Error: "执行记录读取失败（fail-closed 拒绝执行）: " + err.Error()}
	}
	if rec == nil {
		return nil
	}
	if rec.Terminal() {
		return outcomeOf(rec)
	}
	switch rec.Kind {
	case KindInstanceCreate, KindVolumeCreate, KindVolumeDelete, KindVolumeResize, KindProjectProvision:
		return nil
	}
	return &Outcome{Status: StatusRunning, Error: rec.Error, Submitted: rec.Submitted}
}

// newRecord 登记执行记录；落库失败 fail-closed 拒绝执行（复查 M7：无记录
// 执行将丢失幂等辨别依据，破坏性操作不得在无记录时提交）。
func (e *Executor) newRecord(jobID, kind string, configVersion int64, intent any) (*ExecutionRecord, error) {
	intentJSON, _ := json.Marshal(intent)
	rec := &ExecutionRecord{
		JobID: jobID, Kind: kind, Intent: intentJSON,
		Status: StatusRunning, ConfigVersion: configVersion, StartedAt: time.Now(),
	}
	if err := e.store.UpsertExecution(rec); err != nil {
		return nil, fmt.Errorf("executor: 执行记录登记失败（fail-closed 拒绝执行）: %w", err)
	}
	return rec, nil
}

// recordStep 逐步落执行记录（每个步骤的核验点，规格 §4）。落库失败记
// 日志（复查 M7：步骤丢失削弱审计依据，不得静默）。
func (e *Executor) recordStep(rec *ExecutionRecord, step string, ok bool, detail string) {
	var steps []ExecutionStep
	_ = json.Unmarshal(rec.Steps, &steps)
	steps = append(steps, ExecutionStep{Step: step, OK: ok, Detail: detail, At: time.Now()})
	rec.Steps, _ = json.Marshal(steps)
	if err := e.store.UpsertExecution(rec); err != nil {
		slog.Warn("executor: 执行步骤落库失败", "job_id", rec.JobID, "step", step, "error", err)
	}
}

func (e *Executor) finish(rec *ExecutionRecord, status int, result any, errMsg string, submitted bool) *Outcome {
	rec.Status = status
	rec.Error = errMsg
	rec.Submitted = submitted
	rec.FinishedAt = time.Now()
	if result != nil {
		rec.Result, _ = json.Marshal(result)
	}
	if err := e.store.UpsertExecution(rec); err != nil {
		// 关键终态落库失败须上报（复查 M7）：附入回执错误并记日志；
		// 静默丢失会使重分发可能重新提交已完成的操作。
		slog.Error("executor: 执行记录终态落库失败", "job_id", rec.JobID, "status", status, "error", err)
		if rec.Error != "" {
			rec.Error += "；"
		}
		rec.Error += "执行记录落库失败: " + err.Error()
	}
	if status == StatusSucceeded {
		e.inv.requestReconcile("operation")
	}
	return outcomeOf(rec)
}

// ErrOperationPending 为操作等待超时未达终态（结果不明哨兵）。
var ErrOperationPending = errors.New("executor: 操作等待超时未达终态")

// uncertainErr 判定结果是否不明：ctx 取消/超时、传输错误（url/net）、
// 操作未终态 → 不明（保留记录不清理，待恢复对账，设计 §2.4/§3.4/§7.3）；
// REST 状态错误（api.StatusError）与内部核验/业务错误（哨兵包装）→ 明确。
func uncertainErr(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrOperationPending) {
		return true
	}
	var se api.StatusError
	if errors.As(err, &se) {
		return false
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// waitOp 记录操作 ID 并等待终态；返回 (不确定?, 错误)。
func (e *Executor) waitOp(ctx context.Context, rec *ExecutionRecord, op incus.Operation, step string) (uncertain bool, err error) {
	rec.OperationID = op.Get().ID
	rec.Submitted = true
	if err := e.store.UpsertExecution(rec); err != nil {
		slog.Error("executor: 执行记录操作 ID 落库失败", "job_id", rec.JobID, "operation_id", rec.OperationID, "error", err)
	}
	err = e.client.WaitOperation(ctx, op)
	if err != nil {
		e.recordStep(rec, step, false, err.Error())
		return uncertainErr(ctx, err), err
	}
	e.recordStep(rec, step, true, "")
	return false, nil
}

// --- 创建与就绪（设计 §7.2）---

// CreateInstance 按 §7.2 序列创建并初始化实例；提交后明确失败由本 Job
// 自动清理（§7.3），结果不明保留记录。configVersion 为本次应用的期望版本。
func (e *Executor) CreateInstance(ctx context.Context, jobID string, p CreateInstanceParams, configVersion int64) *Outcome {
	if !validUUID(jobID) {
		return failedOutcome(fmt.Errorf("%w: job_id 须为合法非 Nil UUID", ErrCondition), false)
	}
	if err := validateCreateParams(p, configVersion); err != nil {
		return failedOutcome(err, false)
	}
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}
	refs := []ResourceRef{{Kind: KindInstance, ID: p.Project + "/" + p.Name}}
	if p.Volume != nil {
		refs = append(refs, ResourceRef{Kind: KindVolume, ID: p.Volume.lockID(p.Project)})
	}
	release, err := e.locks.Acquire(ctx, jobID, refs)
	if err != nil {
		return failedOutcome(err, false)
	}
	defer release()
	if out := e.replayOutcome(jobID); out != nil {
		return out
	}

	// 续做复用既有未终态记录（复查 M4/M9：保留步骤与操作 ID）；否则
	// 登记新记录（落库失败 fail-closed 拒绝执行，复查 M7）。
	var rec *ExecutionRecord
	if prev, perr := e.store.Execution(jobID); perr != nil {
		return failedOutcome(fmt.Errorf("executor: 读取执行记录失败（fail-closed 拒绝执行）: %w", perr), false)
	} else if prev != nil && !prev.Terminal() && prev.Kind == KindInstanceCreate {
		rec = prev
	} else {
		var nerr error
		rec, nerr = e.newRecord(jobID, KindInstanceCreate, configVersion, p)
		if nerr != nil {
			return failedOutcome(nerr, false)
		}
	}
	inst, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil && !IsNotFound(err) {
		e.recordStep(rec, "recheck", false, err.Error())
		return e.finish(rec, StatusFailed, nil, "复核实际状态失败: "+err.Error(), false)
	}
	created := false
	if inst != nil {
		// 已存在：仅本创建 Job 元数据确认的对象可续做（崩溃恢复/重放）。
		if err := VerifyJobOwnership(inst.Config, jobID); err != nil {
			e.recordStep(rec, "recheck", false, err.Error())
			return e.finish(rec, StatusFailed, nil, "实例已存在且非本任务创建: "+err.Error(), false)
		}
		if err := VerifyManagedType(inst); err != nil {
			return e.finish(rec, StatusFailed, nil, err.Error(), false)
		}
		e.recordStep(rec, "recheck", true, "实例已由本 Job 创建，续做初始化")
	} else {
		if p.Volume != nil {
			if err := e.verifyVolumeForCreate(ctx, p.Project, p.Name, p.Volume); err != nil {
				e.recordStep(rec, "volume", false, err.Error())
				return e.finish(rec, StatusFailed, nil, err.Error(), false)
			}
			e.recordStep(rec, "volume", true, "")
		}
		op, err := e.client.CreateInstance(ctx, p.Project, createPost(p, jobID, configVersion, e.networkBridge()))
		if err != nil {
			e.recordStep(rec, "create", false, err.Error())
			if uncertainErr(ctx, err) {
				return e.finish(rec, StatusRunning, nil, "创建提交结果不明（保留待对账）: "+err.Error(), true)
			}
			return e.finish(rec, StatusFailed, nil, "创建实例失败: "+err.Error(), false)
		}
		created = true
		if uncertain, err := e.waitOp(ctx, rec, op, "create"); err != nil {
			return e.createFailure(ctx, rec, p, jobID, uncertain, "创建实例操作失败: "+err.Error())
		}
	}

	// 启动（已运行则跳过——续做路径）。
	inst, err = e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.createFailure(ctx, rec, p, jobID, uncertainErr(ctx, err), "创建后读取实例失败: "+err.Error())
	}
	if inst.StatusCode != api.Running {
		op, err := e.client.UpdateInstanceState(ctx, p.Project, p.Name, api.InstanceStatePut{
			Action: "start", Timeout: 30, Force: false,
		})
		if err != nil {
			return e.createFailure(ctx, rec, p, jobID, uncertainErr(ctx, err), "启动提交失败: "+err.Error())
		}
		if uncertain, err := e.waitOp(ctx, rec, op, "start"); err != nil {
			return e.createFailure(ctx, rec, p, jobID, uncertain, "启动操作失败: "+err.Error())
		}
	}
	// 挂载/状态核验（实际挂载 + 独立 UID/GID 映射）。
	if err := e.verifyRunningWithMount(ctx, p.Project, p.Name, p.Volume); err != nil {
		return e.createFailure(ctx, rec, p, jobID, uncertainErr(ctx, err), "启动核验失败: "+err.Error())
	}
	inst, err = e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.createFailure(ctx, rec, p, jobID, uncertainErr(ctx, err), "核验读取实例失败: "+err.Error())
	}
	if inst.Config["security.idmap.isolated"] != "true" {
		return e.createFailure(ctx, rec, p, jobID, false, "独立 UID/GID 映射未生效（security.idmap.isolated != true）")
	}
	e.recordStep(rec, "mount", true, "")

	// 账户/SSH 初始化（§6/§7）。
	hostKeys, err := e.initializeInstance(ctx, p.Project, p.Name, p.Account, p.NodeSSHPublicKey)
	if err != nil {
		if uncertainErr(ctx, err) {
			return e.finish(rec, StatusRunning, nil, "初始化结果不明（保留待对账）: "+err.Error(), true)
		}
		return e.createFailure(ctx, rec, p, jobID, false, "初始化失败: "+err.Error())
	}
	e.recordStep(rec, "init", true, "")

	// 收尾：init_state=ready + 元数据复核 + 期望快照登记。
	if err := e.updateInstanceConfig(ctx, p.Project, p.Name, func(cfg map[string]string) {
		cfg[MetaInitState] = InitReady
	}); err != nil {
		return e.createFailure(ctx, rec, p, jobID, uncertainErr(ctx, err), "登记初始化状态失败: "+err.Error())
	}
	final, err := e.client.Instance(ctx, p.Project, p.Name)
	if err != nil {
		return e.createFailure(ctx, rec, p, jobID, uncertainErr(ctx, err), "收尾读取实例失败: "+err.Error())
	}
	if err := VerifyOwnership(final.Config, p.InstanceID); err != nil {
		return e.createFailure(ctx, rec, p, jobID, false, "收尾归属核验失败: "+err.Error())
	}
	if err := VerifyJobOwnership(final.Config, jobID); err != nil {
		return e.createFailure(ctx, rec, p, jobID, false, "收尾任务归属核验失败: "+err.Error())
	}
	if err := VerifyConfigVersion(final.Config, configVersion); err != nil {
		return e.createFailure(ctx, rec, p, jobID, false, "收尾版本核验失败: "+err.Error())
	}
	if err := e.saveExpected(ctx, p.Project, p.Name); err != nil {
		// 复查 M8：本地存储失败不在 §5 明确失败枚举内，已完整初始化的
		// 健康实例不得清理；传输错误/本地库写失败保留 RUNNING 待恢复
		// 核验收敛；REST 状态错误按明确失败处置（§5 枚举）。
		if !uncertainErr(ctx, err) {
			var se api.StatusError
			if errors.As(err, &se) {
				return e.createFailure(ctx, rec, p, jobID, false, err.Error())
			}
		}
		return e.finish(rec, StatusRunning, nil, "期望快照登记未完成（保留待恢复核验）: "+err.Error(), true)
	}
	e.recordStep(rec, "finalize", true, "")
	// F15：上报 LXC SSH 地址（节点内部 IPv4，供 Controller 生成 SSH 期望
	// 配置，设计 §7.2 步骤 4）。读取失败不阻断创建（地址缺失时就绪判定
	// 报 address_missing，下次启动刷新）。
	address := ""
	if st, err := e.client.InstanceState(ctx, p.Project, p.Name); err == nil {
		address = instanceIPv4(st)
	}
	return e.finish(rec, StatusSucceeded, map[string]any{
		"instance_id": p.InstanceID, "project": p.Project, "name": p.Name,
		"status": "Running", "created": created, "config_version": configVersion,
		"account": p.Account, "volume": p.Volume, "host_public_keys": hostKeys,
		"address": address,
	}, "", true)
}

// instanceIPv4 取实例节点内部 IPv4 地址（优先 eth0，其余网卡按键名序；
// 仅 global scope 的 inet 地址，设计 §8.1 节点本地 IPv4 网段）。
func instanceIPv4(st *api.InstanceState) string {
	if st == nil {
		return ""
	}
	names := make([]string, 0, len(st.Network))
	for name := range st.Network {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name != "eth0" {
			continue
		}
		if addr := firstGlobalIPv4(st.Network[name]); addr != "" {
			return addr
		}
	}
	for _, name := range names {
		if addr := firstGlobalIPv4(st.Network[name]); addr != "" {
			return addr
		}
	}
	return ""
}

func firstGlobalIPv4(nic api.InstanceStateNetwork) string {
	for _, a := range nic.Addresses {
		if a.Family == "inet" && a.Scope == "global" {
			return a.Address
		}
	}
	return ""
}

// createFailure 创建提交后的失败处置：结果不明保留记录不清理；明确失败
// 由原创建 Job 自动清理（§7.3 判定树，持同一锁）。
func (e *Executor) createFailure(ctx context.Context, rec *ExecutionRecord, p CreateInstanceParams, jobID string, uncertain bool, msg string) *Outcome {
	if uncertain {
		return e.finish(rec, StatusRunning, nil, msg+"（结果不明，保留待对账）", true)
	}
	e.recordStep(rec, "failed", false, msg)
	timeout := e.cfg.OperationTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	cleaned, volumeRetained, cleanupErr := e.cleanupCreated(cleanupCtx, rec, p.Project, p.Name, jobID, p.InstanceID, p.Volume)
	result := map[string]any{
		"instance_id": p.InstanceID, "project": p.Project, "name": p.Name,
		"cleaned": cleaned, "volume_retained": volumeRetained,
	}
	if cleanupErr != nil {
		return e.finish(rec, StatusFailed, result, msg+"；自动清理未完成: "+cleanupErr.Error(), true)
	}
	return e.finish(rec, StatusFailed, result, msg, true)
}

// createPost 构造创建请求：非特权容器 + 独立 UID/GID 映射 + 元数据 +
// 根盘/非依赖 /home 卷设备（设计 §5.1/§6.3/§7.2）+ 受管 NIC（F17，设计
// §8.1：同桥受管 NIC，端口隔离 + IPv4/MAC 防伪，安全键写入实例 NIC）。
func createPost(p CreateInstanceParams, jobID string, configVersion int64, bridge string) api.InstancesPost {
	cfg := map[string]string{
		MetaInstanceID:       p.InstanceID,
		MetaJobID:            jobID,
		MetaConfigVersion:    strconv.FormatInt(configVersion, 10),
		MetaImageFingerprint: p.ImageFingerprint,
		MetaInitState:        InitPending,
		MetaAccount:          fmt.Sprintf("%s:%d:%d", p.Account.Username, p.Account.UID, p.Account.GID),
		MetaNodeSSHPubkey:    p.NodeSSHPublicKey,
		// 独立 UID/GID 映射（Project restricted.containers.privilege=isolated
		// 强制非特权 + isolated，F11 §2）。
		"security.idmap.isolated": "true",
	}
	if p.IdmapSize > 0 {
		cfg["security.idmap.size"] = strconv.FormatInt(p.IdmapSize, 10)
	}
	if p.CPULimit > 0 {
		cfg["limits.cpu"] = strconv.FormatInt(p.CPULimit, 10)
	}
	if p.MemoryLimitBytes > 0 {
		cfg["limits.memory"] = strconv.FormatInt(p.MemoryLimitBytes, 10)
	}
	devices := map[string]map[string]string{
		"root": {"type": "disk", "pool": p.RootDiskPool, "path": "/", "size": strconv.FormatInt(p.RootDiskSizeBytes, 10)},
	}
	if p.Volume != nil {
		// 非依赖挂载：disk 设备 pool+source 引用独立 custom 卷，实例删除
		// 不删卷（官方 howto/storage_volumes.md，规格 §4）。
		devices["home"] = map[string]string{"type": "disk", "pool": p.Volume.Pool, "source": p.Volume.Name, "path": "/home"}
	}
	// 受管 NIC（F17，设计 §8.1）：network= 指向受管网桥（Project
	// restricted.devices.nic=managed 要求，F11 §2）；端口隔离阻断同桥
	// 受管 NIC 互访，IPv4/MAC 防伪（ipv4_filtering 官方语义同时启用
	// mac_filtering，仍显式写入三键；键名经 devices-nic_bridged 核对）。
	devices[nicDeviceName] = map[string]string{
		"type":                    "nic",
		"network":                 bridge,
		"security.port_isolation": "true",
		"security.ipv4_filtering": "true",
		"security.mac_filtering":  "true",
	}
	return api.InstancesPost{
		InstancePut: api.InstancePut{
			Config: cfg, Devices: devices, Profiles: []string{"default"},
			Description: "server-control managed instance",
		},
		Name:   p.Name,
		Source: api.InstanceSource{Type: "image", Fingerprint: p.ImageFingerprint},
		Type:   api.InstanceTypeContainer,
		Start:  false,
	}
}

// verifyVolumeForCreate 卷核验：存在、filesystem、同 Project、未关联其他
// 实例（设计 §6.3；UsedBy 为空或仅本实例——续做路径）。
func (e *Executor) verifyVolumeForCreate(ctx context.Context, project, name string, v *VolumeRef) error {
	vol, err := e.client.Volume(ctx, v.Pool, project, v.Name)
	if err != nil {
		if IsNotFound(err) {
			return fmt.Errorf("%w: 所选卷不存在: %s/%s", ErrCondition, v.Pool, v.Name)
		}
		return fmt.Errorf("executor: 读取所选卷: %w", err)
	}
	if vol.ContentType != "filesystem" {
		return fmt.Errorf("%w: 所选卷须为 filesystem 内容类型（实际 %q）", ErrCondition, vol.ContentType)
	}
	if vol.Project != project {
		return fmt.Errorf("%w: 卷归属 Project 不符（实际 %q）", ErrOwnershipMismatch, vol.Project)
	}
	// UsedBy 精确比对（复查 M10）：官方 URL 格式 /1.0/instances/<name>
	// ?project=<project>（default project 省略参数，cmd/incusd/
	// storage_volumes_utils.go:125、shared/api/url.go:54-62）。前缀匹配
	// 会放行前缀同名（app-2）与跨 Project 同名实例，削弱一卷一实例守卫
	//（设计 §6.3）；须解析路径段与 project 查询参数精确比对。
	selfPath := "/1.0/instances/" + name
	for _, u := range vol.UsedBy {
		parsed, err := url.Parse(u)
		if err != nil {
			return fmt.Errorf("%w: 所选卷 UsedBy URL 非法: %s", ErrCondition, u)
		}
		proj := parsed.Query().Get("project")
		if proj == "" {
			proj = api.ProjectDefaultName
		}
		if parsed.Path != selfPath || proj != project {
			return fmt.Errorf("%w: 所选卷已关联其他对象: %s", ErrCondition, u)
		}
	}
	return nil
}

// verifyRunningWithMount 运行状态 + 原卷实际挂载核验（设计 §7.2/§7.4）。
func (e *Executor) verifyRunningWithMount(ctx context.Context, project, name string, v *VolumeRef) error {
	inst, err := e.client.Instance(ctx, project, name)
	if err != nil {
		return err
	}
	if err := VerifyRunning(inst); err != nil {
		return err
	}
	if v != nil {
		d := inst.Devices["home"]
		if d["type"] != "disk" || d["pool"] != v.Pool || d["source"] != v.Name || d["path"] != "/home" {
			return fmt.Errorf("%w: /home 设备与卷引用不符: %v", ErrCondition, d)
		}
		st, err := e.client.InstanceState(ctx, project, name)
		if err != nil {
			return err
		}
		if _, ok := st.Disk["home"]; !ok {
			return fmt.Errorf("%w: /home 实际挂载缺失（state.disk 无 home 设备）", ErrCondition)
		}
	}
	return nil
}

// updateInstanceConfig 读-改-写实例配置（持锁串行；设备/其余字段保留）。
func (e *Executor) updateInstanceConfig(ctx context.Context, project, name string, mutate func(map[string]string)) error {
	inst, err := e.client.Instance(ctx, project, name)
	if err != nil {
		return err
	}
	cfg := make(map[string]string, len(inst.Config)+2)
	for k, v := range inst.Config {
		cfg[k] = v
	}
	mutate(cfg)
	op, err := e.client.UpdateInstance(ctx, project, name, api.InstancePut{
		Config: cfg, Devices: inst.Devices, Profiles: inst.Profiles,
		Description: inst.Description, Ephemeral: inst.Ephemeral, Architecture: inst.Architecture,
	})
	if err != nil {
		return err
	}
	return e.client.WaitOperation(ctx, op)
}

// saveExpectedFailure 期望快照登记失败处置（复查 M8，重建/启动调用点）：
// 传输错误/本地库写失败保留 RUNNING（操作已成功不得虚报失败，恢复核验
// 收敛）；REST 状态错误记 FAILED（明确失败，不清理）。
func (e *Executor) saveExpectedFailure(ctx context.Context, rec *ExecutionRecord, err error) *Outcome {
	var se api.StatusError
	if !uncertainErr(ctx, err) && errors.As(err, &se) {
		return e.finish(rec, StatusFailed, nil, err.Error(), rec.Submitted)
	}
	return e.finish(rec, StatusRunning, nil, "期望快照登记未完成（保留待恢复核验）: "+err.Error(), rec.Submitted)
}

// saveExpected 以新鲜实际配置登记/推进期望快照（F11 §6 漂移覆盖）。
func (e *Executor) saveExpected(ctx context.Context, project, name string) error {
	inst, err := e.client.Instance(ctx, project, name)
	if err != nil {
		return fmt.Errorf("executor: 登记期望快照读取实例: %w", err)
	}
	_, _, cv := metadataOf(inst.Config)
	return e.store.SaveExpected(ExpectedConfig{
		Kind: KindInstance, Project: project, Name: name,
		Snapshot: instanceSnapshot(inst.Config, inst.Devices), ConfigVersion: cv,
	})
}
