package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供管理操作审计（F18，设计 §10.1）的写入与查询存储层。
// audit_events 由 F02 迁移 00006 建立，不改既有迁移。审计记录操作者、节点、
// 目标资源、动作、授权结果与任务结果；注册/续期/恢复等节点侧运维事件操作者为空、
// 授权结果为 not_applicable（凭据核验而非用户授权）。日志/审计只含标识与结果，
// 绝不写入凭据（设计 §10.1，编程约束 MUST-6）。

// 审计授权结果取值（audit_events.authorization_result CHECK 约束）。
const (
	AuditAuthAllowed       = "allowed"
	AuditAuthDenied        = "denied"
	AuditAuthNotApplicable = "not_applicable"
)

// 审计动作清单（F18，覆盖既有管理路径，设计 §10.1）。节点侧自动运维事件
// （注册/续期/恢复）操作者为空、授权结果 not_applicable（凭据核验而非用户授权）。
const (
	AuditNodeRegister      = "node_register"         // 管理员登记节点
	AuditNodeEnable        = "node_enable"           // 启用节点
	AuditNodeDisable       = "node_disable"          // 禁用节点
	AuditJWTKeyRotate      = "jwt_key_rotate"        // 轮换节点 JWT Key
	AuditCertRevoke        = "cert_revoke"           // 撤销节点证书
	AuditRecoveryApprove   = "recovery_approve"      // 批准凭据恢复
	AuditNodeEnroll        = "node_enroll"           // 节点注册（节点侧事件）
	AuditNodeRecover       = "node_recover"          // 节点恢复（节点侧事件）
	AuditNodeRenew         = "node_renew"            // 节点证书续期（节点侧事件）
	AuditNodeSSHMaterial   = "node_ssh_material"     // 节点 SSH Client 公钥登记（节点侧事件，F20）
	AuditGrantCreate       = "grant_create"          // 授予权限
	AuditGrantRole         = "grant_role"            // 按角色模板批量授予
	AuditGrantRevoke       = "grant_revoke"          // 撤销授权
	AuditJobAccept         = "job_accept"            // 任务受理
	AuditJobResult         = "job_result"            // 任务最终回执确认（含初始化失败清理）
	AuditJobResolve        = "job_resolve"           // 待核对任务核对明确
	AuditJobCancelOrVerify = "job_cancel_or_verify"  // 未决任务取消/转核对
	AuditNodeOffline       = "node_offline_handling" // 节点离线处置编排
	AuditDriftResolve      = "drift_resolve"         // 配置漂移处置
	AuditBootstrapAdmin    = "bootstrap_admin"       // 首管理员自举授予（F19-fix，部署配置信任根）
	AuditProjectProvision  = "project_provision"     // 管理员显式开通受管 Project（设计 §5.1）
)

// AuditEvent 为一条审计写入输入（audit_events 表）。可空字段以 nil/零值表达：
// ActorID 空表示节点侧自动事件；TargetID 空表示无具体资源目标（如平台动作）。
// Details 只携带标识与结果摘要，不得含凭据/令牌/密钥。
type AuditEvent struct {
	ActorID             *uuid.UUID
	NodeID              *uuid.UUID
	TargetKind          string
	TargetID            *uuid.UUID
	Action              string
	AuthorizationResult string // allowed / denied / not_applicable（空按 not_applicable）
	JobID               *uuid.UUID
	JobResult           string
	Details             json.RawMessage
}

// AuditRecord 为 audit_events 表一行（查询输出）。
type AuditRecord struct {
	ID                  uuid.UUID
	ActorID             *uuid.UUID
	NodeID              *uuid.UUID
	TargetKind          string
	TargetID            *uuid.UUID
	Action              string
	AuthorizationResult *string
	JobID               *uuid.UUID
	JobResult           *string
	Details             json.RawMessage
	CreatedAt           time.Time
}

const auditColumns = `id, actor_id, node_id, target_kind, target_id, action,
	authorization_result, job_id, job_result, details, created_at`

func scanAudit(row pgx.Row) (*AuditRecord, error) {
	var a AuditRecord
	var authResult, jobResult *string
	err := row.Scan(&a.ID, &a.ActorID, &a.NodeID, &a.TargetKind, &a.TargetID, &a.Action,
		&authResult, &a.JobID, &jobResult, &a.Details, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	a.AuthorizationResult, a.JobResult = authResult, jobResult
	return &a, nil
}

// InsertAuditEvent 写入一条审计事件（独立事务）。AuthorizationResult 空值按
// not_applicable 落库；Details 空值按 '{}'。action 必填（调用方保证）。
func (s *Store) InsertAuditEvent(ctx context.Context, ev AuditEvent) error {
	if ev.Action == "" {
		return fmt.Errorf("store: 审计事件 action 不能为空")
	}
	authResult := ev.AuthorizationResult
	if authResult == "" {
		authResult = AuditAuthNotApplicable
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_events (actor_id, node_id, target_kind, target_id, action,
			authorization_result, job_id, job_result, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		ev.ActorID, ev.NodeID, ev.TargetKind, ev.TargetID, ev.Action,
		authResult, ev.JobID, nullableString(ev.JobResult), rawJSONOrEmpty(ev.Details))
	if err != nil {
		return fmt.Errorf("store: 写入审计事件: %w", err)
	}
	return nil
}

func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// AuditFilter 为审计查询过滤条件（管理员，设计 §10.1）。零值字段不参与过滤。
// Since/Until 按 created_at 半开区间 [Since, Until) 过滤。Limit 默认 50，上限 200。
type AuditFilter struct {
	ActorID    *uuid.UUID
	NodeID     *uuid.UUID
	TargetKind string
	TargetID   *uuid.UUID
	Action     string
	Since      *time.Time
	Until      *time.Time
	Limit      int
	Offset     int
}

// ListAuditEvents 按过滤条件列出审计事件（按 created_at DESC, id DESC）。
func (s *Store) ListAuditEvents(ctx context.Context, f AuditFilter) ([]AuditRecord, error) {
	limit, offset := normalizePage(f.Limit, f.Offset)
	var conds []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.ActorID != nil {
		conds = append(conds, "actor_id = "+arg(*f.ActorID))
	}
	if f.NodeID != nil {
		conds = append(conds, "node_id = "+arg(*f.NodeID))
	}
	if f.TargetKind != "" {
		conds = append(conds, "target_kind = "+arg(f.TargetKind))
	}
	if f.TargetID != nil {
		conds = append(conds, "target_id = "+arg(*f.TargetID))
	}
	if f.Action != "" {
		conds = append(conds, "action = "+arg(f.Action))
	}
	if f.Since != nil {
		conds = append(conds, "created_at >= "+arg(*f.Since))
	}
	if f.Until != nil {
		conds = append(conds, "created_at < "+arg(*f.Until))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+auditColumns+` FROM audit_events`+where+`
		ORDER BY created_at DESC, id DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查询审计事件: %w", err)
	}
	defer rows.Close()
	out := make([]AuditRecord, 0)
	for rows.Next() {
		a, err := scanAudit(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描审计事件: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历审计事件: %w", err)
	}
	return out, nil
}

// AuditRecorder 为审计写入钩子契约（中立接口，供 enroll/authz/jobs/nodemgr
// 注入，避免业务包与审计实现包互相导入）。实现方尽力执行（错误自行记录），
// 不得阻塞或失败管理操作本身。nil  recorder 表示关闭审计（兼容既有测试）。
type AuditRecorder interface {
	RecordAudit(ctx context.Context, ev AuditEvent)
}

// RecordAudit 使 Store 自身实现 AuditRecorder（直接写入，错误返回调用方）。
// 业务包经注入的尽力执行包装器（internal/observ.NewRecorder）调用，不直接用本方法。
func (s *Store) RecordAudit(ctx context.Context, ev AuditEvent) {
	_ = s.InsertAuditEvent(ctx, ev)
}
