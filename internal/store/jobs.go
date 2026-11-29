package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// JobStatus 为异步任务状态枚举（设计 §2.4，任务 F02 交付物 2）。
type JobStatus string

const (
	JobQueued              JobStatus = "queued"
	JobClaimed             JobStatus = "claimed"
	JobDispatched          JobStatus = "dispatched"
	JobRunning             JobStatus = "running"
	JobSucceeded           JobStatus = "succeeded"
	JobFailed              JobStatus = "failed"
	JobCancelled           JobStatus = "cancelled"
	JobPendingVerification JobStatus = "pending_verification"
)

// Terminal 报告状态是否为最终态（资源锁应已释放）。
func (s JobStatus) Terminal() bool {
	return s == JobSucceeded || s == JobFailed || s == JobCancelled
}

// Job 对应 jobs 表一行。期望变更（DesiredChanges）与任务同事务写入。
type Job struct {
	ID             uuid.UUID
	Kind           string
	NodeID         *uuid.UUID
	TargetKind     string
	TargetID       *uuid.UUID
	ActorID        *uuid.UUID
	Params         json.RawMessage
	DesiredChanges json.RawMessage
	Status         JobStatus
	IdempotencyKey *string
	ClaimedBy      *string
	LeaseExpiresAt *time.Time
	Attempts       int
	Result         json.RawMessage
	Error          *string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	StartedAt      *time.Time
	FinishedAt     *time.Time
}

// EnqueueJobParams 为受理任务的输入。
type EnqueueJobParams struct {
	Kind           string
	NodeID         *uuid.UUID
	TargetKind     string
	TargetID       *uuid.UUID
	ActorID        *uuid.UUID
	Params         json.RawMessage
	DesiredChanges json.RawMessage
	// ResourceKeys 为资源冲突键（instance:<id>、volume:<id>、gpu:<id>、node:<id>:ssh 等）。
	ResourceKeys []string
	// IdempotencyKey 为调用方幂等键；空串表示不参与幂等去重。
	IdempotencyKey string
}

const jobColumns = `id, kind, node_id, target_kind, target_id, actor_id,
	params, desired_changes, status, idempotency_key, claimed_by, lease_expires_at,
	attempts, result, error, created_at, updated_at, started_at, finished_at`

func scanJob(row pgx.Row) (*Job, error) {
	var j Job
	var nodeID, targetID, actorID *uuid.UUID
	var idemKey, claimedBy, errText *string
	var lease, started, finished *time.Time
	err := row.Scan(&j.ID, &j.Kind, &nodeID, &j.TargetKind, &targetID, &actorID,
		&j.Params, &j.DesiredChanges, &j.Status, &idemKey, &claimedBy, &lease,
		&j.Attempts, &j.Result, &errText, &j.CreatedAt, &j.UpdatedAt, &started, &finished)
	if err != nil {
		return nil, err
	}
	j.NodeID, j.TargetID, j.ActorID = nodeID, targetID, actorID
	j.IdempotencyKey, j.ClaimedBy, j.Error = idemKey, claimedBy, errText
	j.LeaseExpiresAt, j.StartedAt, j.FinishedAt = lease, started, finished
	return &j, nil
}

func rawJSONOrEmpty(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}

// EnqueueJob 在单个事务内写入任务、期望变更与资源锁（设计 §2.4）。
// 资源冲突时返回 ErrResourceConflict（不阻塞等待），事务回滚不留锁。
// 幂等键重复时返回原任务且 replayed=true。
func (s *Store) EnqueueJob(ctx context.Context, p EnqueueJobParams) (job *Job, replayed bool, err error) {
	return s.EnqueueJobWithApply(ctx, p, nil)
}

// EnqueueJobWithApply 在 EnqueueJob 的同一事务内追加业务期望变更写入（F05 受理层）：
// apply 在任务与资源锁写入之后、提交之前执行，可写入实例/卷期望配置等资源变更；
// apply 返回错误时整体回滚（不留任务/期望变更/锁）。幂等重放时不执行 apply。
func (s *Store) EnqueueJobWithApply(ctx context.Context, p EnqueueJobParams, apply func(ctx context.Context, tx pgx.Tx, job *Job) error) (job *Job, replayed bool, err error) {
	if p.Kind == "" {
		return nil, false, fmt.Errorf("store: 任务 kind 不能为空")
	}
	keys := normalizeResourceKeys(p.ResourceKeys)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("store: 开启受理事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if p.IdempotencyKey != "" {
		existing, err := scanJob(tx.QueryRow(ctx,
			`SELECT `+jobColumns+` FROM jobs WHERE idempotency_key = $1`, p.IdempotencyKey))
		if err == nil {
			return existing, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, false, fmt.Errorf("store: 查询幂等键: %w", err)
		}
	}

	var idemKey *string
	if p.IdempotencyKey != "" {
		idemKey = &p.IdempotencyKey
	}
	job, err = scanJob(tx.QueryRow(ctx, `
		INSERT INTO jobs (kind, node_id, target_kind, target_id, actor_id,
			params, desired_changes, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING `+jobColumns,
		p.Kind, p.NodeID, p.TargetKind, p.TargetID, p.ActorID,
		rawJSONOrEmpty(p.Params), rawJSONOrEmpty(p.DesiredChanges), idemKey))
	if err != nil {
		// 并发幂等重放：唯一约束冲突时返回原任务。
		if isUniqueViolation(err, "uq_jobs_idempotency") && p.IdempotencyKey != "" {
			existing, qerr := scanJob(s.pool.QueryRow(ctx,
				`SELECT `+jobColumns+` FROM jobs WHERE idempotency_key = $1`, p.IdempotencyKey))
			if qerr != nil {
				return nil, false, fmt.Errorf("store: 幂等冲突后查询原任务: %w", qerr)
			}
			return existing, true, nil
		}
		return nil, false, fmt.Errorf("store: 写入任务: %w", err)
	}

	// 按字典序逐键写入，保证并发受理多键时的加锁顺序一致。
	for _, key := range keys {
		_, err := tx.Exec(ctx,
			`INSERT INTO job_resource_locks (resource_key, job_id) VALUES ($1, $2)`, key, job.ID)
		if err != nil {
			if isUniqueViolation(err, "uq_job_resource_locks_pending") {
				return nil, false, &conflictError{keys: []string{key}}
			}
			return nil, false, fmt.Errorf("store: 写入资源锁 %q: %w", key, err)
		}
	}

	if apply != nil {
		if err := apply(ctx, tx, job); err != nil {
			return nil, false, fmt.Errorf("store: 受理期望变更: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, false, fmt.Errorf("store: 提交受理事务: %w", err)
	}
	return job, false, nil
}

func normalizeResourceKeys(keys []string) []string {
	out := slices.Clone(keys)
	slices.Sort(out)
	return slices.Compact(out)
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" &&
		(constraint == "" || pgErr.ConstraintName == constraint)
}

// isForeignKeyViolation 判定指定外键约束的违例（23503），用于把“目标记录不存在”
// 映射为统一哨兵 ErrNotFound。
func isForeignKeyViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503" &&
		(constraint == "" || pgErr.ConstraintName == constraint)
}

// GetJob 按稳定任务标识读取任务。
func (s *Store) GetJob(ctx context.Context, id uuid.UUID) (*Job, error) {
	j, err := scanJob(s.pool.QueryRow(ctx, `SELECT `+jobColumns+` FROM jobs WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询任务: %w", err)
	}
	return j, nil
}

// JobByIdempotencyKey 按作用域化幂等键读取原任务（受理入口重放前置查找用，
// F05 规格 §5：同键重放返回原任务，不重新执行受理校验）；不存在返回 ErrNotFound。
func (s *Store) JobByIdempotencyKey(ctx context.Context, key string) (*Job, error) {
	j, err := scanJob(s.pool.QueryRow(ctx, `SELECT `+jobColumns+` FROM jobs WHERE idempotency_key = $1`, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询幂等键: %w", err)
	}
	return j, nil
}

// ClaimJobs 用短事务 SELECT ... FOR UPDATE SKIP LOCKED 领取至多 limit 个 queued 任务，
// 置为 claimed 并记录 worker 标识与租约到期时间（设计 §2.4）。并发领取不重复。
func (s *Store) ClaimJobs(ctx context.Context, workerID string, limit int, lease time.Duration) ([]*Job, error) {
	if workerID == "" {
		return nil, fmt.Errorf("store: worker 标识不能为空")
	}
	if limit <= 0 {
		return nil, fmt.Errorf("store: 领取数量必须为正")
	}
	if lease <= 0 {
		return nil, fmt.Errorf("store: 租约时长必须为正")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启领取事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT id FROM jobs WHERE status = 'queued'
		ORDER BY created_at, id
		LIMIT $1
		FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: 选取待领取任务: %w", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: 扫描任务标识: %w", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历待领取任务: %w", err)
	}
	if len(ids) == 0 {
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("store: 提交领取事务: %w", err)
		}
		return nil, nil
	}

	claimedRows, err := tx.Query(ctx, `
		UPDATE jobs SET
			status = 'claimed',
			claimed_by = $1,
			lease_expires_at = now() + make_interval(secs => $2),
			attempts = attempts + 1,
			updated_at = now()
		WHERE id = ANY($3)
		RETURNING `+jobColumns, workerID, lease.Seconds(), ids)
	if err != nil {
		return nil, fmt.Errorf("store: 置为已领取: %w", err)
	}
	var jobs []*Job
	for claimedRows.Next() {
		j, err := scanJob(claimedRows)
		if err != nil {
			claimedRows.Close()
			return nil, fmt.Errorf("store: 扫描已领取任务: %w", err)
		}
		jobs = append(jobs, j)
	}
	claimedRows.Close()
	if err := claimedRows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历已领取任务: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交领取事务: %w", err)
	}
	return jobs, nil
}

// MarkJobDispatched 将 claimed 任务置为 dispatched（worker 已分发至节点）。
func (s *Store) MarkJobDispatched(ctx context.Context, jobID uuid.UUID, workerID string) error {
	return s.workerTransition(ctx, jobID, workerID, JobClaimed, JobDispatched,
		`status = 'dispatched', updated_at = now()`)
}

// MarkJobRunning 将 dispatched 任务置为 running（节点已开始执行）。
func (s *Store) MarkJobRunning(ctx context.Context, jobID uuid.UUID, workerID string) error {
	return s.workerTransition(ctx, jobID, workerID, JobDispatched, JobRunning,
		`status = 'running', started_at = COALESCE(started_at, now()), updated_at = now()`)
}

func (s *Store) workerTransition(ctx context.Context, jobID uuid.UUID, workerID string, from, to JobStatus, set string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE jobs SET `+set+` WHERE id = $1 AND status = $2 AND claimed_by = $3`,
		jobID, string(from), workerID)
	if err != nil {
		return fmt.Errorf("store: 推进任务状态: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return s.diagnoseTransition(ctx, jobID, &workerID, []JobStatus{from})
	}
	return nil
}

// FinishJob 将任务置为最终态（succeeded/failed）并在同一事务内释放资源锁。
// 仅限当前持有者（claimed_by = workerID）操作；租约回收后旧 worker 的迟到
// 调用被拒绝（ErrWorkerMismatch），不得终结新持有者的任务。
func (s *Store) FinishJob(ctx context.Context, jobID uuid.UUID, workerID string, status JobStatus, result json.RawMessage, errText string) error {
	if status != JobSucceeded && status != JobFailed {
		return fmt.Errorf("store: FinishJob 仅接受 succeeded/failed，得到 %q", status)
	}
	return s.finalize(ctx, jobID, &workerID, status, result, errText,
		[]JobStatus{JobClaimed, JobDispatched, JobRunning}, nil, nil)
}

// MarkJobPendingVerification 将结果不明的任务置为待核对，保留资源锁（设计 §2.4/§3.4）。
// 仅限当前持有者（claimed_by = workerID）操作；租约回收后旧 worker 的迟到
// 调用被拒绝（ErrWorkerMismatch），不得翻转为新持有者持有的任务。
func (s *Store) MarkJobPendingVerification(ctx context.Context, jobID uuid.UUID, workerID string, reason string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs SET status = 'pending_verification', error = $2, updated_at = now()
		WHERE id = $1 AND status IN ('claimed', 'dispatched', 'running') AND claimed_by = $3`,
		jobID, reason, workerID)
	if err != nil {
		return fmt.Errorf("store: 置为待核对: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return s.diagnoseTransition(ctx, jobID, &workerID,
			[]JobStatus{JobClaimed, JobDispatched, JobRunning})
	}
	return nil
}

// ResolvePendingVerification 在核对明确后把待核对任务置为最终态并释放资源锁。
func (s *Store) ResolvePendingVerification(ctx context.Context, jobID uuid.UUID, status JobStatus, result json.RawMessage, errText string) error {
	return s.ResolvePendingVerificationWithApply(ctx, jobID, status, result, errText, nil)
}

// ResolvePendingVerificationWithApply 在 ResolvePendingVerification 的同一事务内
// 追加资源状态写入（F05：核对明确后按最终态推进生命周期/解除关联等）。
// cancelled 分支（核实底层从未执行）在事务内复核回执存在性（F09 复查 M1）：
// 核对读取与处置事务之间落库的回执推翻「从未执行」结论，拒绝取消（保留待核对，
// 回执路径处置，规格 §4.1「任务已有任何回执 → 保留」）。
func (s *Store) ResolvePendingVerificationWithApply(ctx context.Context, jobID uuid.UUID, status JobStatus, result json.RawMessage, errText string, apply func(ctx context.Context, tx pgx.Tx) error) error {
	if status != JobSucceeded && status != JobFailed && status != JobCancelled {
		return fmt.Errorf("store: 核对结果仅接受 succeeded/failed/cancelled，得到 %q", status)
	}
	var guard func(context.Context, pgx.Tx) error
	if status == JobCancelled {
		// 事务内回执存在性守卫（F09 复查 M1）：已有任何回执时「从未执行」
		// 结论失效，拒绝取消（保留待核对，回执路径处置）。
		guard = func(ctx context.Context, tx pgx.Tx) error {
			var hasReceipt bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS(SELECT 1 FROM job_receipts WHERE job_id = $1)`, jobID).Scan(&hasReceipt); err != nil {
				return fmt.Errorf("store: 查询执行记录: %w", err)
			}
			if hasReceipt {
				return fmt.Errorf("%w: 已有执行回执，核对取消证据失效", ErrInvalidTransition)
			}
			return nil
		}
	}
	return s.finalize(ctx, jobID, nil, status, result, errText, []JobStatus{JobPendingVerification}, apply, guard)
}

// finalize 条件 UPDATE 置最终态并释放锁。workerID 非 nil 时追加 claimed_by
// 所有权守卫（FinishJob 用；核对明确 ResolvePendingVerification 为服务层处置，不校验）。
// guard 非 nil 时在事务内、条件 UPDATE 前执行（返回错误整体回滚）。
func (s *Store) finalize(ctx context.Context, jobID uuid.UUID, workerID *string, status JobStatus, result json.RawMessage, errText string, from []JobStatus, apply func(ctx context.Context, tx pgx.Tx) error, guard func(context.Context, pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启结果事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if guard != nil {
		if err := guard(ctx, tx); err != nil {
			return err
		}
	}

	var errPtr *string
	if errText != "" {
		errPtr = &errText
	}
	var resultArg json.RawMessage
	if len(result) > 0 {
		resultArg = result
	}
	fromStrings := make([]string, len(from))
	for i, st := range from {
		fromStrings[i] = string(st)
	}
	query := `
		UPDATE jobs SET
			status = $2, result = $3, error = $4,
			finished_at = now(), updated_at = now(), lease_expires_at = NULL
		WHERE id = $1 AND status = ANY($5)`
	args := []any{jobID, string(status), resultArg, errPtr, fromStrings}
	if workerID != nil {
		query += ` AND claimed_by = $6`
		args = append(args, *workerID)
	}
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("store: 写入任务结果: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return s.diagnoseTransition(ctx, jobID, workerID, from)
	}
	if apply != nil {
		if err := apply(ctx, tx); err != nil {
			return fmt.Errorf("store: 结果资源变更: %w", err)
		}
	}
	if err := releaseLocksTx(ctx, tx, jobID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交结果事务: %w", err)
	}
	return nil
}

func releaseLocksTx(ctx context.Context, tx pgx.Tx, jobID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		UPDATE job_resource_locks SET released_at = now()
		WHERE job_id = $1 AND released_at IS NULL`, jobID)
	if err != nil {
		return fmt.Errorf("store: 释放资源锁: %w", err)
	}
	return nil
}

// diagnoseTransition 在条件更新未命中时区分不存在、worker 不匹配与非法状态转换。
func (s *Store) diagnoseTransition(ctx context.Context, jobID uuid.UUID, workerID *string, from []JobStatus) error {
	var status JobStatus
	var claimedBy *string
	err := s.pool.QueryRow(ctx, `SELECT status, claimed_by FROM jobs WHERE id = $1`, jobID).
		Scan(&status, &claimedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: 诊断任务状态: %w", err)
	}
	if workerID != nil && (claimedBy == nil || *claimedBy != *workerID) {
		return ErrWorkerMismatch
	}
	if !slices.Contains(from, status) {
		return fmt.Errorf("%w: 当前 %s", ErrInvalidTransition, status)
	}
	return fmt.Errorf("%w: 并发更新", ErrInvalidTransition)
}

// Receipt 对应 job_receipts 表一行（设计 §3.3/§3.4）。
type Receipt struct {
	ID                   uuid.UUID
	JobID                uuid.UUID
	NodeID               uuid.UUID
	ConnectionGeneration int64
	Payload              json.RawMessage
	ReceivedAt           time.Time
	PersistedAt          time.Time
}

// ReceiptParams 为节点回执的登记输入。
type ReceiptParams struct {
	JobID                uuid.UUID
	NodeID               uuid.UUID
	ConnectionGeneration int64
	Payload              json.RawMessage
	ReceivedAt           time.Time
}

// ConfirmReceiptParams 为回执确认输入：登记回执并把任务置为最终态、释放资源锁。
type ConfirmReceiptParams struct {
	ReceiptParams
	// FinalStatus 仅接受 succeeded/failed。
	FinalStatus JobStatus
	Result      json.RawMessage
	Error       string
}

// RecordReceipt 仅持久化节点回执（不改变任务状态、不释放锁），
// 供进度回执与待核对期间保留证据使用。
func (s *Store) RecordReceipt(ctx context.Context, p ReceiptParams) (*Receipt, error) {
	return insertReceipt(ctx, s.pool, p)
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func insertReceipt(ctx context.Context, ex execer, p ReceiptParams) (*Receipt, error) {
	var r Receipt
	err := ex.QueryRow(ctx, `
		INSERT INTO job_receipts (job_id, node_id, connection_generation, payload, received_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, job_id, node_id, connection_generation, payload, received_at, persisted_at`,
		p.JobID, p.NodeID, p.ConnectionGeneration, rawJSONOrEmpty(p.Payload), p.ReceivedAt).
		Scan(&r.ID, &r.JobID, &r.NodeID, &r.ConnectionGeneration, &r.Payload, &r.ReceivedAt, &r.PersistedAt)
	if err != nil {
		return nil, fmt.Errorf("store: 写入回执: %w", err)
	}
	return &r, nil
}

// ConfirmReceipt 在单个事务内持久化回执确认（persisted_at）、把任务置为最终态
// 并释放对应资源锁（设计 §2.4/§3.4：节点保留回执至 Controller 已持久化确认）。
func (s *Store) ConfirmReceipt(ctx context.Context, p ConfirmReceiptParams) (*Receipt, error) {
	return s.ConfirmReceiptWithApply(ctx, p, nil)
}

// ConfirmReceiptWithApply 在 ConfirmReceipt 的同一事务内追加资源状态写入（F05）：
// apply 在任务置最终态之后、释放资源锁之前执行（如生命周期推进、卷关联解除、
// GPU 分配登记/释放），保证资源变更与锁释放在同一事务内可见。
func (s *Store) ConfirmReceiptWithApply(ctx context.Context, p ConfirmReceiptParams, apply func(ctx context.Context, tx pgx.Tx) error) (*Receipt, error) {
	if p.FinalStatus != JobSucceeded && p.FinalStatus != JobFailed {
		return nil, fmt.Errorf("store: 回执确认仅接受 succeeded/failed，得到 %q", p.FinalStatus)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启回执确认事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	receipt, err := insertReceipt(ctx, tx, p.ReceiptParams)
	if err != nil {
		// 任务不存在时回执插入先触发 job_id 外键违例，映射为统一哨兵，
		// 与 GetJob/CancelOrVerifyJob 的 ErrNotFound 契约一致。
		if isForeignKeyViolation(err, "job_receipts_job_id_fkey") {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var errPtr *string
	if p.Error != "" {
		errPtr = &p.Error
	}
	var resultArg json.RawMessage
	if len(p.Result) > 0 {
		resultArg = p.Result
	}
	tag, err := tx.Exec(ctx, `
		UPDATE jobs SET
			status = $2, result = $3, error = $4,
			finished_at = now(), updated_at = now(), lease_expires_at = NULL
		WHERE id = $1 AND status IN ('dispatched', 'running', 'pending_verification')`,
		p.JobID, string(p.FinalStatus), resultArg, errPtr)
	if err != nil {
		return nil, fmt.Errorf("store: 回执确认更新任务: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, s.diagnoseTransition(ctx, p.JobID, nil,
			[]JobStatus{JobDispatched, JobRunning, JobPendingVerification})
	}
	if apply != nil {
		if err := apply(ctx, tx); err != nil {
			return nil, fmt.Errorf("store: 确认资源变更: %w", err)
		}
	}
	if err := releaseLocksTx(ctx, tx, p.JobID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交回执确认事务: %w", err)
	}
	return receipt, nil
}

// CancelOrVerifyJob 按实际确认的提交情况处置未完成任务（设计 §3.4）：
// submitted=false（未确认提交给底层）→ cancelled 并释放资源锁；
// submitted=true（已提交但结果不明）→ pending_verification 并保留资源锁。
// 返回处置后的状态。
func (s *Store) CancelOrVerifyJob(ctx context.Context, jobID uuid.UUID, submitted bool, reason string) (JobStatus, error) {
	return s.CancelOrVerifyJobWithApply(ctx, jobID, submitted, reason, nil)
}

// CancelOrVerifyJobWithApply 在 CancelOrVerifyJob 的取消分支同一事务内追加资源写入
// （F05：如撤销未提交创建任务的实例登记并恢复卷关联）。apply 仅在 cancelled 分支
// 执行；pending_verification 分支不变更资源（冲突控制保留到结果明确）。
// submitted 为调用方快照，行锁内按最新状态与回执存在性复核（只升不降：
// 最新记录表明已提交时按已提交处置，设计 §3.4「按实际确认的提交情况」）。
func (s *Store) CancelOrVerifyJobWithApply(ctx context.Context, jobID uuid.UUID, submitted bool, reason string, apply func(ctx context.Context, tx pgx.Tx) error) (JobStatus, error) {
	return s.cancelOrVerifyJob(ctx, jobID, submitted, reason, apply, nil)
}

// CancelOrVerifyJobOffline 离线处置专用取消/转核对（F09 复查 M2）：在行锁
// 事务内联结 nodes 复核连接代次仍匹配，节点已重连（代次推进）时返回
// ErrNodeReconnected（整体回滚，调用方停止本代次离线处置），旧离线事件不得
// 取消重连后新代次受理的任务。代次守卫即足以排除新代次任务：重连必然代次
// 递增，新受理只可能发生在 NodeConnected 提交之后；不附加 offline 条件，
// 避免 heartbeat_timeout 事件先于断连落库的竞态漏处置（兜底巡检覆盖）。
func (s *Store) CancelOrVerifyJobOffline(ctx context.Context, jobID, nodeID uuid.UUID, generation int64, submitted bool, reason string, apply func(ctx context.Context, tx pgx.Tx) error) (JobStatus, error) {
	return s.cancelOrVerifyJob(ctx, jobID, submitted, reason, apply, func(ctx context.Context, tx pgx.Tx) error {
		var gen int64
		err := tx.QueryRow(ctx, `SELECT connection_generation FROM nodes WHERE id = $1`, nodeID).Scan(&gen)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNodeReconnected
		}
		if err != nil {
			return fmt.Errorf("store: 离线代次守卫: %w", err)
		}
		if gen != generation {
			return ErrNodeReconnected
		}
		return nil
	})
}

// cancelOrVerifyJob 取消/转核对核心：行锁内复核提交情况；guard 非 nil 时在
// 状态核验后、处置前执行（返回错误整体回滚，供离线代次守卫等事务内条件使用）。
func (s *Store) cancelOrVerifyJob(ctx context.Context, jobID uuid.UUID, submitted bool, reason string, apply func(ctx context.Context, tx pgx.Tx) error, guard func(context.Context, pgx.Tx) error) (JobStatus, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("store: 开启取消事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var status JobStatus
	err = tx.QueryRow(ctx, `SELECT status FROM jobs WHERE id = $1 FOR UPDATE`, jobID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: 锁定任务: %w", err)
	}
	switch status {
	case JobQueued, JobClaimed, JobDispatched, JobRunning:
	default:
		return "", fmt.Errorf("%w: 当前 %s", ErrInvalidTransition, status)
	}
	if guard != nil {
		if err := guard(ctx, tx); err != nil {
			return "", err
		}
	}

	// 提交情况在行锁内按最新记录重新判定（F05 复查 R5）：调用方传入的
	// submitted 为事务外快照，可能与行锁内最新状态不一致——最新状态为
	// dispatched/running（Controller 已确认分发）或已有回执（实际执行记录）
	// 时一律视为已提交，不得按未提交取消（fail-open 孤儿）。
	if status == JobDispatched || status == JobRunning {
		submitted = true
	}
	if !submitted {
		var hasReceipt bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM job_receipts WHERE job_id = $1)`, jobID).Scan(&hasReceipt); err != nil {
			return "", fmt.Errorf("store: 查询执行记录: %w", err)
		}
		if hasReceipt {
			submitted = true
		}
	}

	if submitted {
		_, err := tx.Exec(ctx, `
			UPDATE jobs SET status = 'pending_verification', error = $2, updated_at = now()
			WHERE id = $1`, jobID, reason)
		if err != nil {
			return "", fmt.Errorf("store: 置为待核对: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return "", fmt.Errorf("store: 提交取消事务: %w", err)
		}
		return JobPendingVerification, nil
	}
	return cancelLockedJobTx(ctx, tx, jobID, reason, apply)
}

// CancelVerifiedJobWithApply 按已核实的「底层从未执行」证据取消未决任务
// （F09 对账核验：节点权威 synced 报告无此任务记录且无执行回执）。
// 与 CancelOrVerifyJobWithApply 的快照复核不同，本函数不重新判定提交情况——
// 核实证据由调用方（对账编排）负责，即使状态已 dispatched 也按核实结论取消；
// 行锁内校验状态仍为未决，并复核回执存在性（F09 复查 M1）：核对读取与取消
// 事务之间落库的回执推翻「从未执行」结论，命中则转待核对保留锁（回执路径
// 处置，规格 §4.1「任务已有任何回执 → 保留」）。apply 仅取消分支同事务执行
// （撤销未提交登记）并释放锁。
func (s *Store) CancelVerifiedJobWithApply(ctx context.Context, jobID uuid.UUID, reason string, apply func(context.Context, pgx.Tx) error) (JobStatus, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("store: 开启取消事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var status JobStatus
	err = tx.QueryRow(ctx, `SELECT status FROM jobs WHERE id = $1 FOR UPDATE`, jobID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: 锁定任务: %w", err)
	}
	switch status {
	case JobQueued, JobClaimed, JobDispatched, JobRunning:
	default:
		return "", fmt.Errorf("%w: 当前 %s", ErrInvalidTransition, status)
	}
	var hasReceipt bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM job_receipts WHERE job_id = $1)`, jobID).Scan(&hasReceipt); err != nil {
		return "", fmt.Errorf("store: 查询执行记录: %w", err)
	}
	if hasReceipt {
		_, err := tx.Exec(ctx, `
			UPDATE jobs SET status = 'pending_verification', error = $2, updated_at = now()
			WHERE id = $1`, jobID, reason)
		if err != nil {
			return "", fmt.Errorf("store: 置为待核对: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return "", fmt.Errorf("store: 提交取消事务: %w", err)
		}
		return JobPendingVerification, nil
	}
	return cancelLockedJobTx(ctx, tx, jobID, reason, apply)
}

// cancelLockedJobTx 在已锁定任务行的事务内执行取消：置 cancelled、执行资源
// 撤销回调、释放资源锁并提交（取消分支共用）。
func cancelLockedJobTx(ctx context.Context, tx pgx.Tx, jobID uuid.UUID, reason string, apply func(context.Context, pgx.Tx) error) (JobStatus, error) {
	_, err := tx.Exec(ctx, `
		UPDATE jobs SET status = 'cancelled', error = $2,
			finished_at = now(), updated_at = now(), lease_expires_at = NULL
		WHERE id = $1`, jobID, reason)
	if err != nil {
		return "", fmt.Errorf("store: 取消任务: %w", err)
	}
	if apply != nil {
		if err := apply(ctx, tx); err != nil {
			return "", fmt.Errorf("store: 取消资源变更: %w", err)
		}
	}
	if err := releaseLocksTx(ctx, tx, jobID); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("store: 提交取消事务: %w", err)
	}
	return JobCancelled, nil
}

// PendingLockHolder 返回资源键当前未决持有任务；无持有者时返回 ErrNotFound。
func (s *Store) PendingLockHolder(ctx context.Context, resourceKey string) (uuid.UUID, error) {
	var jobID uuid.UUID
	err := s.pool.QueryRow(ctx, `
		SELECT job_id FROM job_resource_locks
		WHERE resource_key = $1 AND released_at IS NULL`, resourceKey).Scan(&jobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("store: 查询资源锁持有者: %w", err)
	}
	return jobID, nil
}

// JobLock 描述任务持有的一条资源锁。
type JobLock struct {
	ResourceKey string
	AcquiredAt  time.Time
	ReleasedAt  *time.Time
}

// ListJobLocks 返回任务的全部资源锁（含已释放），按资源键排序。
func (s *Store) ListJobLocks(ctx context.Context, jobID uuid.UUID) ([]JobLock, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT resource_key, acquired_at, released_at FROM job_resource_locks
		WHERE job_id = $1 ORDER BY resource_key`, jobID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询任务资源锁: %w", err)
	}
	defer rows.Close()
	var locks []JobLock
	for rows.Next() {
		var l JobLock
		if err := rows.Scan(&l.ResourceKey, &l.AcquiredAt, &l.ReleasedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描资源锁: %w", err)
		}
		locks = append(locks, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历资源锁: %w", err)
	}
	return locks, nil
}
