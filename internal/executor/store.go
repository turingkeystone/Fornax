package executor

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	_ "modernc.org/sqlite" // 纯 Go SQLite 驱动（无 CGO），注册名 "sqlite"
)

// 本地 SQLite 持久化（设计 §4.2：Executor 记录任务、执行意图和 Incus
// 操作结果；§4.3：节点重启后先读取持久化记录再核验实际结果）。驱动
// modernc.org/sqlite v1.62.0（沿用 F10 锁定）：WAL + busy_timeout(5s) +
// synchronous=NORMAL + foreign_keys，SetMaxOpenConns(1) 单写者串行化。

// 执行记录状态（编号与 F08 ReceiptStatus 一致；5=unknown 为操作记录已被
// Incus 清除、结果不可核验，保留待对账核验，不擅自重提交）。
const (
	StatusRunning   = 1
	StatusSucceeded = 2
	StatusFailed    = 3
	StatusCancelled = 4
	StatusUnknown   = 5
)

// ExecutionRecord 为任务执行记录（任务意图 + Incus 操作 ID + 结果）。
type ExecutionRecord struct {
	JobID             string
	Kind              string
	ParamsFingerprint string
	Intent            []byte // 执行意图 JSON
	OperationID       string // Incus 操作 UUID（提交后写入）
	Status            int
	Result            []byte
	Error             string
	Submitted         bool
	ConfigVersion     int64
	StartedAt         time.Time
	FinishedAt        time.Time
	Steps             []byte // 逐步执行记录 JSON（F12：step/ok/detail/at）
}

// ExecutionStep 为一步执行记录（每个执行步骤的核验点落库，F12 规格 §4）。
type ExecutionStep struct {
	Step   string    `json:"step"`
	OK     bool      `json:"ok"`
	Detail string    `json:"detail,omitempty"`
	At     time.Time `json:"at"`
}

// Terminal 判定记录是否结果明确（succeeded/failed/cancelled）。
func (r *ExecutionRecord) Terminal() bool {
	return r.Status == StatusSucceeded || r.Status == StatusFailed || r.Status == StatusCancelled
}

// TakeoverRecord 为接管记录（真实设备/网络/根盘/Home 位置，设计 §4.2）。
type TakeoverRecord struct {
	Project      string
	Name         string
	InstanceID   string // 显式托管后绑定的平台实例标识
	DevicesJSON  []byte
	NetworksJSON []byte
	RootDiskJSON []byte
	HomeLocation string
	Managed      bool
	RecordedAt   time.Time
	ManagedAt    time.Time
}

// ExpectedConfig 为平台期望快照（漂移比对基准，规格 §6）。
type ExpectedConfig struct {
	Kind          ResourceKind
	Project       string
	Name          string
	Pool          string // 卷所属池（实例为空）
	Snapshot      []byte
	ConfigVersion int64
}

const schema = `
CREATE TABLE IF NOT EXISTS executions (
	job_id             TEXT PRIMARY KEY,
	kind               TEXT    NOT NULL,
	params_fingerprint TEXT    NOT NULL DEFAULT '',
	intent             BLOB,
	operation_id       TEXT    NOT NULL DEFAULT '',
	status             INTEGER NOT NULL,
	result             BLOB,
	error              TEXT    NOT NULL DEFAULT '',
	submitted          INTEGER NOT NULL DEFAULT 0,
	config_version     INTEGER NOT NULL DEFAULT 0,
	started_at         INTEGER,
	finished_at        INTEGER,
	steps              BLOB,
	updated_at         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS takeover_records (
	project       TEXT    NOT NULL,
	name          TEXT    NOT NULL,
	instance_id   TEXT    NOT NULL DEFAULT '',
	devices       BLOB,
	networks      BLOB,
	root_disk     BLOB,
	home_location TEXT    NOT NULL DEFAULT '',
	managed       INTEGER NOT NULL DEFAULT 0,
	recorded_at   INTEGER NOT NULL,
	managed_at    INTEGER,
	updated_at    INTEGER NOT NULL,
	PRIMARY KEY (project, name)
);
CREATE TABLE IF NOT EXISTS expected_configs (
	kind           TEXT    NOT NULL,
	project        TEXT    NOT NULL,
	name           TEXT    NOT NULL,
	pool           TEXT    NOT NULL DEFAULT '',
	snapshot       BLOB    NOT NULL,
	config_version INTEGER NOT NULL DEFAULT 0,
	updated_at     INTEGER NOT NULL,
	PRIMARY KEY (kind, project, name, pool)
);
`

// Store 为 Executor 本地持久化库。并发安全（单连接串行化）。
type Store struct {
	db *sql.DB
}

// openStore 打开（或创建）本地 SQLite 库并初始化表结构。path 父目录须已存在。
func openStore(path string) (*Store, error) {
	dsn := "file:" + url.PathEscape(path) +
		"?_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL&_foreign_keys=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("executor: 打开本地 SQLite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("executor: 连接本地 SQLite: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("executor: 初始化本地表结构: %w", err)
	}
	return &Store{db: db}, nil
}

// Close 关闭本地库。
func (s *Store) Close() error { return s.db.Close() }

// --- 执行记录（任务意图 / Incus 操作 ID / 结果）---

// UpsertExecution 保存（或覆盖）执行记录。
func (s *Store) UpsertExecution(rec *ExecutionRecord) error {
	var startedAt, finishedAt any
	if !rec.StartedAt.IsZero() {
		startedAt = rec.StartedAt.UnixNano()
	}
	if !rec.FinishedAt.IsZero() {
		finishedAt = rec.FinishedAt.UnixNano()
	}
	submitted := 0
	if rec.Submitted {
		submitted = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO executions
		 (job_id, kind, params_fingerprint, intent, operation_id, status, result, error, submitted, config_version, started_at, finished_at, steps, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(job_id) DO UPDATE SET
			kind=excluded.kind, params_fingerprint=excluded.params_fingerprint, intent=excluded.intent,
			operation_id=excluded.operation_id, status=excluded.status, result=excluded.result,
			error=excluded.error, submitted=excluded.submitted, config_version=excluded.config_version,
			started_at=excluded.started_at, finished_at=excluded.finished_at, steps=excluded.steps, updated_at=excluded.updated_at`,
		rec.JobID, rec.Kind, rec.ParamsFingerprint, rec.Intent, rec.OperationID, rec.Status, rec.Result,
		rec.Error, submitted, rec.ConfigVersion, startedAt, finishedAt, rec.Steps, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("executor: 保存执行记录: %w", err)
	}
	return nil
}

const executionColumns = `job_id, kind, params_fingerprint, intent, operation_id, status, result, error, submitted, config_version, started_at, finished_at, steps`

func scanExecution(row interface{ Scan(...any) error }) (*ExecutionRecord, error) {
	var rec ExecutionRecord
	var submitted int
	var startedAt, finishedAt sql.NullInt64
	err := row.Scan(&rec.JobID, &rec.Kind, &rec.ParamsFingerprint, &rec.Intent, &rec.OperationID,
		&rec.Status, &rec.Result, &rec.Error, &submitted, &rec.ConfigVersion, &startedAt, &finishedAt, &rec.Steps)
	if err != nil {
		return nil, err
	}
	rec.Submitted = submitted != 0
	if startedAt.Valid {
		rec.StartedAt = time.Unix(0, startedAt.Int64)
	}
	if finishedAt.Valid {
		rec.FinishedAt = time.Unix(0, finishedAt.Int64)
	}
	return &rec, nil
}

// Execution 读取执行记录；不存在返回 nil（非错误）。
func (s *Store) Execution(jobID string) (*ExecutionRecord, error) {
	row := s.db.QueryRow(`SELECT `+executionColumns+` FROM executions WHERE job_id=?`, jobID)
	rec, err := scanExecution(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("executor: 读取执行记录: %w", err)
	}
	return rec, nil
}

// PendingExecutions 返回未终态记录（重启恢复读取接口，设计 §4.3）。
func (s *Store) PendingExecutions() ([]*ExecutionRecord, error) {
	rows, err := s.db.Query(`SELECT `+executionColumns+` FROM executions WHERE status NOT IN (?, ?, ?)`,
		StatusSucceeded, StatusFailed, StatusCancelled)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取未决执行记录: %w", err)
	}
	defer rows.Close()
	var out []*ExecutionRecord
	for rows.Next() {
		rec, err := scanExecution(rows)
		if err != nil {
			return nil, fmt.Errorf("executor: 扫描执行记录: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("executor: 遍历执行记录: %w", err)
	}
	return out, nil
}

// --- 接管记录 ---

// SaveTakeover 保存（或覆盖）接管记录；managed/instance_id/managed_at
// 保留既有值（重复记录不撤销显式托管）。
func (s *Store) SaveTakeover(rec *TakeoverRecord) error {
	managed := 0
	if rec.Managed {
		managed = 1
	}
	var managedAt any
	if !rec.ManagedAt.IsZero() {
		managedAt = rec.ManagedAt.UnixNano()
	}
	_, err := s.db.Exec(
		`INSERT INTO takeover_records
		 (project, name, instance_id, devices, networks, root_disk, home_location, managed, recorded_at, managed_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(project, name) DO UPDATE SET
			devices=excluded.devices, networks=excluded.networks, root_disk=excluded.root_disk,
			home_location=excluded.home_location, recorded_at=excluded.recorded_at, updated_at=excluded.updated_at`,
		rec.Project, rec.Name, rec.InstanceID, rec.DevicesJSON, rec.NetworksJSON, rec.RootDiskJSON,
		rec.HomeLocation, managed, rec.RecordedAt.UnixNano(), managedAt, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("executor: 保存接管记录: %w", err)
	}
	return nil
}

// Takeover 读取接管记录；不存在返回 nil（非错误）。
func (s *Store) Takeover(project, name string) (*TakeoverRecord, error) {
	row := s.db.QueryRow(
		`SELECT project, name, instance_id, devices, networks, root_disk, home_location, managed, recorded_at, managed_at
		 FROM takeover_records WHERE project=? AND name=?`, project, name)
	var rec TakeoverRecord
	var managed int
	var recordedAt int64
	var managedAt sql.NullInt64
	err := row.Scan(&rec.Project, &rec.Name, &rec.InstanceID, &rec.DevicesJSON, &rec.NetworksJSON,
		&rec.RootDiskJSON, &rec.HomeLocation, &managed, &recordedAt, &managedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("executor: 读取接管记录: %w", err)
	}
	rec.Managed = managed != 0
	rec.RecordedAt = time.Unix(0, recordedAt)
	if managedAt.Valid {
		rec.ManagedAt = time.Unix(0, managedAt.Int64)
	}
	return &rec, nil
}

// SetManaged 显式托管：绑定平台实例标识并置 managed（须已有接管记录）。
func (s *Store) SetManaged(project, name, instanceID string, at time.Time) error {
	return setManagedExec(s.db, project, name, instanceID, at)
}

// sqlExecer 为 *sql.DB 与 *sql.Tx 的公共执行接口（事务复用同一 SQL）。
type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func setManagedExec(e sqlExecer, project, name, instanceID string, at time.Time) error {
	res, err := e.Exec(
		`UPDATE takeover_records SET instance_id=?, managed=1, managed_at=?, updated_at=? WHERE project=? AND name=?`,
		instanceID, at.UnixNano(), time.Now().UnixNano(), project, name)
	if err != nil {
		return fmt.Errorf("executor: 显式托管: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("executor: 显式托管: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("executor: 接管记录不存在（先记录后托管）: %s/%s", project, name)
	}
	return nil
}

// MarkManagedWithExpected 在同一事务内登记期望基线并置托管（复查 M8：
// 两写原子，任一失败整体回滚，不留孤儿期望基线致未托管目标持续误漂移）。
func (s *Store) MarkManagedWithExpected(exp ExpectedConfig, instanceID string, at time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("executor: 托管事务: %w", err)
	}
	defer tx.Rollback()
	if err := saveExpectedExec(tx, exp); err != nil {
		return err
	}
	if err := setManagedExec(tx, exp.Project, exp.Name, instanceID, at); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("executor: 托管事务提交: %w", err)
	}
	return nil
}

// --- 平台期望快照（漂移比对基准）---

// SaveExpected 登记平台期望快照（F12/F13 执行成功后推进；接管托管登记基线）。
func (s *Store) SaveExpected(exp ExpectedConfig) error {
	return saveExpectedExec(s.db, exp)
}

func saveExpectedExec(e sqlExecer, exp ExpectedConfig) error {
	_, err := e.Exec(
		`INSERT INTO expected_configs (kind, project, name, pool, snapshot, config_version, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(kind, project, name, pool) DO UPDATE SET
			snapshot=excluded.snapshot, config_version=excluded.config_version, updated_at=excluded.updated_at`,
		string(exp.Kind), exp.Project, exp.Name, exp.Pool, exp.Snapshot, exp.ConfigVersion, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("executor: 保存期望快照: %w", err)
	}
	return nil
}

// DeleteExpected 删除目标期望快照（F12 清理成功后目标已删除，不再判漂移）。
func (s *Store) DeleteExpected(kind ResourceKind, project, name, pool string) error {
	_, err := s.db.Exec(`DELETE FROM expected_configs WHERE kind=? AND project=? AND name=? AND pool=?`,
		string(kind), project, name, pool)
	if err != nil {
		return fmt.Errorf("executor: 删除期望快照: %w", err)
	}
	return nil
}

// AllExpected 返回全部期望快照（对账漂移比对用）。
func (s *Store) AllExpected() ([]ExpectedConfig, error) {
	rows, err := s.db.Query(`SELECT kind, project, name, pool, snapshot, config_version FROM expected_configs`)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取期望快照: %w", err)
	}
	defer rows.Close()
	var out []ExpectedConfig
	for rows.Next() {
		var exp ExpectedConfig
		var kind string
		if err := rows.Scan(&kind, &exp.Project, &exp.Name, &exp.Pool, &exp.Snapshot, &exp.ConfigVersion); err != nil {
			return nil, fmt.Errorf("executor: 扫描期望快照: %w", err)
		}
		exp.Kind = ResourceKind(kind)
		out = append(out, exp)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("executor: 遍历期望快照: %w", err)
	}
	return out, nil
}

// --- 记录保留清理（复查 M3：长运行节点磁盘无界增长治理）---

// recordRetention 为记录保留期（内部常量，沿用 F10-fix M11 先例的保守
// 默认，保留期裁定前待编排确认）：超期终态执行记录清理（须长于 Agent
// 重分发窗口，终态任务不会重新分发，Controller 侧任务身份去重兜底）；
// 非终态记录不清理（幂等辨别与再核验依赖）。未托管接管记录仅在其目标
// 已不在库存（外部删除）且超期时清理；托管记录保留（托管/漂移语义）。
const recordRetention = 30 * 24 * time.Hour

// cleanupExecutions 清理超过保留期的终态执行记录，返回清理行数。
func (s *Store) cleanupExecutions(now time.Time) (int64, error) {
	res, err := s.db.Exec(
		`DELETE FROM executions
		 WHERE status IN (?, ?, ?) AND finished_at IS NOT NULL AND finished_at < ?`,
		StatusSucceeded, StatusFailed, StatusCancelled, now.Add(-recordRetention).UnixNano())
	if err != nil {
		return 0, fmt.Errorf("executor: 清理超期执行记录: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("executor: 读取执行记录清理结果: %w", err)
	}
	return n, nil
}

// cleanupTakeoverRecords 清理超期且目标已不在库存的未托管接管记录，
// 返回清理行数。present 为新鲜库存的实例键集（project/name）。
func (s *Store) cleanupTakeoverRecords(present map[string]bool, now time.Time) (int64, error) {
	rows, err := s.db.Query(
		`SELECT project, name FROM takeover_records WHERE managed=0 AND recorded_at < ?`,
		now.Add(-recordRetention).UnixNano())
	if err != nil {
		return 0, fmt.Errorf("executor: 读取超期接管记录: %w", err)
	}
	type key struct{ project, name string }
	var absent []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.project, &k.name); err != nil {
			rows.Close()
			return 0, fmt.Errorf("executor: 扫描接管记录: %w", err)
		}
		if !present[k.project+"/"+k.name] {
			absent = append(absent, k)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("executor: 遍历接管记录: %w", err)
	}
	rows.Close() // 单连接库：先关闭查询再执行删除
	var n int64
	for _, k := range absent {
		res, err := s.db.Exec(
			`DELETE FROM takeover_records WHERE project=? AND name=? AND managed=0`, k.project, k.name)
		if err != nil {
			return n, fmt.Errorf("executor: 清理超期接管记录: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return n, fmt.Errorf("executor: 读取接管记录清理结果: %w", err)
		}
		n += affected
	}
	return n, nil
}
