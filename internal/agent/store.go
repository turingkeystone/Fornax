package agent

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	"google.golang.org/protobuf/proto"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/nodeconn"

	_ "modernc.org/sqlite" // 纯 Go SQLite 驱动（无 CGO），注册名 "sqlite"
)

// 本地 SQLite 持久化（设计 §4.2：Agent 保存节点协调状态、最后有效配置与
// 未确认回执；§2.4：节点本地记录支撑幂等与恢复）。驱动 modernc.org/sqlite
//（纯 Go，版本锁定见 docs/version-baseline.md）。
//
// 用法以官方文档为准：WAL 日志模式 + busy_timeout + 单写者约束。连接池上限
// 设为 1（sql.DB.SetMaxOpenConns(1)），全部读写经单一连接串行化，天然满足
// SQLite 单写者约束并避免 SQLITE_BUSY；WAL 提供崩溃恢复与持久性。
// synchronous=NORMAL 为 WAL 官方推荐值（进程崩溃不丢已提交事务）。

// Store 为 Agent 本地持久化库。实现 nodeconn.ReceiptStore（未确认回执保留至
// Controller 持久化确认，设计 §3.4），并保存任务执行记录（幂等辨别）、
// 最后有效 SSH 配置与节点协调状态。并发安全（单连接串行化）。
type Store struct {
	db *sql.DB
}

// jobRecord 为任务执行记录（job 身份 + 参数指纹 + 结果，幂等辨别，设计 §2.4）。
// Params/DesiredChanges/ConfigVersion 保存原始分发参数（复查 M5：非终态记录
// 再核验经 Execute 幂等重放，Executor 在执行校验层前解析参数，须原始参数）。
type jobRecord struct {
	JobID             string
	Kind              string
	ParamsFingerprint string
	Params            []byte
	DesiredChanges    []byte
	ConfigVersion     int64
	Status            nodev1.ReceiptStatus
	Result            []byte
	Error             string
	Submitted         bool
	Generation        int64
	StartedAt         time.Time
	FinishedAt        time.Time
}

// terminal 判定记录是否已最终态（结果明确）。
func (r *jobRecord) terminal() bool {
	switch r.Status {
	case nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED,
		nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED,
		nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED:
		return true
	default:
		return false
	}
}

// sshConfigState 为最后有效 SSH 配置（设计 §9.2：实际核验通过后登记已应用
// 版本并保存为本节点最后有效授权）。
type sshConfigState struct {
	LastValidVersion  int64
	LastValidSnapshot []byte
	AppliedVersion    int64
}

const schema = `
CREATE TABLE IF NOT EXISTS receipts (
	job_id     TEXT    NOT NULL,
	generation INTEGER NOT NULL,
	payload    BLOB    NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (job_id, generation)
);
CREATE TABLE IF NOT EXISTS job_records (
	job_id             TEXT PRIMARY KEY,
	kind               TEXT    NOT NULL,
	params_fingerprint TEXT    NOT NULL,
	params             BLOB,
	desired_changes    BLOB,
	config_version     INTEGER NOT NULL DEFAULT 0,
	status             INTEGER NOT NULL,
	result             BLOB,
	error              TEXT    NOT NULL DEFAULT '',
	submitted          INTEGER NOT NULL DEFAULT 0,
	generation         INTEGER NOT NULL DEFAULT 0,
	started_at         INTEGER,
	finished_at        INTEGER,
	updated_at         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ssh_config (
	id                  INTEGER PRIMARY KEY CHECK (id = 1),
	last_valid_version  INTEGER NOT NULL DEFAULT 0,
	last_valid_snapshot BLOB,
	applied_version     INTEGER NOT NULL DEFAULT 0,
	updated_at          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS coordination_state (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// openStore 打开（或创建）本地 SQLite 库并初始化表结构。path 为数据库文件
// 路径（父目录须已存在）。WAL + busy_timeout(5s) + synchronous=NORMAL +
// foreign_keys，单连接串行化（单写者约束）。
func openStore(path string) (*Store, error) {
	dsn := "file:" + url.PathEscape(path) +
		"?_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL&_foreign_keys=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("agent: 打开本地 SQLite: %w", err)
	}
	// 单写者约束：全部读写经单一连接串行化（官方文档建议限制连接池）。
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("agent: 连接本地 SQLite: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("agent: 初始化本地表结构: %w", err)
	}
	if err := evolveJobRecords(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// evolveJobRecords 为既有库追加新列（CREATE TABLE IF NOT EXISTS 不改既有表；
// 复查 M5 再核验需原始分发参数）。以 PRAGMA table_info 判定缺列后 ALTER。
func evolveJobRecords(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(job_records)`)
	if err != nil {
		return fmt.Errorf("agent: 读取任务记录表结构: %w", err)
	}
	have := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("agent: 扫描任务记录表结构: %w", err)
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("agent: 遍历任务记录表结构: %w", err)
	}
	rows.Close()
	for _, col := range []struct{ name, ddl string }{
		{"params", `ALTER TABLE job_records ADD COLUMN params BLOB`},
		{"desired_changes", `ALTER TABLE job_records ADD COLUMN desired_changes BLOB`},
		{"config_version", `ALTER TABLE job_records ADD COLUMN config_version INTEGER NOT NULL DEFAULT 0`},
	} {
		if have[col.name] {
			continue
		}
		if _, err := db.Exec(col.ddl); err != nil {
			return fmt.Errorf("agent: 追加任务记录列 %s: %w", col.name, err)
		}
	}
	return nil
}

// Close 关闭本地库。
func (s *Store) Close() error { return s.db.Close() }

// --- nodeconn.ReceiptStore：未确认回执（保留至 ReceiptAck，设计 §3.4）---

// Add 保存（或覆盖）一条未确认回执。同一 job_id+代次保留最新一条
// （与 nodeconn 内存实现同口径，确认按 job_id+代次粒度）。
func (s *Store) Add(r *nodev1.TaskReceipt) error {
	payload, err := proto.Marshal(r)
	if err != nil {
		return fmt.Errorf("agent: 序列化回执: %w", err)
	}
	_, err = s.db.Exec(
		`INSERT INTO receipts (job_id, generation, payload, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(job_id, generation) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at`,
		r.GetJobId(), r.GetGeneration(), payload, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("agent: 保存回执: %w", err)
	}
	return nil
}

// Remove 移除已确认（或被拒绝可丢弃）的回执。
func (s *Store) Remove(jobID string, generation int64) error {
	if _, err := s.db.Exec(`DELETE FROM receipts WHERE job_id=? AND generation=?`, jobID, generation); err != nil {
		return fmt.Errorf("agent: 移除回执: %w", err)
	}
	return nil
}

// Pending 返回全部未确认回执（重连 Hello 摘要与重发用）。
func (s *Store) Pending() ([]*nodev1.TaskReceipt, error) {
	rows, err := s.db.Query(`SELECT payload FROM receipts`)
	if err != nil {
		return nil, fmt.Errorf("agent: 读取未确认回执: %w", err)
	}
	defer rows.Close()
	var out []*nodev1.TaskReceipt
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, fmt.Errorf("agent: 扫描回执: %w", err)
		}
		r := &nodev1.TaskReceipt{}
		if err := proto.Unmarshal(payload, r); err != nil {
			return nil, fmt.Errorf("agent: 反序列化回执: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("agent: 遍历回执: %w", err)
	}
	return out, nil
}

// 编译期断言：Store 实现 nodeconn.ReceiptStore。
var _ nodeconn.ReceiptStore = (*Store)(nil)

// --- 任务执行记录（幂等辨别，设计 §2.4）---

// jobRecord 读取任务执行记录；不存在返回 nil（非错误）。
func (s *Store) jobRecord(jobID string) (*jobRecord, error) {
	row := s.db.QueryRow(
		`SELECT job_id, kind, params_fingerprint, params, desired_changes, config_version,
			status, result, error, submitted, generation, started_at, finished_at
		 FROM job_records WHERE job_id=?`, jobID)
	var rec jobRecord
	var status int64
	var submitted int
	var startedAt, finishedAt sql.NullInt64
	err := row.Scan(&rec.JobID, &rec.Kind, &rec.ParamsFingerprint, &rec.Params, &rec.DesiredChanges, &rec.ConfigVersion,
		&status, &rec.Result, &rec.Error, &submitted, &rec.Generation, &startedAt, &finishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agent: 读取任务记录: %w", err)
	}
	rec.Status = nodev1.ReceiptStatus(status)
	rec.Submitted = submitted != 0
	if startedAt.Valid {
		rec.StartedAt = time.Unix(0, startedAt.Int64)
	}
	if finishedAt.Valid {
		rec.FinishedAt = time.Unix(0, finishedAt.Int64)
	}
	return &rec, nil
}

// jobRecordArgs 任务记录写入参数（upsert 与条件写共用）。
func jobRecordArgs(rec *jobRecord) []any {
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
	return []any{
		rec.JobID, rec.Kind, rec.ParamsFingerprint, rec.Params, rec.DesiredChanges, rec.ConfigVersion,
		int64(rec.Status), rec.Result, rec.Error, submitted, rec.Generation, startedAt, finishedAt,
		time.Now().UnixNano(),
	}
}

const upsertJobRecordSQL = `INSERT INTO job_records
	 (job_id, kind, params_fingerprint, params, desired_changes, config_version,
	  status, result, error, submitted, generation, started_at, finished_at, updated_at)
	 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	 ON CONFLICT(job_id) DO UPDATE SET
		kind=excluded.kind, params_fingerprint=excluded.params_fingerprint,
		params=excluded.params, desired_changes=excluded.desired_changes, config_version=excluded.config_version,
		status=excluded.status, result=excluded.result, error=excluded.error, submitted=excluded.submitted,
		generation=excluded.generation, started_at=excluded.started_at,
		finished_at=excluded.finished_at, updated_at=excluded.updated_at`

// upsertJobRecord 保存（或覆盖）任务执行记录（分发时新建记录用；完成/取消
// 终态写入须经 finishJobRecord 条件写，复查 M6）。
func (s *Store) upsertJobRecord(rec *jobRecord) error {
	if _, err := s.db.Exec(upsertJobRecordSQL, jobRecordArgs(rec)...); err != nil {
		return fmt.Errorf("agent: 保存任务记录: %w", err)
	}
	return nil
}

// finishJobRecord 条件落库结果（复查 M6）：冲突时仅当既有记录非终态才更新
// （单条 SQL 原子判定，取消/完成竞态先到先得），返回是否应用。false 表示
// 记录已终态（如取消先落库），调用方不得覆盖、不得重发结果回执。
func (s *Store) finishJobRecord(rec *jobRecord) (bool, error) {
	res, err := s.db.Exec(upsertJobRecordSQL+`
		WHERE job_records.status NOT IN (?, ?, ?)`,
		append(jobRecordArgs(rec),
			int64(nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED),
			int64(nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED),
			int64(nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED))...)
	if err != nil {
		return false, fmt.Errorf("agent: 保存任务记录: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("agent: 读取任务记录写入结果: %w", err)
	}
	return n > 0, nil
}

// pendingJobIDs 返回未最终态（仍在执行/结果未明）的任务标识（对账报告用）。
func (s *Store) pendingJobIDs() ([]string, error) {
	rows, err := s.db.Query(
		`SELECT job_id FROM job_records WHERE status NOT IN (?, ?, ?)`,
		int64(nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED),
		int64(nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED),
		int64(nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED))
	if err != nil {
		return nil, fmt.Errorf("agent: 读取未决任务: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("agent: 扫描未决任务: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("agent: 遍历未决任务: %w", err)
	}
	return out, nil
}

// --- 最后有效 SSH 配置（设计 §9.2）---

// sshConfig 读取最后有效 SSH 配置；无登记返回零值。
func (s *Store) sshConfig() (sshConfigState, error) {
	row := s.db.QueryRow(`SELECT last_valid_version, last_valid_snapshot, applied_version FROM ssh_config WHERE id=1`)
	var st sshConfigState
	err := row.Scan(&st.LastValidVersion, &st.LastValidSnapshot, &st.AppliedVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return sshConfigState{}, nil
	}
	if err != nil {
		return sshConfigState{}, fmt.Errorf("agent: 读取 SSH 配置: %w", err)
	}
	return st, nil
}

// saveSSHConfig 登记已应用版本并保存为最后有效授权（实际核验通过后调用）。
// 单调守卫（复查 M9，设计 §9.2 版本单调）：并发应用乱序落库时拒绝版本回退。
func (s *Store) saveSSHConfig(version int64, snapshot []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO ssh_config (id, last_valid_version, last_valid_snapshot, applied_version, updated_at)
		 VALUES (1, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
			last_valid_version=excluded.last_valid_version, last_valid_snapshot=excluded.last_valid_snapshot,
			applied_version=excluded.applied_version, updated_at=excluded.updated_at
		 WHERE excluded.last_valid_version >= ssh_config.last_valid_version`,
		version, snapshot, version, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("agent: 保存 SSH 配置: %w", err)
	}
	return nil
}

// jobRecordRetention 为终态任务记录保留期（复查 M11：无界增长治理）。
// 缺省 30 天（内部常量，保留期裁定前的保守默认）：超期终态记录清理，
// Controller 侧任务身份去重兜底（终态任务不会重新分发）；非终态记录不清理
// （幂等辨别与再核验依赖）。
const jobRecordRetention = 30 * 24 * time.Hour

// cleanupJobRecords 清理超过保留期的终态记录，返回清理行数。
func (s *Store) cleanupJobRecords(now time.Time) (int64, error) {
	res, err := s.db.Exec(
		`DELETE FROM job_records
		 WHERE status IN (?, ?, ?) AND finished_at IS NOT NULL AND finished_at < ?`,
		int64(nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED),
		int64(nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED),
		int64(nodev1.ReceiptStatus_RECEIPT_STATUS_CANCELLED),
		now.Add(-jobRecordRetention).UnixNano())
	if err != nil {
		return 0, fmt.Errorf("agent: 清理超期任务记录: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("agent: 读取任务记录清理结果: %w", err)
	}
	return n, nil
}

// --- 节点协调状态（键值）---

// state 读取协调状态键；不存在返回空串。
func (s *Store) state(key string) (string, error) {
	row := s.db.QueryRow(`SELECT value FROM coordination_state WHERE key=?`, key)
	var v string
	err := row.Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("agent: 读取协调状态: %w", err)
	}
	return v, nil
}

// setState 保存协调状态键值。
func (s *Store) setState(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO coordination_state (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("agent: 保存协调状态: %w", err)
	}
	return nil
}
