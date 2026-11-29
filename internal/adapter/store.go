package adapter

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	_ "modernc.org/sqlite" // 纯 Go SQLite 驱动（无 CGO），注册名 "sqlite"
)

// 本地 SQLite 持久化（设计 §4.2：Adapter 保存 Warpgate 对象映射与配置版本；
// §9.2：实际核验通过后登记已应用版本并保存为最后有效授权；同步中断记录实际
// 结果）。驱动 modernc.org/sqlite v1.62.0（沿用 F10 锁定）：WAL +
// busy_timeout(5s) + synchronous=NORMAL + foreign_keys，SetMaxOpenConns(1)
// 单写者串行化。

// 对象映射种类（平台标识 ↔ Warpgate 对象 ID）。
const (
	KindUser      = "user"
	KindPublicKey = "public_key"
	KindRole      = "role"
	KindTarget    = "target"
)

// ApplyState 为配置版本登记状态（单行 id=1）。
type ApplyState struct {
	AppliedVersion    int64
	LastValidVersion  int64
	LastValidSnapshot []byte
	AppliedAt         time.Time
	LastError         string
}

// JournalEntry 为一步应用记录（中断时记录实际结果，设计 §9.2）。
type JournalEntry struct {
	Version    int64
	Step       string
	ObjectKind string
	PlatformID string
	Action     string
	OK         bool
	Detail     string
	At         time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS object_mappings (
	kind        TEXT    NOT NULL,
	platform_id TEXT    NOT NULL,
	warpgate_id TEXT    NOT NULL,
	updated_at  INTEGER NOT NULL,
	PRIMARY KEY (kind, platform_id)
);
CREATE TABLE IF NOT EXISTS apply_state (
	id                  INTEGER PRIMARY KEY CHECK (id = 1),
	applied_version     INTEGER NOT NULL DEFAULT 0,
	last_valid_version  INTEGER NOT NULL DEFAULT 0,
	last_valid_snapshot BLOB,
	applied_at          INTEGER,
	last_error          TEXT    NOT NULL DEFAULT '',
	updated_at          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS apply_journal (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	version     INTEGER NOT NULL,
	step        TEXT    NOT NULL,
	object_kind TEXT    NOT NULL DEFAULT '',
	platform_id TEXT    NOT NULL DEFAULT '',
	action      TEXT    NOT NULL,
	ok          INTEGER NOT NULL,
	detail      TEXT    NOT NULL DEFAULT '',
	at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS apply_journal_at ON apply_journal(at);
`

// journalRetention 为应用流水保留期（复查 M9：无界增长治理，规格 §7）。
// 缺省 30 天（沿用任务记录保留先例 internal/agent/store.go）：超期流水清理，
// 近期流水供中断诊断；启动与每次应用时清理（best-effort）。
const journalRetention = 30 * 24 * time.Hour

// Store 为 Adapter 本地持久化库。并发安全（单连接串行化）。
type Store struct {
	db *sql.DB
}

// openStore 打开（或创建）本地 SQLite 库并初始化表结构。path 父目录须已存在。
func openStore(path string) (*Store, error) {
	dsn := "file:" + url.PathEscape(path) +
		"?_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL&_foreign_keys=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("adapter: 打开本地 SQLite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("adapter: 连接本地 SQLite: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("adapter: 初始化本地表结构: %w", err)
	}
	return &Store{db: db}, nil
}

// Close 关闭本地库。
func (s *Store) Close() error { return s.db.Close() }

// ping 探测本地库可用（健康上报）。
func (s *Store) ping() error { return s.db.Ping() }

// --- 对象映射（平台标识 ↔ Warpgate 对象 ID）---

// SaveMapping 登记（或覆盖）对象映射。
func (s *Store) SaveMapping(kind, platformID, warpgateID string) error {
	_, err := s.db.Exec(
		`INSERT INTO object_mappings (kind, platform_id, warpgate_id, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(kind, platform_id) DO UPDATE SET
			warpgate_id=excluded.warpgate_id, updated_at=excluded.updated_at`,
		kind, platformID, warpgateID, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("adapter: 保存对象映射: %w", err)
	}
	return nil
}

// DeleteMapping 删除对象映射（对象撤下后）。
func (s *Store) DeleteMapping(kind, platformID string) error {
	_, err := s.db.Exec(`DELETE FROM object_mappings WHERE kind=? AND platform_id=?`, kind, platformID)
	if err != nil {
		return fmt.Errorf("adapter: 删除对象映射: %w", err)
	}
	return nil
}

// Mappings 返回某种类全部映射（platform_id → warpgate_id）。
func (s *Store) Mappings(kind string) (map[string]string, error) {
	rows, err := s.db.Query(`SELECT platform_id, warpgate_id FROM object_mappings WHERE kind=?`, kind)
	if err != nil {
		return nil, fmt.Errorf("adapter: 读取对象映射: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var pid, wid string
		if err := rows.Scan(&pid, &wid); err != nil {
			return nil, fmt.Errorf("adapter: 扫描对象映射: %w", err)
		}
		out[pid] = wid
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("adapter: 遍历对象映射: %w", err)
	}
	return out, nil
}

// ReverseMappings 返回某种类反向映射（warpgate_id → platform_id），用于
// 自然键采纳时避免占用已归属其他平台标识的对象。
func (s *Store) ReverseMappings(kind string) (map[string]string, error) {
	rows, err := s.db.Query(`SELECT warpgate_id, platform_id FROM object_mappings WHERE kind=?`, kind)
	if err != nil {
		return nil, fmt.Errorf("adapter: 读取反向对象映射: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var wid, pid string
		if err := rows.Scan(&wid, &pid); err != nil {
			return nil, fmt.Errorf("adapter: 扫描反向对象映射: %w", err)
		}
		out[wid] = pid
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("adapter: 遍历反向对象映射: %w", err)
	}
	return out, nil
}

// --- 配置版本登记 ---

// ApplyState 读取版本登记状态；无登记返回零值。
func (s *Store) ApplyState() (ApplyState, error) {
	row := s.db.QueryRow(`SELECT applied_version, last_valid_version, last_valid_snapshot, applied_at, last_error FROM apply_state WHERE id=1`)
	var st ApplyState
	var appliedAt sql.NullInt64
	err := row.Scan(&st.AppliedVersion, &st.LastValidVersion, &st.LastValidSnapshot, &appliedAt, &st.LastError)
	if errors.Is(err, sql.ErrNoRows) {
		return ApplyState{}, nil
	}
	if err != nil {
		return ApplyState{}, fmt.Errorf("adapter: 读取版本状态: %w", err)
	}
	if appliedAt.Valid {
		st.AppliedAt = time.Unix(0, appliedAt.Int64)
	}
	return st, nil
}

// SaveApplied 核验通过后登记已应用版本并保存为最后有效授权（清空 last_error）。
func (s *Store) SaveApplied(version int64, snapshot []byte, at time.Time) error {
	_, err := s.db.Exec(
		`INSERT INTO apply_state (id, applied_version, last_valid_version, last_valid_snapshot, applied_at, last_error, updated_at)
		 VALUES (1, ?, ?, ?, ?, '', ?)
		 ON CONFLICT(id) DO UPDATE SET
			applied_version=excluded.applied_version, last_valid_version=excluded.last_valid_version,
			last_valid_snapshot=excluded.last_valid_snapshot, applied_at=excluded.applied_at,
			last_error='', updated_at=excluded.updated_at`,
		version, version, snapshot, at.UnixNano(), time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("adapter: 登记已应用版本: %w", err)
	}
	return nil
}

// SaveFailure 记录最近一次应用失败（不推进版本，保留既有最后有效授权）。
func (s *Store) SaveFailure(errMsg string) error {
	_, err := s.db.Exec(
		`INSERT INTO apply_state (id, last_error, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET last_error=excluded.last_error, updated_at=excluded.updated_at`,
		errMsg, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("adapter: 记录应用失败: %w", err)
	}
	return nil
}

// --- 应用流水（每步落记录，中断记录实际结果）---

// Journal 追加一步应用记录。
func (s *Store) Journal(e JournalEntry) error {
	ok := 0
	if e.OK {
		ok = 1
	}
	at := e.At
	if at.IsZero() {
		at = time.Now()
	}
	_, err := s.db.Exec(
		`INSERT INTO apply_journal (version, step, object_kind, platform_id, action, ok, detail, at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Version, e.Step, e.ObjectKind, e.PlatformID, e.Action, ok, e.Detail, at.UnixNano())
	if err != nil {
		return fmt.Errorf("adapter: 记录应用流水: %w", err)
	}
	return nil
}

// cleanupJournal 清理超过保留期的应用流水（复查 M9），返回清理行数。
func (s *Store) cleanupJournal(now time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM apply_journal WHERE at < ?`, now.Add(-journalRetention).UnixNano())
	if err != nil {
		return 0, fmt.Errorf("adapter: 清理超期应用流水: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("adapter: 读取流水清理结果: %w", err)
	}
	return n, nil
}

// JournalEntries 返回某版本的应用流水（按序，诊断/测试核验中断记录）。
func (s *Store) JournalEntries(version int64) ([]JournalEntry, error) {
	rows, err := s.db.Query(
		`SELECT version, step, object_kind, platform_id, action, ok, detail, at
		 FROM apply_journal WHERE version=? ORDER BY seq`, version)
	if err != nil {
		return nil, fmt.Errorf("adapter: 读取应用流水: %w", err)
	}
	defer rows.Close()
	var out []JournalEntry
	for rows.Next() {
		var e JournalEntry
		var ok int
		var at int64
		if err := rows.Scan(&e.Version, &e.Step, &e.ObjectKind, &e.PlatformID, &e.Action, &ok, &e.Detail, &at); err != nil {
			return nil, fmt.Errorf("adapter: 扫描应用流水: %w", err)
		}
		e.OK = ok != 0
		e.At = time.Unix(0, at)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("adapter: 遍历应用流水: %w", err)
	}
	return out, nil
}
