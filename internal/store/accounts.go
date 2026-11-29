package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Linux 账户映射中央持久化（F12-fix，设计 §7.1/§2.3）：每节点每用户一条
// 稳定映射，分配后不变；username 为分配时 ZITADEL 原始用户名（既有账号
// 改名和 Home 迁移由管理员单独处理，不自动迁移）。数字 ID 段每节点
// 10000–60000（uid=gid，普通账户范围，避开系统账户与 0）。

// 每节点数字 ID 分配段（迁移 00013 CHECK 同口径；Executor 复核范围
// 1000–60000，本段为其子集，F12 规格 §6）。
const (
	AccountIDMin = 10000
	AccountIDMax = 60000
)

var (
	// ErrUsernameConflict 表示同节点用户名已被其他用户占用
	//（linux_accounts (node_id, username) 唯一，fail-closed 拒绝）。
	ErrUsernameConflict = errors.New("store: 同节点用户名冲突")

	// ErrAccountIDExhausted 表示节点数字 ID 段已耗尽（10000–60000）。
	ErrAccountIDExhausted = errors.New("store: 节点账户数字 ID 段耗尽")
)

// LinuxAccount 为 linux_accounts 表一行（平台下发账户映射的权威记录）。
type LinuxAccount struct {
	ID        uuid.UUID
	NodeID    uuid.UUID
	UserID    uuid.UUID
	Username  string
	UID       int32
	GID       int32
	CreatedAt time.Time
}

const linuxAccountColumns = `id, node_id, user_id, username, uid, gid, created_at`

func scanLinuxAccount(row pgx.Row) (LinuxAccount, error) {
	var a LinuxAccount
	err := row.Scan(&a.ID, &a.NodeID, &a.UserID, &a.Username, &a.UID, &a.GID, &a.CreatedAt)
	return a, err
}

// LinuxAccountByNodeUser 读取 (节点, 用户) 的账户映射；不存在返回 ErrNotFound。
func (s *Store) LinuxAccountByNodeUser(ctx context.Context, nodeID, userID uuid.UUID) (LinuxAccount, error) {
	a, err := scanLinuxAccount(s.pool.QueryRow(ctx,
		`SELECT `+linuxAccountColumns+` FROM linux_accounts WHERE node_id = $1 AND user_id = $2`,
		nodeID, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return LinuxAccount{}, ErrNotFound
	}
	if err != nil {
		return LinuxAccount{}, fmt.Errorf("store: 查询账户映射: %w", err)
	}
	return a, nil
}

// AllocateLinuxAccountTx 在受理事务内分配或复用 (节点, 用户) 账户映射
// （F12-fix：与任务/期望变更同事务，受理失败整体回滚不留映射）。
//
//   - 已有映射 → 原样复用（username/uid/gid 不变；users.username 后续变更
//     不自动迁移，设计 §7.1）；
//   - 新分配 → 锁定节点行串行化同节点并发分配，取当前最大 uid+1（段内
//     10000–60000，分配后不变、不复用），uid=gid，username 为传入的
//     ZITADEL 原始用户名（调用方已校验 POSIX 合法性与保留名）；
//   - 同节点用户名被其他用户占用 → ErrUsernameConflict；段耗尽 →
//     ErrAccountIDExhausted。唯一约束为并发兜底。
func AllocateLinuxAccountTx(ctx context.Context, tx pgx.Tx, nodeID, userID uuid.UUID, username string) (LinuxAccount, error) {
	// 复用既有映射（分配后不变）。
	a, err := scanLinuxAccount(tx.QueryRow(ctx,
		`SELECT `+linuxAccountColumns+` FROM linux_accounts WHERE node_id = $1 AND user_id = $2`,
		nodeID, userID))
	if err == nil {
		return a, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return LinuxAccount{}, fmt.Errorf("store: 查询既有账户映射: %w", err)
	}

	// 锁定节点行：同节点不同用户的并发分配串行化（不同节点互不阻塞）。
	var lockedID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM nodes WHERE id = $1 FOR UPDATE`, nodeID).Scan(&lockedID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LinuxAccount{}, ErrNotFound
		}
		return LinuxAccount{}, fmt.Errorf("store: 锁定节点分配账户: %w", err)
	}

	// 同节点用户名冲突（不同用户同名 → fail-closed，管理员处置）。
	var holder uuid.UUID
	err = tx.QueryRow(ctx,
		`SELECT user_id FROM linux_accounts WHERE node_id = $1 AND username = $2`, nodeID, username).Scan(&holder)
	if err == nil && holder != userID {
		return LinuxAccount{}, fmt.Errorf("%w: %s", ErrUsernameConflict, username)
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return LinuxAccount{}, fmt.Errorf("store: 核验用户名冲突: %w", err)
	}

	// 段内顺序分配（max+1，不复用已分配 ID）。
	var next int32
	if err := tx.QueryRow(ctx,
		`SELECT COALESCE(MAX(uid), $2 - 1) + 1 FROM linux_accounts WHERE node_id = $1`,
		nodeID, AccountIDMin).Scan(&next); err != nil {
		return LinuxAccount{}, fmt.Errorf("store: 计算账户数字 ID: %w", err)
	}
	if next > AccountIDMax {
		return LinuxAccount{}, fmt.Errorf("%w: 节点 %s 已达 %d", ErrAccountIDExhausted, nodeID, AccountIDMax)
	}

	a, err = scanLinuxAccount(tx.QueryRow(ctx, `
		INSERT INTO linux_accounts (node_id, user_id, username, uid, gid)
		VALUES ($1, $2, $3, $4, $4)
		RETURNING `+linuxAccountColumns, nodeID, userID, username, next))
	if err != nil {
		if isUniqueViolation(err, "uq_linux_accounts_node_username") {
			return LinuxAccount{}, fmt.Errorf("%w: %s", ErrUsernameConflict, username)
		}
		if isUniqueViolation(err, "uq_linux_accounts_node_uid") {
			return LinuxAccount{}, fmt.Errorf("%w: 节点 %s uid %d", ErrAccountIDExhausted, nodeID, next)
		}
		return LinuxAccount{}, fmt.Errorf("store: 分配账户映射: %w", err)
	}
	return a, nil
}
