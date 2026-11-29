package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供节点恢复（F07，设计 §3.2）的存储层：管理员批准记录（一次性）、
// 节点 active 客户端证书读取与恢复签发时的旧证书撤销。
// 批准记录表 node_recovery_approvals 由迁移 00010 建立；证书登记沿用 00002。

// RecoveryApproval 为 node_recovery_approvals 表一行（管理员批准恢复，一次性）。
type RecoveryApproval struct {
	ID          uuid.UUID
	NodeID      uuid.UUID
	ApprovedBy  uuid.UUID
	CreatedAt   time.Time
	ConsumedAt  *time.Time
	ConsumedJTI *string
}

const recoveryApprovalColumns = `id, node_id, approved_by, created_at, consumed_at, consumed_jti`

func scanRecoveryApproval(row pgx.Row) (*RecoveryApproval, error) {
	var a RecoveryApproval
	err := row.Scan(&a.ID, &a.NodeID, &a.ApprovedBy, &a.CreatedAt, &a.ConsumedAt, &a.ConsumedJTI)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CreateRecoveryApproval 登记一条管理员恢复批准（未消费）。
// 节点/管理员存在性由调用方核验（外键兜底）。
func (s *Store) CreateRecoveryApproval(ctx context.Context, nodeID, approvedBy uuid.UUID) (*RecoveryApproval, error) {
	a, err := scanRecoveryApproval(s.pool.QueryRow(ctx, `
		INSERT INTO node_recovery_approvals (node_id, approved_by)
		VALUES ($1, $2)
		RETURNING `+recoveryApprovalColumns, nodeID, approvedBy))
	if err != nil {
		return nil, fmt.Errorf("store: 登记恢复批准: %w", err)
	}
	return a, nil
}

// ConsumeRecoveryApprovalTx 在调用方事务内消费节点最早一条未消费的恢复批准
// （记录消费时刻与恢复令牌 jti）。无待消费批准返回 ErrNotFound。
// 并发恢复由 FOR UPDATE SKIP LOCKED 保证每条批准至多被一个事务消费；
// 事务回滚则消费不落库（与 jti 消费、签发登记、旧证书撤销同事务，F07 原子性）。
func ConsumeRecoveryApprovalTx(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID, jti string) (*RecoveryApproval, error) {
	a, err := scanRecoveryApproval(tx.QueryRow(ctx, `
		UPDATE node_recovery_approvals SET consumed_at = now(), consumed_jti = $2
		WHERE id = (
			SELECT id FROM node_recovery_approvals
			WHERE node_id = $1 AND consumed_at IS NULL
			ORDER BY created_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		RETURNING `+recoveryApprovalColumns, nodeID, jti))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 消费恢复批准: %w", err)
	}
	return a, nil
}

// ActiveGatewayCertificatesTx 在调用方事务内读取节点全部 active 状态的
// gateway_client 证书登记（恢复时判定旧证书是否仍有效）。
// 有效期按证书实际 not_before/not_after 判定（簿记状态不替代时间核验，F06 口径）。
func ActiveGatewayCertificatesTx(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID) ([]*Certificate, error) {
	rows, err := tx.Query(ctx, `
		SELECT `+certificateColumns+` FROM certificates
		WHERE node_id = $1 AND kind = 'gateway_client' AND status = 'active'
		ORDER BY issued_at, id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点有效证书: %w", err)
	}
	defer rows.Close()
	out := make([]*Certificate, 0)
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描节点证书: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历节点证书: %w", err)
	}
	return out, nil
}

// RevokeNodeCertificatesTx 在调用方事务内撤销节点全部 active 的 gateway_client
// 证书（管理员批准恢复时撤销旧证书，设计 §3.2），返回被撤销的序列号。
// 与恢复签发登记同事务：回滚则撤销不落库。
func RevokeNodeCertificatesTx(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID, reason string) ([]string, error) {
	var reasonPtr *string
	if reason != "" {
		reasonPtr = &reason
	}
	rows, err := tx.Query(ctx, `
		UPDATE certificates SET status = 'revoked', revocation_reason = $2, revoked_at = now()
		WHERE node_id = $1 AND kind = 'gateway_client' AND status = 'active'
		RETURNING serial_number`, nodeID, reasonPtr)
	if err != nil {
		return nil, fmt.Errorf("store: 撤销节点旧证书: %w", err)
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var serial string
		if err := rows.Scan(&serial); err != nil {
			return nil, fmt.Errorf("store: 扫描撤销序列号: %w", err)
		}
		out = append(out, serial)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历撤销序列号: %w", err)
	}
	return out, nil
}
