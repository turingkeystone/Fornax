package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 本文件提供 SSH 期望配置与就绪门控（F15，设计 §7.2/§9.2）的存储层：
// 用户公钥登记/撤销、实例 Host Key 登记/撤销、实例 SSH 地址、节点 Warpgate
// 入口、期望快照版本化保存与状态读取、快照生成所需的目录联读。
// 表结构：user_ssh_keys/instance_host_keys/node_ssh_material/ssh_snapshots
// 由 F02 迁移 00005 建立，linux_accounts 由 00013 建立；nodes.warpgate_host/
// warpgate_port 与 instances.ssh_address 由 F15 迁移 00015 追加。不改既有迁移。

// --- 用户公钥（user_ssh_keys）---

// UserSSHKey 为 user_ssh_keys 表一行（平台只登记公钥，私钥由用户客户端持有）。
type UserSSHKey struct {
	ID                uuid.UUID
	UserID            uuid.UUID
	PublicKey         string // 规整 OpenSSH 公钥行（<类型> <base64>，不含 options/注释）
	FingerprintSHA256 string // SHA256:<base64>（ssh.FingerprintSHA256 口径）
	Comment           string // 用户标签（如 laptop）
	Status            string // active / revoked
	CreatedAt         time.Time
	RevokedAt         *time.Time
}

const userSSHKeyColumns = `id, user_id, public_key, fingerprint_sha256, comment, status, created_at, revoked_at`

func scanUserSSHKey(row pgx.Row) (*UserSSHKey, error) {
	var k UserSSHKey
	err := row.Scan(&k.ID, &k.UserID, &k.PublicKey, &k.FingerprintSHA256, &k.Comment, &k.Status, &k.CreatedAt, &k.RevokedAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// CreateUserSSHKey 登记用户公钥（status=active）。指纹全局唯一
// （uq_user_ssh_keys_fingerprint）：重复返回 ErrResourceConflict
// （冲突键 ssh-key-fingerprint:<指纹>，含他人已登记/已撤销的同材料密钥）。
func (s *Store) CreateUserSSHKey(ctx context.Context, userID uuid.UUID, publicKey, fingerprint, comment string) (*UserSSHKey, error) {
	k, err := scanUserSSHKey(s.pool.QueryRow(ctx, `
		INSERT INTO user_ssh_keys (user_id, public_key, fingerprint_sha256, comment)
		VALUES ($1, $2, $3, $4)
		RETURNING `+userSSHKeyColumns, userID, publicKey, fingerprint, comment))
	if err != nil {
		if isUniqueViolation(err, "uq_user_ssh_keys_fingerprint") {
			return nil, &conflictError{keys: []string{"ssh-key-fingerprint:" + fingerprint}}
		}
		return nil, fmt.Errorf("store: 登记用户公钥: %w", err)
	}
	return k, nil
}

// ListUserSSHKeys 列出用户全部公钥（含已撤销，按 created_at, id 排序）。
func (s *Store) ListUserSSHKeys(ctx context.Context, userID uuid.UUID) ([]UserSSHKey, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+userSSHKeyColumns+` FROM user_ssh_keys WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 列出用户公钥: %w", err)
	}
	defer rows.Close()
	out := make([]UserSSHKey, 0)
	for rows.Next() {
		k, err := scanUserSSHKey(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描用户公钥: %w", err)
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历用户公钥: %w", err)
	}
	return out, nil
}

// UserSSHKeyByID 按标识读取公钥；不存在返回 ErrNotFound。
func (s *Store) UserSSHKeyByID(ctx context.Context, id uuid.UUID) (*UserSSHKey, error) {
	k, err := scanUserSSHKey(s.pool.QueryRow(ctx,
		`SELECT `+userSSHKeyColumns+` FROM user_ssh_keys WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询用户公钥: %w", err)
	}
	return k, nil
}

// RevokeUserSSHKey 撤销本人有效公钥（属主限定：id + user_id + active）。
// 不存在/非本人/已撤销返回 ErrNotFound。撤销即时生效（快照生成只取 active）。
func (s *Store) RevokeUserSSHKey(ctx context.Context, id, userID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE user_ssh_keys SET status = 'revoked', revoked_at = now()
		WHERE id = $1 AND user_id = $2 AND status = 'active'`, id, userID)
	if err != nil {
		return fmt.Errorf("store: 撤销用户公钥: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ActiveUserSSHKeys 批量读取用户的有效公钥（快照生成用；按 user_id, id 排序）。
// ids 为空返回空切片。
func (s *Store) ActiveUserSSHKeys(ctx context.Context, userIDs []uuid.UUID) ([]UserSSHKey, error) {
	if len(userIDs) == 0 {
		return []UserSSHKey{}, nil
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+userSSHKeyColumns+` FROM user_ssh_keys
		 WHERE status = 'active' AND user_id = ANY($1) ORDER BY user_id, id`, userIDs)
	if err != nil {
		return nil, fmt.Errorf("store: 读取有效用户公钥: %w", err)
	}
	defer rows.Close()
	out := make([]UserSSHKey, 0)
	for rows.Next() {
		k, err := scanUserSSHKey(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描用户公钥: %w", err)
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历用户公钥: %w", err)
	}
	return out, nil
}

// --- 实例 Host Key（instance_host_keys）---

// InstanceHostKey 为 instance_host_keys 表一行（Executor 可信读取的 LXC Host 公钥）。
type InstanceHostKey struct {
	ID                uuid.UUID
	InstanceID        uuid.UUID
	Algorithm         string // OpenSSH 密钥类型（ssh-ed25519/ssh-rsa/ecdsa-sha2-nistp*）
	PublicKey         string // 完整公钥行（<类型> <base64> [注释]）
	FingerprintSHA256 string
	Status            string // active / revoked
	RegisteredAt      time.Time
	RevokedAt         *time.Time
}

// HostKeyInput 为 Host Key 登记输入（创建/启动结果解析产物）。
type HostKeyInput struct {
	Algorithm         string
	PublicKey         string
	FingerprintSHA256 string
}

// RegisterInstanceHostKeysTx 在调用方事务内替换实例的有效 Host Key：
// 先撤销全部 active，再登记新密钥（同指纹既有行复活为 active，
// uq_instance_host_keys_fingerprint 跨状态唯一）。keys 为空仅撤销。
// 供回执确认事务调用（创建成功/重建后启动补做初始化）。
func RegisterInstanceHostKeysTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, keys []HostKeyInput) error {
	if _, err := tx.Exec(ctx, `
		UPDATE instance_host_keys SET status = 'revoked', revoked_at = now()
		WHERE instance_id = $1 AND status = 'active'`, instanceID); err != nil {
		return fmt.Errorf("store: 撤销实例 Host Key: %w", err)
	}
	for _, k := range keys {
		if _, err := tx.Exec(ctx, `
			INSERT INTO instance_host_keys (instance_id, algorithm, public_key, fingerprint_sha256)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (instance_id, fingerprint_sha256) DO UPDATE SET
				status = 'active', revoked_at = NULL,
				algorithm = EXCLUDED.algorithm, public_key = EXCLUDED.public_key,
				registered_at = now()`,
			instanceID, k.Algorithm, k.PublicKey, k.FingerprintSHA256); err != nil {
			return fmt.Errorf("store: 登记实例 Host Key: %w", err)
		}
	}
	return nil
}

// RevokeInstanceHostKeysTx 在调用方事务内撤销实例全部有效 Host Key
// （删除/重建确认：撤下 Host Key 信任，设计 §7.4/§9.2）。
func RevokeInstanceHostKeysTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID) error {
	if _, err := tx.Exec(ctx, `
		UPDATE instance_host_keys SET status = 'revoked', revoked_at = now()
		WHERE instance_id = $1 AND status = 'active'`, instanceID); err != nil {
		return fmt.Errorf("store: 撤销实例 Host Key: %w", err)
	}
	return nil
}

// ActiveInstanceHostKeys 读取实例有效 Host Key（按 algorithm, id 排序）。
func (s *Store) ActiveInstanceHostKeys(ctx context.Context, instanceID uuid.UUID) ([]InstanceHostKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, instance_id, algorithm, public_key, fingerprint_sha256, status, registered_at, revoked_at
		FROM instance_host_keys WHERE instance_id = $1 AND status = 'active'
		ORDER BY algorithm, id`, instanceID)
	if err != nil {
		return nil, fmt.Errorf("store: 读取实例 Host Key: %w", err)
	}
	defer rows.Close()
	out := make([]InstanceHostKey, 0)
	for rows.Next() {
		var k InstanceHostKey
		if err := rows.Scan(&k.ID, &k.InstanceID, &k.Algorithm, &k.PublicKey, &k.FingerprintSHA256,
			&k.Status, &k.RegisteredAt, &k.RevokedAt); err != nil {
			return nil, fmt.Errorf("store: 扫描实例 Host Key: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历实例 Host Key: %w", err)
	}
	return out, nil
}

// --- 实例 SSH 地址与节点 Warpgate 入口（迁移 00015）---

// SetInstanceSSHAddressTx 在调用方事务内登记实例 LXC SSH 地址
// （创建/启动结果；空串置 NULL）。
func SetInstanceSSHAddressTx(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, address string) error {
	var arg any
	if address != "" {
		arg = address
	}
	if _, err := tx.Exec(ctx,
		`UPDATE instances SET ssh_address = $2, updated_at = now() WHERE id = $1`, instanceID, arg); err != nil {
		return fmt.Errorf("store: 登记实例 SSH 地址: %w", err)
	}
	return nil
}

// SetNodeSSHEndpoint 登记节点 Warpgate SSH 入口（管理员；host 非空、
// port ∈ [1,65535] 由调用方校验）。节点不存在返回 ErrNotFound。
func (s *Store) SetNodeSSHEndpoint(ctx context.Context, nodeID uuid.UUID, host string, port int) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes SET warpgate_host = $2, warpgate_port = $3, updated_at = now()
		WHERE id = $1`, nodeID, host, port)
	if err != nil {
		return fmt.Errorf("store: 登记节点 SSH 入口: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// NodeSSHEndpoint 读取节点 Warpgate SSH 入口；未登记返回 ("", 0, nil)。
// 节点不存在返回 ErrNotFound。
func (s *Store) NodeSSHEndpoint(ctx context.Context, nodeID uuid.UUID) (string, int, error) {
	var host string
	var port *int
	err := s.pool.QueryRow(ctx, `SELECT warpgate_host, warpgate_port FROM nodes WHERE id = $1`, nodeID).
		Scan(&host, &port)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	if err != nil {
		return "", 0, fmt.Errorf("store: 读取节点 SSH 入口: %w", err)
	}
	p := 0
	if port != nil {
		p = *port
	}
	return host, p, nil
}

// InstanceSSHAddress 读取实例已登记的 LXC SSH 地址；未登记返回空串。
// 实例不存在返回 ErrNotFound。
func (s *Store) InstanceSSHAddress(ctx context.Context, instanceID uuid.UUID) (string, error) {
	var addr *string
	err := s.pool.QueryRow(ctx, `SELECT ssh_address FROM instances WHERE id = $1`, instanceID).Scan(&addr)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: 读取实例 SSH 地址: %w", err)
	}
	if addr == nil {
		return "", nil
	}
	return *addr, nil
}

// InstanceHasSSHGrant 判定实例是否存在任一用户的 ssh 授权（就绪判定：
// 存在有效 ssh 授权；已删除实例的授权不计入）。
func (s *Store) InstanceHasSSHGrant(ctx context.Context, instanceID uuid.UUID) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM grants g
			JOIN instances i ON i.id = g.target_id
			WHERE g.scope = 'instance' AND g.permission = 'ssh' AND g.target_id = $1
				AND i.lifecycle_state <> 'deleted')`, instanceID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("store: 查询实例 SSH 授权: %w", err)
	}
	return exists, nil
}

// --- 节点 SSH Client 公钥登记（node_ssh_material，F20）---

// RegisterNodeSSHClientKey 登记/更新节点 SSH Client 公钥（设计 §9.1：私钥仅
// 由节点 Warpgate 保管，平台只登记公钥；F20 节点引导经管理 mTLS 入口上报）。
// 按 node_id 幂等 upsert：仅覆盖 client 列与 updated_at，保留 host 列
// （Warpgate Host Key 另行登记，不在本功能范围）。首次登记 host_public_key/
// host_key_fingerprint 置空串（NOT NULL 约束）。公钥材料合法性由调用方核验
// （enroll.RegisterSSHMaterial）；节点不存在返回 ErrNotFound（外键 23503）。
func (s *Store) RegisterNodeSSHClientKey(ctx context.Context, nodeID uuid.UUID, publicKey, fingerprint string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO node_ssh_material (node_id, client_public_key, client_key_fingerprint, host_public_key, host_key_fingerprint)
		VALUES ($1, $2, $3, '', '')
		ON CONFLICT (node_id) DO UPDATE SET
			client_public_key = EXCLUDED.client_public_key,
			client_key_fingerprint = EXCLUDED.client_key_fingerprint,
			updated_at = now()`, nodeID, publicKey, fingerprint)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return ErrNotFound
		}
		return fmt.Errorf("store: 登记节点 SSH Client 公钥: %w", err)
	}
	return nil
}

// --- 期望快照版本化保存与状态（ssh_snapshots）---

// SaveSSHDesiredSnapshot 保存节点期望快照（内容比较忽略 version 字段）：
// 内容与既有期望一致 → 版本不变（changed=false，确定性输出不产生版本 churn）；
// 不一致 → 版本单调 +1 并把新版本写回快照 JSON 的 version 字段。
// 无登记行按版本 1 创建。应用状态列（applied_version/last_valid_*）不受影响。
func (s *Store) SaveSSHDesiredSnapshot(ctx context.Context, nodeID uuid.UUID, snapshot json.RawMessage) (int64, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, false, fmt.Errorf("store: 开启快照保存事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var version int64
	var equal bool
	err = tx.QueryRow(ctx, `
		SELECT version, snapshot - 'version' = $2::jsonb - 'version'
		FROM ssh_snapshots WHERE node_id = $1 FOR UPDATE`, nodeID, string(snapshot)).
		Scan(&version, &equal)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err := tx.Exec(ctx, `
			INSERT INTO ssh_snapshots (node_id, version, snapshot, generated_at)
			VALUES ($1, 1, jsonb_set($2::jsonb, '{version}', '1'::jsonb), now())`,
			nodeID, string(snapshot)); err != nil {
			return 0, false, fmt.Errorf("store: 创建期望快照: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return 0, false, fmt.Errorf("store: 提交期望快照事务: %w", err)
		}
		return 1, true, nil
	case err != nil:
		return 0, false, fmt.Errorf("store: 读取期望快照: %w", err)
	case equal:
		return version, false, nil
	}
	var next int64
	if err := tx.QueryRow(ctx, `
		UPDATE ssh_snapshots SET
			version = version + 1,
			snapshot = jsonb_set($2::jsonb, '{version}', to_jsonb(version + 1)),
			generated_at = now(), updated_at = now()
		WHERE node_id = $1
		RETURNING version`, nodeID, string(snapshot)).Scan(&next); err != nil {
		return 0, false, fmt.Errorf("store: 推进期望快照版本: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, fmt.Errorf("store: 提交期望快照事务: %w", err)
	}
	return next, true, nil
}

// SSHSnapshotStatus 为 ssh_snapshots 表完整状态（期望 + 应用 + 最后有效）。
type SSHSnapshotStatus struct {
	NodeID           uuid.UUID
	Version          int64
	Snapshot         json.RawMessage
	GeneratedAt      time.Time
	AppliedVersion   *int64
	LastValidVersion *int64
	UpdatedAt        time.Time
}

// SSHSnapshotStatus 读取节点快照状态；无登记返回 ErrNotFound。
func (s *Store) SSHSnapshotStatus(ctx context.Context, nodeID uuid.UUID) (*SSHSnapshotStatus, error) {
	var st SSHSnapshotStatus
	err := s.pool.QueryRow(ctx, `
		SELECT node_id, version, snapshot, generated_at, applied_version, last_valid_version, updated_at
		FROM ssh_snapshots WHERE node_id = $1`, nodeID).
		Scan(&st.NodeID, &st.Version, &st.Snapshot, &st.GeneratedAt, &st.AppliedVersion, &st.LastValidVersion, &st.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 读取快照状态: %w", err)
	}
	return &st, nil
}

// --- 快照生成目录联读 ---

// SSHTargetRow 为快照目标候选（实例 × Project 归属 × 账户映射联读）：
// 生命周期 running/stopped 且已登记 SSH 地址的实例。AccountUsername 为空
// 表示账户映射缺失（生成器跳过该目标，就绪判定报 account_missing）。
type SSHTargetRow struct {
	InstanceID       uuid.UUID
	Name             string
	ProjectIncusName string
	SSHAddress       string
	OwnerUserID      uuid.UUID
	AccountUsername  string
}

// SSHTargetRows 读取节点快照目标候选（按实例 ID 排序，确定性输出）。
func (s *Store) SSHTargetRows(ctx context.Context, nodeID uuid.UUID) ([]SSHTargetRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT i.id, i.name, p.incus_name, i.ssh_address, p.user_id, coalesce(la.username, '')
		FROM instances i
		JOIN projects p ON p.id = i.project_id
		LEFT JOIN linux_accounts la ON la.node_id = i.node_id AND la.user_id = p.user_id
		WHERE i.node_id = $1 AND i.lifecycle_state IN ('running', 'stopped')
			AND i.ssh_address IS NOT NULL AND i.ssh_address <> ''
		ORDER BY i.id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 读取 SSH 目标候选: %w", err)
	}
	defer rows.Close()
	out := make([]SSHTargetRow, 0)
	for rows.Next() {
		var r SSHTargetRow
		if err := rows.Scan(&r.InstanceID, &r.Name, &r.ProjectIncusName, &r.SSHAddress, &r.OwnerUserID, &r.AccountUsername); err != nil {
			return nil, fmt.Errorf("store: 扫描 SSH 目标候选: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历 SSH 目标候选: %w", err)
	}
	return out, nil
}

// SSHGrantRow 为实例 SSH 授权关系（grants × instances 联读）。
type SSHGrantRow struct {
	UserID     uuid.UUID
	InstanceID uuid.UUID
}

// SSHGrantsByNode 读取节点全部实例的 ssh 授权（不含已删除实例；
// 按 user_id, target_id 排序）。
func (s *Store) SSHGrantsByNode(ctx context.Context, nodeID uuid.UUID) ([]SSHGrantRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT g.user_id, g.target_id
		FROM grants g
		JOIN instances i ON i.id = g.target_id
		WHERE g.scope = 'instance' AND g.permission = 'ssh'
			AND i.node_id = $1 AND i.lifecycle_state <> 'deleted'
		ORDER BY g.user_id, g.target_id`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 读取节点 SSH 授权: %w", err)
	}
	defer rows.Close()
	out := make([]SSHGrantRow, 0)
	for rows.Next() {
		var r SSHGrantRow
		if err := rows.Scan(&r.UserID, &r.InstanceID); err != nil {
			return nil, fmt.Errorf("store: 扫描 SSH 授权: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历 SSH 授权: %w", err)
	}
	return out, nil
}

// NodesWithUserSSHGrants 返回用户持有实例 ssh 授权的全部节点
// （公钥增删/撤销的快照刷新范围；按节点 ID 排序）。
func (s *Store) NodesWithUserSSHGrants(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT i.node_id
		FROM grants g
		JOIN instances i ON i.id = g.target_id
		WHERE g.scope = 'instance' AND g.permission = 'ssh' AND g.user_id = $1
			AND i.lifecycle_state <> 'deleted'
		ORDER BY i.node_id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 读取用户 SSH 授权节点: %w", err)
	}
	defer rows.Close()
	out := make([]uuid.UUID, 0)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: 扫描用户 SSH 授权节点: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历用户 SSH 授权节点: %w", err)
	}
	return out, nil
}

// UsersByIDs 批量读取用户（快照生成用；按 ID 排序）。ids 为空返回空切片。
func (s *Store) UsersByIDs(ctx context.Context, ids []uuid.UUID) ([]User, error) {
	if len(ids) == 0 {
		return []User{}, nil
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+userColumns+` FROM users WHERE id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return nil, fmt.Errorf("store: 批量读取用户: %w", err)
	}
	defer rows.Close()
	out := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 扫描用户: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历用户: %w", err)
	}
	return out, nil
}
