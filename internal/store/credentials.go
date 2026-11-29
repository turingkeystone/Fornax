package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 本文件提供凭据登记（F06）的存储层：ca_material / certificates /
// node_jwt_keys / jwt_consumptions（F02 迁移 00002 已建表，本功能不改迁移）。
// 加密、x509 签发与 JWT 核验逻辑在 internal/pki；本文件只做登记与事务。
// 加密字段只存密文与密钥版本，任何位置不写明文密钥。

// CertificateKind 为 certificates.kind 枚举（设计 §3.1）。
type CertificateKind string

const (
	CertificateCA               CertificateKind = "ca"
	CertificateControllerServer CertificateKind = "controller_server"
	CertificateGatewayClient    CertificateKind = "gateway_client"
)

// CertificateStatus 为 certificates.status 枚举。
type CertificateStatus string

const (
	CertActive     CertificateStatus = "active"
	CertRevoked    CertificateStatus = "revoked"
	CertSuperseded CertificateStatus = "superseded"
	CertExpired    CertificateStatus = "expired"
)

// JWTPurpose 为注册/恢复令牌用途（jwt_consumptions.purpose，设计 §3.2）。
type JWTPurpose string

const (
	JWTRegister JWTPurpose = "register"
	JWTRecover  JWTPurpose = "recover"
)

// Valid 报告用途是否为已知枚举值。
func (p JWTPurpose) Valid() bool { return p == JWTRegister || p == JWTRecover }

// 节点 JWT Key 状态（node_jwt_keys.status）。
const (
	NodeKeyActive     = "active"
	NodeKeyRevoked    = "revoked"
	NodeKeySuperseded = "superseded"
)

// ErrCAMaterialExists 表示 ca_material 单行登记已存在（并发首装冲突），
// 调用方应改走加载路径。
var ErrCAMaterialExists = errors.New("store: CA 材料已登记")

// CAMaterial 对应 ca_material 单行表（设计 §3.1：首装生成并持久保存）。
type CAMaterial struct {
	CertificatePEM       string
	EncryptedPrivateKey  []byte
	EncryptionKeyVersion string
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// Certificate 对应 certificates 表一行（证书登记，设计 §3.1/§3.2）。
type Certificate struct {
	ID                uuid.UUID
	Kind              CertificateKind
	SerialNumber      string
	FingerprintSHA256 string
	Subject           string
	NodeID            *uuid.UUID
	NotBefore         time.Time
	NotAfter          time.Time
	PEM               string
	Status            CertificateStatus
	RevocationReason  *string
	RevokedAt         *time.Time
	IssuedAt          time.Time
	CreatedAt         time.Time
}

// InsertCertificateParams 为证书登记输入（签发方计算 serial/fingerprint/有效期）。
type InsertCertificateParams struct {
	Kind              CertificateKind
	SerialNumber      string
	FingerprintSHA256 string
	Subject           string
	NodeID            *uuid.UUID
	NotBefore         time.Time
	NotAfter          time.Time
	PEM               string
}

// NodeJWTKey 对应 node_jwt_keys 表一行（每节点独立 256 位密钥的加密登记）。
type NodeJWTKey struct {
	ID                   uuid.UUID
	NodeID               uuid.UUID
	KeyVersion           int
	EncryptedKey         []byte
	EncryptionKeyVersion string
	Status               string
	CreatedAt            time.Time
	RevokedAt            *time.Time
}

const certificateColumns = `id, kind, serial_number, fingerprint_sha256, subject,
	node_id, not_before, not_after, pem, status, revocation_reason, revoked_at,
	issued_at, created_at`

func scanCertificate(row pgx.Row) (*Certificate, error) {
	var c Certificate
	err := row.Scan(&c.ID, &c.Kind, &c.SerialNumber, &c.FingerprintSHA256, &c.Subject,
		&c.NodeID, &c.NotBefore, &c.NotAfter, &c.PEM, &c.Status, &c.RevocationReason,
		&c.RevokedAt, &c.IssuedAt, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// LoadCAMaterial 读取 CA 信任材料；未登记返回 ErrNotFound。
func (s *Store) LoadCAMaterial(ctx context.Context) (*CAMaterial, error) {
	var m CAMaterial
	err := s.pool.QueryRow(ctx, `
		SELECT certificate_pem, encrypted_private_key, encryption_key_version, created_at, updated_at
		FROM ca_material WHERE id`).
		Scan(&m.CertificatePEM, &m.EncryptedPrivateKey, &m.EncryptionKeyVersion, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 读取 CA 材料: %w", err)
	}
	return &m, nil
}

// SaveCAMaterial 在单个事务内持久化 CA 材料并登记 CA 证书（首装原子性）。
// ca_material 已存在时返回 ErrCAMaterialExists（并发首装由调用方改走加载路径）。
func (s *Store) SaveCAMaterial(ctx context.Context, certificatePEM string, encryptedKey []byte, keyVersion string, cert InsertCertificateParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: 开启 CA 首装事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, `
		INSERT INTO ca_material (certificate_pem, encrypted_private_key, encryption_key_version)
		VALUES ($1, $2, $3)`, certificatePEM, encryptedKey, keyVersion)
	if err != nil {
		if isUniqueViolation(err, "ca_material_pkey") {
			return ErrCAMaterialExists
		}
		return fmt.Errorf("store: 写入 CA 材料: %w", err)
	}
	if _, err := insertCertificateTx(ctx, tx, cert); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: 提交 CA 首装事务: %w", err)
	}
	return nil
}

// ReplaceCAMaterial 在单个事务内原子替换 CA 信任根（F22，设计 §10.2 管理员
// 安排信任根轮换）：
//   - 更新 ca_material 单行（显式 updated_at，表无触发器）；
//   - 旧 active CA 登记置 superseded（留档，不删除）；
//   - 登记新 CA 证书（cert.Kind 必须为 ca）；
//   - 全部 active Gateway 客户端证书置 revoked（信任根替换后旧证书链无法通过
//     核验，节点须重新注册/恢复取得新证书；撤销使登记与实际信任一致）；
//   - 全部 active Controller 服务端证书置 superseded（下次启动重新签发，F06 §4）。
//
// 材料不存在返回 ErrNotFound（首装须走 SaveCAMaterial）；任一步失败整体回滚。
// 主密钥版本由调用方保证与既有一致（轮换信任根不轮换主密钥）。
func (s *Store) ReplaceCAMaterial(ctx context.Context, certificatePEM string, encryptedKey []byte, keyVersion string, cert InsertCertificateParams, gatewayRevokeReason string) (*Certificate, error) {
	if cert.Kind != CertificateCA {
		return nil, fmt.Errorf("store: CA 信任根替换仅适用于 ca，得到 %q", cert.Kind)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启 CA 信任根替换事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		UPDATE ca_material
		SET certificate_pem = $1, encrypted_private_key = $2, encryption_key_version = $3, updated_at = now()
		WHERE id`, certificatePEM, encryptedKey, keyVersion)
	if err != nil {
		return nil, fmt.Errorf("store: 更新 CA 材料: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	if _, err := tx.Exec(ctx, `
		UPDATE certificates SET status = 'superseded'
		WHERE kind = 'ca' AND status = 'active'`); err != nil {
		return nil, fmt.Errorf("store: 置旧 CA 登记为已替换: %w", err)
	}
	c, err := insertCertificateTx(ctx, tx, cert)
	if err != nil {
		return nil, err
	}
	var reasonPtr *string
	if gatewayRevokeReason != "" {
		reasonPtr = &gatewayRevokeReason
	}
	if _, err := tx.Exec(ctx, `
		UPDATE certificates SET status = 'revoked', revocation_reason = $1, revoked_at = now()
		WHERE kind = 'gateway_client' AND status = 'active'`, reasonPtr); err != nil {
		return nil, fmt.Errorf("store: 撤销旧信任根签发的客户端证书: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE certificates SET status = 'superseded'
		WHERE kind = 'controller_server' AND status = 'active'`); err != nil {
		return nil, fmt.Errorf("store: 置旧服务端证书为已替换: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交 CA 信任根替换事务: %w", err)
	}
	return c, nil
}

// InsertCertificate 原子登记一张证书（独立事务）。
func (s *Store) InsertCertificate(ctx context.Context, p InsertCertificateParams) (*Certificate, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启证书登记事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	c, err := insertCertificateTx(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交证书登记事务: %w", err)
	}
	return c, nil
}

// InsertCertificateTx 在调用方事务内登记证书，供 F07 把签发登记与
// jti 消费等写入放在同一事务（原子性由调用方事务保证）。
func (s *Store) InsertCertificateTx(ctx context.Context, tx pgx.Tx, p InsertCertificateParams) (*Certificate, error) {
	return insertCertificateTx(ctx, tx, p)
}

func insertCertificateTx(ctx context.Context, tx pgx.Tx, p InsertCertificateParams) (*Certificate, error) {
	c, err := scanCertificate(tx.QueryRow(ctx, `
		INSERT INTO certificates (kind, serial_number, fingerprint_sha256, subject,
			node_id, not_before, not_after, pem)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING `+certificateColumns,
		string(p.Kind), p.SerialNumber, p.FingerprintSHA256, p.Subject,
		p.NodeID, p.NotBefore, p.NotAfter, p.PEM))
	if err != nil {
		return nil, fmt.Errorf("store: 登记证书: %w", err)
	}
	return c, nil
}

// CertificateBySerial 按序列号读取证书登记；不存在返回 ErrNotFound。
func (s *Store) CertificateBySerial(ctx context.Context, serial string) (*Certificate, error) {
	c, err := scanCertificate(s.pool.QueryRow(ctx,
		`SELECT `+certificateColumns+` FROM certificates WHERE serial_number = $1`, serial))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询证书: %w", err)
	}
	return c, nil
}

// ActiveCertificateByKind 读取某类别最近签发的 active 证书（CA / Controller 服务端）；
// 不存在返回 ErrNotFound。
func (s *Store) ActiveCertificateByKind(ctx context.Context, kind CertificateKind) (*Certificate, error) {
	c, err := scanCertificate(s.pool.QueryRow(ctx,
		`SELECT `+certificateColumns+` FROM certificates
		WHERE kind = $1 AND status = 'active'
		ORDER BY issued_at DESC, id LIMIT 1`, string(kind)))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询有效证书: %w", err)
	}
	return c, nil
}

// RevokeCertificate 撤销登记：active → revoked（记录原因与时间）。
// 不存在返回 ErrNotFound；非 active 返回 ErrInvalidTransition。
func (s *Store) RevokeCertificate(ctx context.Context, serial string, reason string) error {
	var reasonPtr *string
	if reason != "" {
		reasonPtr = &reason
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE certificates SET status = 'revoked', revocation_reason = $2, revoked_at = now()
		WHERE serial_number = $1 AND status = 'active'`, serial, reasonPtr)
	if err != nil {
		return fmt.Errorf("store: 撤销证书: %w", err)
	}
	if tag.RowsAffected() == 0 {
		c, qerr := s.CertificateBySerial(ctx, serial)
		if errors.Is(qerr, ErrNotFound) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		return fmt.Errorf("%w: 证书当前 %s", ErrInvalidTransition, c.Status)
	}
	return nil
}

// ReplaceControllerServerCertificate 在单个事务内把既有 active 的 Controller
// 服务端证书置为 superseded 并登记新证书（自动续期的原子替换，设计 §3.1）。
func (s *Store) ReplaceControllerServerCertificate(ctx context.Context, p InsertCertificateParams) (*Certificate, error) {
	if p.Kind != CertificateControllerServer {
		return nil, fmt.Errorf("store: 原子替换仅适用于 controller_server，得到 %q", p.Kind)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启服务端证书替换事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE certificates SET status = 'superseded'
		WHERE kind = 'controller_server' AND status = 'active'`); err != nil {
		return nil, fmt.Errorf("store: 置旧服务端证书为已替换: %w", err)
	}
	c, err := insertCertificateTx(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交服务端证书替换事务: %w", err)
	}
	return c, nil
}

const nodeJWTKeyColumns = `id, node_id, key_version, encrypted_key, encryption_key_version,
	status, created_at, revoked_at`

func scanNodeJWTKey(row pgx.Row) (*NodeJWTKey, error) {
	var k NodeJWTKey
	err := row.Scan(&k.ID, &k.NodeID, &k.KeyVersion, &k.EncryptedKey,
		&k.EncryptionKeyVersion, &k.Status, &k.CreatedAt, &k.RevokedAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// InsertNodeJWTKey 登记节点 JWT Key（加密密文 + 密钥版本，独立事务）。
// 每节点至多一个 active（部分唯一索引 uq_node_jwt_keys_active）。
func (s *Store) InsertNodeJWTKey(ctx context.Context, nodeID uuid.UUID, keyVersion int, encryptedKey []byte, encKeyVersion string) (*NodeJWTKey, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启 JWT Key 登记事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	k, err := InsertNodeJWTKeyTx(ctx, tx, nodeID, keyVersion, encryptedKey, encKeyVersion)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交 JWT Key 登记事务: %w", err)
	}
	return k, nil
}

// InsertNodeJWTKeyTx 在调用方事务内登记节点 JWT Key，供 F07 把节点登记与
// 密钥生成合并为单事务（原子性由调用方事务保证）。
// 唯一冲突（uq_node_jwt_keys_version / uq_node_jwt_keys_active）返回
// ErrResourceConflict（冲突键 node-jwt-key:<节点 ID>），事务由调用方回滚。
func InsertNodeJWTKeyTx(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID, keyVersion int, encryptedKey []byte, encKeyVersion string) (*NodeJWTKey, error) {
	k, err := scanNodeJWTKey(tx.QueryRow(ctx, `
		INSERT INTO node_jwt_keys (node_id, key_version, encrypted_key, encryption_key_version)
		VALUES ($1, $2, $3, $4)
		RETURNING `+nodeJWTKeyColumns, nodeID, keyVersion, encryptedKey, encKeyVersion))
	if err != nil {
		if isUniqueViolation(err, "uq_node_jwt_keys_version") || isUniqueViolation(err, "uq_node_jwt_keys_active") {
			return nil, &conflictError{keys: []string{"node-jwt-key:" + nodeID.String()}}
		}
		return nil, fmt.Errorf("store: 登记节点 JWT Key: %w", err)
	}
	return k, nil
}

// ActiveNodeJWTKey 读取节点当前 active 的 JWT Key 登记；不存在返回 ErrNotFound。
func (s *Store) ActiveNodeJWTKey(ctx context.Context, nodeID uuid.UUID) (*NodeJWTKey, error) {
	k, err := scanNodeJWTKey(s.pool.QueryRow(ctx,
		`SELECT `+nodeJWTKeyColumns+` FROM node_jwt_keys WHERE node_id = $1 AND status = 'active'`, nodeID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: 查询节点 JWT Key: %w", err)
	}
	return k, nil
}

// RotateNodeJWTKey 在单个事务内轮换节点 JWT Key：既有 active 置为 superseded，
// 登记 key_version = max+1 的新 active 密钥。无 active 时也可登记（管理员恢复场景）。
// 并发轮换由 UNIQUE(node_id, key_version) 兜底，冲突方整体回滚并返回
// ErrResourceConflict（冲突键 node-jwt-key:<节点 ID>）。
func (s *Store) RotateNodeJWTKey(ctx context.Context, nodeID uuid.UUID, encryptedKey []byte, encKeyVersion string) (*NodeJWTKey, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: 开启 JWT Key 轮换事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var nextVersion int
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(max(key_version), 0) + 1 FROM node_jwt_keys WHERE node_id = $1`,
		nodeID).Scan(&nextVersion); err != nil {
		return nil, fmt.Errorf("store: 计算下一密钥版本: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE node_jwt_keys SET status = 'superseded'
		WHERE node_id = $1 AND status = 'active'`, nodeID); err != nil {
		return nil, fmt.Errorf("store: 置旧 JWT Key 为已替换: %w", err)
	}
	k, err := scanNodeJWTKey(tx.QueryRow(ctx, `
		INSERT INTO node_jwt_keys (node_id, key_version, encrypted_key, encryption_key_version)
		VALUES ($1, $2, $3, $4)
		RETURNING `+nodeJWTKeyColumns, nodeID, nextVersion, encryptedKey, encKeyVersion))
	if err != nil {
		if isUniqueViolation(err, "uq_node_jwt_keys_version") || isUniqueViolation(err, "uq_node_jwt_keys_active") {
			return nil, &conflictError{keys: []string{"node-jwt-key:" + nodeID.String()}}
		}
		return nil, fmt.Errorf("store: 登记轮换 JWT Key: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: 提交 JWT Key 轮换事务: %w", err)
	}
	return k, nil
}

// RevokeActiveNodeJWTKey 撤销节点当前 active 的 JWT Key（管理员撤销，设计 §3.1）。
// 无 active 密钥返回 ErrNotFound。
func (s *Store) RevokeActiveNodeJWTKey(ctx context.Context, nodeID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE node_jwt_keys SET status = 'revoked', revoked_at = now()
		WHERE node_id = $1 AND status = 'active'`, nodeID)
	if err != nil {
		return fmt.Errorf("store: 撤销节点 JWT Key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeJWT 原子消费一次性 jti（独立事务）：首次消费返回 true，
// 已消费返回 false（重放拒绝，设计 §3.2）。
func (s *Store) ConsumeJWT(ctx context.Context, jti string, nodeID uuid.UUID, purpose JWTPurpose, expiresAt time.Time) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("store: 开启 jti 消费事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	first, err := ConsumeJWTTx(ctx, tx, jti, nodeID, purpose, expiresAt)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("store: 提交 jti 消费事务: %w", err)
	}
	return first, nil
}

// ConsumeJWTTx 在调用方事务内消费 jti（INSERT ... ON CONFLICT DO NOTHING），
// 供 F07 把消费与签发登记放在同一事务：事务回滚则消费不落库。
// 首次消费返回 true；jti 已存在返回 false。
func ConsumeJWTTx(ctx context.Context, tx pgx.Tx, jti string, nodeID uuid.UUID, purpose JWTPurpose, expiresAt time.Time) (bool, error) {
	if jti == "" {
		return false, fmt.Errorf("store: jti 不能为空")
	}
	if !purpose.Valid() {
		return false, fmt.Errorf("store: 未知令牌用途 %q", purpose)
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO jwt_consumptions (jti, node_id, purpose, expires_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (jti) DO NOTHING`, jti, nodeID, string(purpose), expiresAt)
	if err != nil {
		return false, fmt.Errorf("store: 消费 jti: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
