package pki

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/store"
)

// CredentialService 管理节点 JWT Key 的生命周期（设计 §3.1：每节点独立
// 256 位随机密钥，长期使用，管理员撤销/轮换）。密钥以主密钥加密后登记，
// 明文只在生成/轮换时返回一次（供管理员配置包，F07），绝不入库、不入日志。
type CredentialService struct {
	st  *store.Store
	enc *Encryptor
}

// NewCredentialService 构造凭据服务。
func NewCredentialService(st *store.Store, enc *Encryptor) (*CredentialService, error) {
	if st == nil || enc == nil {
		return nil, fmt.Errorf("pki: CredentialService 需要 store 与加密器")
	}
	return &CredentialService{st: st, enc: enc}, nil
}

// CreateNodeJWTKey 为节点生成首个 JWT Key（key_version=1）并加密登记，
// 返回明文密钥（仅此次返回）。节点已有 active 密钥时拒绝（应走轮换），
// 返回 store.ErrResourceConflict；并发由唯一约束兜底（同归类）。
func (s *CredentialService) CreateNodeJWTKey(ctx context.Context, nodeID uuid.UUID) ([]byte, *store.NodeJWTKey, error) {
	if _, err := s.st.ActiveNodeJWTKey(ctx, nodeID); err == nil {
		return nil, nil, fmt.Errorf("%w: 节点已有有效 JWT Key，请使用轮换", store.ErrResourceConflict)
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, nil, err
	}
	tx, err := s.st.Pool().Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: 开启 JWT Key 生成事务: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	key, rec, err := s.CreateNodeJWTKeyTx(ctx, tx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, fmt.Errorf("pki: 提交 JWT Key 生成事务: %w", err)
	}
	return key, rec, nil
}

// CreateNodeJWTKeyTx 在调用方事务内为节点生成并登记首个 JWT Key（key_version=1），
// 返回明文密钥（仅此次返回）。供 F07 把节点登记与密钥生成合并为单事务：
// 新节点无既有密钥，不做 active 预检（独立路径 CreateNodeJWTKey 保留预检，
// 并发由部分唯一索引 uq_node_jwt_keys_active 兜底）。
func (s *CredentialService) CreateNodeJWTKeyTx(ctx context.Context, tx pgx.Tx, nodeID uuid.UUID) ([]byte, *store.NodeJWTKey, error) {
	key, err := randomKey()
	if err != nil {
		return nil, nil, err
	}
	sealed, err := s.enc.Seal(key)
	if err != nil {
		return nil, nil, err
	}
	rec, err := store.InsertNodeJWTKeyTx(ctx, tx, nodeID, 1, sealed, s.enc.KeyVersion())
	if err != nil {
		return nil, nil, err
	}
	return key, rec, nil
}

// ActiveNodeJWTKey 读取并解密节点当前 active 的 JWT Key（供令牌签发/核验）。
// 无 active 密钥返回 store.ErrNotFound；密钥版本不符或解密失败返回错误；
// 数据库/上下文故障以 ErrInfrastructure 标记（调用方映射 500，F07 规格 §4.1）。
func (s *CredentialService) ActiveNodeJWTKey(ctx context.Context, nodeID uuid.UUID) ([]byte, error) {
	rec, err := s.st.ActiveNodeJWTKey(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		// store 层非 ErrNotFound 错误均为基础设施故障（查询失败/超时/取消），
		// 标记后透传，与凭据状态错误（版本不符/解密失败/长度非法）区分。
		return nil, fmt.Errorf("%w: %w", ErrInfrastructure, err)
	}
	if rec.EncryptionKeyVersion != s.enc.KeyVersion() {
		return nil, fmt.Errorf("pki: JWT Key 密钥版本 %q 与当前主密钥版本 %q 不符",
			rec.EncryptionKeyVersion, s.enc.KeyVersion())
	}
	key, err := s.enc.Open(rec.EncryptedKey)
	if err != nil {
		return nil, err
	}
	if len(key) != MasterKeySize {
		return nil, fmt.Errorf("pki: JWT Key 长度非法")
	}
	return key, nil
}

// RotateNodeJWTKey 轮换节点 JWT Key：旧 active 置 superseded，登记新版本
// active 密钥（同一事务），返回新明文密钥（仅此次返回）。
func (s *CredentialService) RotateNodeJWTKey(ctx context.Context, nodeID uuid.UUID) ([]byte, *store.NodeJWTKey, error) {
	key, err := randomKey()
	if err != nil {
		return nil, nil, err
	}
	sealed, err := s.enc.Seal(key)
	if err != nil {
		return nil, nil, err
	}
	rec, err := s.st.RotateNodeJWTKey(ctx, nodeID, sealed, s.enc.KeyVersion())
	if err != nil {
		return nil, nil, err
	}
	return key, rec, nil
}

// RevokeNodeJWTKey 撤销节点当前 active 的 JWT Key（管理员撤销）。
// 无 active 密钥返回 store.ErrNotFound。
func (s *CredentialService) RevokeNodeJWTKey(ctx context.Context, nodeID uuid.UUID) error {
	return s.st.RevokeActiveNodeJWTKey(ctx, nodeID)
}

func randomKey() ([]byte, error) {
	key := make([]byte, MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("pki: 生成随机密钥: %w", err)
	}
	return key, nil
}
