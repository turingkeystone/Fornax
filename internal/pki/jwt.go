package pki

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// 注册及恢复 JWT（设计 §3.1/§3.2）：HS256、有效期 120 秒、用途区分
//（register/recover）、jti 一次性。Agent 以节点 JWT Key 自行签发（F10），
// Controller 核验后经 store.ConsumeJWT(Tx) 原子消费 jti（F07 与签发同事务）。
//
// 声明约定（与 F07 的请求核验约定，见 docs/specs/F06-pki.md）：
//   - node_id：节点稳定标识（UUID 字符串）；
//   - purpose：register / recover；
//   - csr_sha256：CSR DER 字节（csr.Raw）SHA-256 摘要的 hex 编码（可空，
//     注册/恢复请求均须绑定，由 F07 在请求层比对）；
//   - jti / iat / nbf / exp：一次性标识与时间声明，exp - iat 恰为 120 秒。

// NodeTokenClaims 为注册/恢复令牌声明。
type NodeTokenClaims struct {
	NodeID    string `json:"node_id"`
	Purpose   string `json:"purpose"`
	CSRSHA256 string `json:"csr_sha256,omitempty"`
	jwt.RegisteredClaims
}

// IssueTokenParams 为令牌签发输入。
type IssueTokenParams struct {
	NodeID  uuid.UUID
	Purpose store.JWTPurpose
	// CSRDigest 为 CSR DER 的 SHA-256 摘要（32 字节，可空）。
	CSRDigest []byte
	// Now 为签发时刻；零值取 time.Now()。
	Now time.Time
}

// IssueNodeToken 以节点 JWT Key（32 字节）签发 HS256 令牌（有效期固定 120 秒）。
func IssueNodeToken(key []byte, p IssueTokenParams) (string, error) {
	if len(key) != MasterKeySize {
		return "", fmt.Errorf("pki: 节点 JWT Key 须为 %d 字节", MasterKeySize)
	}
	if !p.Purpose.Valid() {
		return "", fmt.Errorf("pki: 未知令牌用途 %q", p.Purpose)
	}
	if p.NodeID == uuid.Nil {
		return "", fmt.Errorf("pki: 令牌节点标识不能为空")
	}
	if len(p.CSRDigest) != 0 && len(p.CSRDigest) != 32 {
		return "", fmt.Errorf("pki: CSR 摘要须为 32 字节")
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	claims := NodeTokenClaims{
		NodeID:  p.NodeID.String(),
		Purpose: string(p.Purpose),
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(TokenTTL)),
		},
	}
	if len(p.CSRDigest) > 0 {
		claims.CSRSHA256 = hex.EncodeToString(p.CSRDigest)
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		return "", fmt.Errorf("pki: 签发令牌: %w", err)
	}
	return token, nil
}

// VerifyNodeToken 核验令牌：算法限定 HS256、签名（节点 JWT Key）、
// 有效期（exp 必需、iat 不得在未来）、用途、节点标识与 jti 存在性，
// 且 exp - iat 不得超过 120 秒（拒绝长有效期令牌）。
// now 参数便于测试注入；零值取 time.Now()。
// jti 一次性消费不在本函数内：调用方经 store.ConsumeJWT(Tx) 原子消费。
func VerifyNodeToken(key []byte, token string, purpose store.JWTPurpose, now time.Time) (*NodeTokenClaims, error) {
	if len(key) != MasterKeySize {
		return nil, fmt.Errorf("pki: 节点 JWT Key 须为 %d 字节", MasterKeySize)
	}
	if !purpose.Valid() {
		return nil, fmt.Errorf("pki: 未知令牌用途 %q", purpose)
	}
	if now.IsZero() {
		now = time.Now()
	}
	claims := &NodeTokenClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return key, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	if err != nil {
		switch {
		case errors.Is(err, jwt.ErrTokenExpired):
			return nil, fmt.Errorf("%w: %v", ErrJWTExpired, err)
		case errors.Is(err, jwt.ErrTokenSignatureInvalid):
			return nil, fmt.Errorf("%w: %v", ErrJWTSignature, err)
		default:
			return nil, fmt.Errorf("%w: %v", ErrJWTMalformed, err)
		}
	}
	if claims.Purpose != string(purpose) {
		return nil, fmt.Errorf("%w: 令牌 %q，请求 %q", ErrJWTPurpose, claims.Purpose, purpose)
	}
	if _, err := uuid.Parse(claims.NodeID); err != nil {
		return nil, fmt.Errorf("%w: node_id 非法", ErrJWTMalformed)
	}
	if claims.ID == "" || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return nil, fmt.Errorf("%w: 缺少 jti/iat/exp", ErrJWTMalformed)
	}
	if claims.ExpiresAt.Sub(claims.IssuedAt.Time) > TokenTTL {
		return nil, fmt.Errorf("%w: 有效期超过 %v", ErrJWTMalformed, TokenTTL)
	}
	return claims, nil
}
