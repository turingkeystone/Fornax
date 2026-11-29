// Package pki 实现中央控制面的私有信任体系与凭据管理（设计 §3.1/§3.2/§10.2，任务 F06）：
// 单层私有 CA 引导与一致性核验、Controller 服务端证书与 Gateway 客户端证书签发、
// 过半自动续期与 TLS 证书热替换、撤销与核验助手、节点 JWT Key 加密管理、
// HS256 注册/恢复令牌（120 秒）签发核验与一次性 jti 消费。
//
// 注册/续期/恢复的网络流程在 F07（internal/enroll），gRPC 管理通道在 F08；
// 本包只提供其所需的签发、核验与消费函数。凭据加密主密钥经配置注入
// （FNX_CREDENTIAL_MASTER_KEY），与数据库分别保管，绝不入库、不入日志。
package pki

import (
	"errors"
	"time"
)

// 凭据生命周期（设计 §3.1 表）。CA 按日历 10 年（AddDate(10,0,0)）；
// 服务端/客户端证书按固定天数。
const (
	CAValidityYears     = 10
	ServerCertValidity  = 90 * 24 * time.Hour
	GatewayCertValidity = 7 * 24 * time.Hour
	TokenTTL            = 120 * time.Second
	MasterKeySize       = 32 // 凭据加密主密钥与节点 JWT Key 均为 256 位
)

// DefaultRenewalCheckInterval 为服务端证书续期调度的默认检查周期。
// 过半阈值判定见 NeedsRenewal；检查周期只影响续期触发延迟，不影响阈值语义。
const DefaultRenewalCheckInterval = time.Hour

var (
	// ErrRecoveryRequired 表示 CA 信任材料缺失或不一致，须进入管理员恢复流程
	//（设计 §3.1/§10.2；恢复操作入口在 F22 完善）。绝不静默重建信任根。
	ErrRecoveryRequired = errors.New("pki: CA 信任材料缺失或不一致，需管理员恢复（F22）")

	// ErrMasterKeyMissing 表示未配置凭据加密主密钥（FNX_CREDENTIAL_MASTER_KEY），
	// 涉及加密的启动路径必须失败。
	ErrMasterKeyMissing = errors.New("pki: 缺少凭据加密主密钥（FNX_CREDENTIAL_MASTER_KEY）")

	// ErrMasterKeyInvalid 表示主密钥取值非法（须为 32 字节的 base64 或 hex 编码）。
	ErrMasterKeyInvalid = errors.New("pki: 凭据加密主密钥非法（须为 32 字节的 base64/hex 编码）")

	// ErrInfrastructure 表示凭据/证书核验依赖的基础设施（数据库读取、上下文
	// 超时/取消）故障，区别于凭据与证书状态错误：调用方应映射 500
	// internal_error 并记录日志（F07 规格 §4.1），不得归类为凭据状态问题。
	// 以 %w 叠加标记于原始错误链上，内层错误仍可 errors.Is/As 穿透。
	ErrInfrastructure = errors.New("pki: 核验基础设施故障")

	// ErrCertNotRegistered 表示证书未在平台登记（或登记指纹不符）。
	ErrCertNotRegistered = errors.New("pki: 证书未登记")

	// ErrCertRevoked 表示证书已被撤销。
	ErrCertRevoked = errors.New("pki: 证书已撤销")

	// ErrCertInactive 表示证书登记状态非 active（superseded/expired）。
	ErrCertInactive = errors.New("pki: 证书登记状态非 active")

	// ErrNodeDisabled 表示节点已禁用（设计 §3.2：禁用关闭相应管理连接）。
	ErrNodeDisabled = errors.New("pki: 节点已禁用")

	// ErrIdentityMismatch 表示证书身份编码与节点稳定标识不符。
	ErrIdentityMismatch = errors.New("pki: 证书身份与节点标识不符")

	// ErrCSRSignature 表示 CSR 签名核验失败。
	ErrCSRSignature = errors.New("pki: CSR 签名核验失败")

	// ErrCSRAlgorithm 表示 CSR 密钥或签名算法不符（须 ECDSA P-256 + SHA-256）。
	ErrCSRAlgorithm = errors.New("pki: CSR 须使用 ECDSA P-256 密钥与 ECDSAWithSHA256 签名")

	// ErrCSRIdentity 表示 CSR 身份绑定与登记节点不符。
	ErrCSRIdentity = errors.New("pki: CSR 身份绑定与节点标识不符")

	// ErrJWTExpired 表示令牌已过期。
	ErrJWTExpired = errors.New("pki: 令牌已过期")

	// ErrJWTSignature 表示令牌签名无效（含算法不符）。
	ErrJWTSignature = errors.New("pki: 令牌签名无效")

	// ErrJWTPurpose 表示令牌用途与请求不符（register/recover 区分）。
	ErrJWTPurpose = errors.New("pki: 令牌用途不符")

	// ErrJWTMalformed 表示令牌结构非法、必需声明缺失或有效期超过 120 秒。
	ErrJWTMalformed = errors.New("pki: 令牌非法或声明缺失")

	// ErrJWTReplayed 表示令牌一次性标识（jti）已被消费（重放拒绝）。
	ErrJWTReplayed = errors.New("pki: 令牌已被消费")
)
