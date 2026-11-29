// Package enroll 实现节点注册/续期/恢复（设计 §3.2，任务 F07）：
//
//   - 注册（enrollment 入口，仅服务端 TLS）：Agent 提交 CSR + 绑定 CSR SHA-256
//     摘要的短期 JWT（HS256，120 秒，F06）；Controller 核验节点及密钥状态、
//     令牌用途与时效、CSR 签名与摘要，原子登记并消费 JWT 一次性标识（jti），
//     签发使用登记节点身份的客户端证书。
//   - 恢复（enrollment 入口，purpose=recover）：证书过期后仍获授权的节点可用
//     JWT 自动恢复；旧证书仍有效时须管理员批准记录（一次性），签发时撤销旧证书。
//   - 续期（管理 mTLS 入口）：以有效客户端证书身份提交新 CSR，核验并登记新证书；
//     重叠期旧证书保持 active 自然到期（Agent 侧原子切换在 F10）。
//   - 连接门控：管理入口 RequireAnyClientCert + CA 链 + VerifyPeerCertificate
//     核验（链/用途/有效期/登记/撤销/禁用），每请求复核当前身份；
//     状态变化事件钩子供 F08/F09 关断现存管理连接。
//   - 管理员 API（platform_admin，F04 授权）：节点登记（返回一次性配置包）、
//     列表/详情/启用禁用、JWT Key 轮换、证书查询/撤销、恢复批准。
//
// 注册/恢复 TLS 入口与管理 mTLS 入口分开（cmd/controller 双监听）；
// gRPC 管理流在 F08，Agent 侧逻辑在 F10，对账在 F09，均不在本包范围。
// 签发/核验/JWT/加密函数复用 internal/pki（F06），登记复用 internal/store。
package enroll

import "errors"

var (
	// ErrInvalid 表示请求参数非法（节点名、状态取值等）。
	ErrInvalid = errors.New("enroll: 请求参数非法")

	// ErrCSRMalformed 表示 CSR PEM 无法解析。
	ErrCSRMalformed = errors.New("enroll: CSR PEM 非法")

	// ErrJWTKeyUnavailable 表示节点无可用 JWT Key（未生成/已撤销/解密失败）。
	// 基础设施故障（DB/上下文）不归入本哨兵，原样返回映射 500（规格 §4.1）。
	ErrJWTKeyUnavailable = errors.New("enroll: 节点无可用 JWT Key")

	// ErrTokenNodeMismatch 表示令牌 node_id 声明与请求节点标识不符。
	ErrTokenNodeMismatch = errors.New("enroll: 令牌节点标识与请求不符")

	// ErrCSRBinding 表示 CSR DER 摘要与令牌 csr_sha256 声明不符（含声明缺失）。
	ErrCSRBinding = errors.New("enroll: CSR 摘要与令牌绑定不符")

	// ErrApprovalRequired 表示旧证书仍有效但无待消费的管理员恢复批准。
	ErrApprovalRequired = errors.New("enroll: 恢复需管理员批准")
)
