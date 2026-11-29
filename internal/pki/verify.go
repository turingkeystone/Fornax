package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// VerifyGatewayCertificate 核验 Gateway 客户端证书（设计 §3.2：建立及维持
// 管理连接时核验证书链、用途、有效期、节点登记和撤销状态），供 F07/F08 门控调用：
//  1. 身份编码：URI SAN/CN 提取节点稳定标识；
//  2. 链 + 有效期 + EKU clientAuth：x509.Verify（单层 CA，无中间证书）；
//  3. 登记状态：certificates 按 serial 登记且指纹一致，active 之外的状态拒绝
//     （revoked → ErrCertRevoked；superseded/expired → ErrCertInactive）；
//  4. 节点登记与启用状态：不存在拒绝，disabled → ErrNodeDisabled。
//
// 全部通过返回节点摘要。now 参数便于测试注入；运行期传 time.Now()。
func (ca *CA) VerifyGatewayCertificate(ctx context.Context, st *store.Store, leaf *x509.Certificate, now time.Time) (store.Node, error) {
	nodeID, err := ParseGatewayIdentity(leaf)
	if err != nil {
		return store.Node{}, err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       ca.CertPool(),
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return store.Node{}, fmt.Errorf("pki: 客户端证书链核验失败: %w", err)
	}
	if err := ca.checkRegistration(ctx, st, leaf, &nodeID); err != nil {
		return store.Node{}, err
	}
	node, err := st.NodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// 节点未登记属证书状态问题（门控映射 401），非基础设施故障。
			return store.Node{}, fmt.Errorf("pki: 节点登记核验: %w", err)
		}
		return store.Node{}, fmt.Errorf("%w: 节点登记核验: %w", ErrInfrastructure, err)
	}
	if node.State != "enabled" {
		return store.Node{}, ErrNodeDisabled
	}
	return node, nil
}

// VerifyServerCertificate 核验 Controller 服务端证书（链 + 有效期 +
// EKU serverAuth + DNS 名称 + 登记状态），供 Agent 侧与测试使用。
func (ca *CA) VerifyServerCertificate(ctx context.Context, st *store.Store, leaf *x509.Certificate, dnsName string, now time.Time) error {
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       ca.CertPool(),
		DNSName:     dnsName,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("pki: 服务端证书链核验失败: %w", err)
	}
	return ca.checkRegistration(ctx, st, leaf, nil)
}

// checkRegistration 核验证书登记：serial 登记存在、指纹一致、状态 active、
// （客户端证书）登记节点与证书身份一致。
func (ca *CA) checkRegistration(ctx context.Context, st *store.Store, leaf *x509.Certificate, nodeID *uuid.UUID) error {
	rec, err := st.CertificateBySerial(ctx, leaf.SerialNumber.String())
	if errors.Is(err, store.ErrNotFound) {
		return ErrCertNotRegistered
	}
	if err != nil {
		// 基础设施故障（DB/上下文）标记后返回，门控据此映射 500 而非 401
		//（F07 规格 §4.1；内层错误链保留）。
		return fmt.Errorf("%w: 查询证书登记: %w", ErrInfrastructure, err)
	}
	if rec.FingerprintSHA256 != FingerprintSHA256(leaf.Raw) {
		return fmt.Errorf("%w: 登记指纹不符", ErrCertNotRegistered)
	}
	switch rec.Status {
	case store.CertActive:
	case store.CertRevoked:
		return ErrCertRevoked
	default:
		return fmt.Errorf("%w: 当前 %s", ErrCertInactive, rec.Status)
	}
	if nodeID != nil && (rec.NodeID == nil || *rec.NodeID != *nodeID) {
		return fmt.Errorf("%w: 登记节点不符", ErrIdentityMismatch)
	}
	return nil
}
