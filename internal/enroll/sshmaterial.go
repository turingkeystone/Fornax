package enroll

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/turingkeystone/fornax/internal/store"
)

// 节点 SSH Client 公钥登记（设计 §9.1，任务 F20）：Gateway Agent 首次引导
// 生成节点 SSH Client 密钥对，私钥写入本节点 Warpgate 配置目录（仅 Warpgate
// 持有），公钥经管理 mTLS 入口（POST /node/v1/ssh-material，当前客户端证书
// 身份）登记到 node_ssh_material。受管 LXC 创建时由分发富化注入该公钥
// （internal/nodehub），Executor 写入 authorized_keys（F12）。
//
// 本端点只登记公钥（平台不持有私钥）；按节点幂等 upsert（重跑引导复用既有
// 密钥并重新登记）。公钥材料合法性在此核验（与 Executor/富化同款白名单，
// F12 规格 §7），指纹由服务端从公钥材料计算（不信任客户端报送值）。

// ErrSSHKeyInvalid 表示节点 SSH Client 公钥材料非法（HTTP 400）。
var ErrSSHKeyInvalid = fmt.Errorf("enroll: 节点 SSH 公钥非法")

// nodeSSHKeyTypeRE 为节点 SSH 公钥类型白名单（authorized_keys 单行，拒绝
// options 前缀/换行/控制字符，防注入；与 internal/executor、internal/nodehub
// 同款口径，F12 规格 §7——三处须同步）。
var nodeSSHKeyTypeRE = regexp.MustCompile(`^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$`)

// parseNodeSSHKey 解析并规整节点 SSH Client 公钥：单行 <类型> <base64> [注释]，
// 类型白名单 + blob 经 x/crypto/ssh 可解析；返回规整行（<类型> <base64>，去
// 注释/options）与 SHA256 指纹（ssh.FingerprintSHA256 口径）。
func parseNodeSSHKey(line string) (canonical, fingerprint string, err error) {
	if line == "" || strings.ContainsAny(line, "\r\n\x00") {
		return "", "", fmt.Errorf("%w: 须为单行公钥", ErrSSHKeyInvalid)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || len(fields) > 3 {
		return "", "", fmt.Errorf("%w: 格式须为 <类型> <base64> [注释]", ErrSSHKeyInvalid)
	}
	if !nodeSSHKeyTypeRE.MatchString(fields[0]) {
		return "", "", fmt.Errorf("%w: 类型不在白名单（拒绝 options 前缀）", ErrSSHKeyInvalid)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
	if err != nil {
		return "", "", fmt.Errorf("%w: 公钥材料无法解析", ErrSSHKeyInvalid)
	}
	canonical = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return canonical, ssh.FingerprintSHA256(pub), nil
}

// RegisterSSHMaterial 登记节点 SSH Client 公钥（管理 mTLS 入口，身份由门控
// 每请求复核）。nodeID 为门控注入的当前客户端证书身份（调用方须核验请求
// node_id 与之一致）。公钥经 parseNodeSSHKey 核验规整，指纹服务端计算，
// 按节点幂等 upsert（store.RegisterNodeSSHClientKey）。节点不存在返回
// store.ErrNotFound。登记不触发 SSH 快照刷新（节点 Client 公钥用于实例创建
// 富化，不入 SSH 期望快照内容，F15）。
func (s *Service) RegisterSSHMaterial(ctx context.Context, nodeID uuid.UUID, publicKey string) (string, error) {
	canonical, fingerprint, err := parseNodeSSHKey(publicKey)
	if err != nil {
		return "", err
	}
	if err := s.st.RegisterNodeSSHClientKey(ctx, nodeID, canonical, fingerprint); err != nil {
		return "", err
	}
	// F18：节点 SSH 材料登记节点侧运维事件审计（操作者空，mTLS 身份核验）。
	s.recordAudit(ctx, store.AuditEvent{
		NodeID: &nodeID, TargetKind: "node", TargetID: &nodeID,
		Action: store.AuditNodeSSHMaterial, AuthorizationResult: store.AuditAuthNotApplicable,
		Details: sshMaterialAuditDetails(fingerprint),
	})
	return fingerprint, nil
}

// sshMaterialAuditDetails 审计摘要：只携带公钥指纹（标识），不含公钥材料/私钥。
func sshMaterialAuditDetails(fingerprint string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"client_key_fingerprint": fingerprint})
	return b
}
