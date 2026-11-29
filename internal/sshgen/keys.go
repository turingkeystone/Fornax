package sshgen

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/turingkeystone/fornax/internal/store"
)

// 用户公钥自助管理（设计 §9.1：用户客户端持有私钥，平台向 Warpgate 同步
// 用户公钥）。登记/撤销即时触发受影响节点快照刷新（撤销即时性，§9.2）。
// 解析/指纹用 golang.org/x/crypto/ssh（官方扩展库，ParseAuthorizedKey /
// MarshalAuthorizedKey / FingerprintSHA256，v0.58.0 源码核对）。

// userKeyTypeRE 为用户公钥类型白名单（拒绝 options 前缀/ssh-dss（DSA 已弃用）/
// 换行与控制字符，防注入；与节点公钥白名单同源，F12 规格 §7）。
var userKeyTypeRE = regexp.MustCompile(`^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$`)

// ErrInvalidKey 表示公钥材料非法（HTTP 400，reason invalid_public_key）。
var ErrInvalidKey = errors.New("sshgen: 公钥非法")

// parseUserKey 解析并规整用户公钥：单行 <类型> <base64> [注释]，
// 类型白名单 + blob 可解析；返回规整行（不含注释/options）与 SHA256 指纹。
func parseUserKey(line string) (canonical, fingerprint string, err error) {
	if line == "" || strings.ContainsAny(line, "\r\n\x00") {
		return "", "", fmt.Errorf("%w: 须为单行公钥", ErrInvalidKey)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || len(fields) > 3 {
		return "", "", fmt.Errorf("%w: 格式须为 <类型> <base64> [注释]", ErrInvalidKey)
	}
	if !userKeyTypeRE.MatchString(fields[0]) {
		return "", "", fmt.Errorf("%w: 类型不在白名单（拒绝 options 前缀与弱算法）", ErrInvalidKey)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fields[0] + " " + fields[1]))
	if err != nil {
		return "", "", fmt.Errorf("%w: 公钥材料无法解析", ErrInvalidKey)
	}
	canonical = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return canonical, ssh.FingerprintSHA256(pub), nil
}

// AddKey 登记本人公钥并即时刷新受影响节点快照。指纹重复（含他人/已撤销
// 同材料）返回 store.ErrResourceConflict。快照刷新失败仅记录（公钥已落库，
// 后续触发点/重连对账兜底）。
func (s *Service) AddKey(ctx context.Context, userID uuid.UUID, publicKey, comment string) (*store.UserSSHKey, error) {
	canonical, fingerprint, err := parseUserKey(publicKey)
	if err != nil {
		return nil, err
	}
	// 拒绝全部控制字符（复查 M5：规格 §9 无控制字符；C0/DEL/C1，
	// 防标签终端转义注入），长度口径维持字节计（S2 建议项未动）。
	if len(comment) > 128 || strings.ContainsFunc(comment, unicode.IsControl) {
		return nil, fmt.Errorf("%w: 标签须 ≤128 字符且不含控制字符", ErrInvalidKey)
	}
	key, err := s.st.CreateUserSSHKey(ctx, userID, canonical, fingerprint, comment)
	if err != nil {
		return nil, err
	}
	if err := s.RefreshUserNodes(ctx, userID); err != nil {
		s.log.ErrorContext(ctx, "公钥登记后快照刷新失败", "user_id", userID, "error", err)
	}
	return key, nil
}

// RevokeKey 撤销本人有效公钥并即时刷新受影响节点快照（撤销即时触发，
// 设计 §9.2）。不存在/非本人/已撤销返回 store.ErrNotFound。
func (s *Service) RevokeKey(ctx context.Context, userID, keyID uuid.UUID) error {
	if err := s.st.RevokeUserSSHKey(ctx, keyID, userID); err != nil {
		return err
	}
	if err := s.RefreshUserNodes(ctx, userID); err != nil {
		s.log.ErrorContext(ctx, "公钥撤销后快照刷新失败", "user_id", userID, "error", err)
	}
	return nil
}

// ListKeys 列出本人全部公钥（含已撤销）。
func (s *Service) ListKeys(ctx context.Context, userID uuid.UUID) ([]store.UserSSHKey, error) {
	return s.st.ListUserSSHKeys(ctx, userID)
}
