package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// 节点 SSH Client Key 引导（设计 §9.1，任务 F20）：Gateway 首次初始化生成
// ed25519 密钥对并持久化——私钥写入本节点 Warpgate 密钥目录（共享卷
// <SSHKeyDir>/client-ed25519，Warpgate 启动时 ensure_client_keys 导入其数据库
// 作为默认 Client Key，目标认证 key_id 空即用此密钥，F14 §2）；公钥经管理
// mTLS 入口登记 Controller（node_ssh_material），受管 LXC 创建时注入。
//
// 私钥的持久保管方为 Warpgate（其数据卷）；Agent 为受控管理进程（设计 §4.1），
// 仅在引导时生成/读取该密钥用于置备与公钥登记。重复部署复用既有密钥文件
// （Warpgate 数据卷为事实来源），不重新生成（避免 LXC 注入公钥与 Warpgate
// 私钥失配）；公钥登记幂等（服务端 upsert）。

// sshClientKeyFile 为 Warpgate 导入的节点 SSH Client 私钥文件名（v0.30.4
// ensure_client_keys 识别 client-ed25519/client-rsa；本平台用 ed25519）。
const sshClientKeyFile = "client-ed25519"

// provisionSSHClientKey 置备节点 SSH Client 密钥并登记公钥。SSHKeyDir 空则
// 跳过（F10 既有行为）；非空时 registrar 必须可用（fail-closed）。引导失败
// 返回错误（Agent 启动失败，重启重试；密钥文件已存在则复用）。
func provisionSSHClientKey(ctx context.Context, cfg Config, registrar SSHMaterialRegistrar) error {
	if cfg.SSHKeyDir == "" {
		return nil
	}
	if registrar == nil {
		return fmt.Errorf("agent: 配置 SSHKeyDir 但无可用的 SSH 材料登记客户端")
	}
	keyPath := filepath.Join(cfg.SSHKeyDir, sshClientKeyFile)
	var priv ed25519.PrivateKey
	data, err := os.ReadFile(keyPath)
	switch {
	case err == nil:
		priv, err = parseSSHClientPrivateKey(data)
		if err != nil {
			return fmt.Errorf("agent: 既有节点 SSH Client 私钥非法（%s）: %w", keyPath, err)
		}
	case os.IsNotExist(err):
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return fmt.Errorf("agent: 生成节点 SSH Client 密钥: %w", err)
		}
		if err := writeSSHClientPrivateKey(keyPath, priv); err != nil {
			return err
		}
		cfg.Logger.InfoContext(ctx, "节点 SSH Client 密钥已生成并写入 Warpgate 密钥目录", "path", keyPath)
	default:
		return fmt.Errorf("agent: 读取节点 SSH Client 私钥: %w", err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return fmt.Errorf("agent: 导出节点 SSH Client 公钥: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if err := registrar.RegisterSSHMaterial(ctx, cfg.NodeID, line); err != nil {
		return fmt.Errorf("agent: 登记节点 SSH Client 公钥: %w", err)
	}
	return nil
}

// writeSSHClientPrivateKey 以 OpenSSH 私钥格式（russh load_secret_key 原生
// 支持）原子写入私钥文件：同目录临时文件 0600 + rename。目录须已存在
// （共享卷挂载点）；私钥仅属主可读（0600）。
func writeSSHClientPrivateKey(path string, priv ed25519.PrivateKey) error {
	block, err := ssh.MarshalPrivateKey(priv, "fornax-node-ssh-client")
	if err != nil {
		return fmt.Errorf("agent: 序列化节点 SSH Client 私钥: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".client-key-*")
	if err != nil {
		return fmt.Errorf("agent: 创建私钥临时文件: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agent: 设置私钥权限: %w", err)
	}
	if _, err := tmp.Write(pem.EncodeToMemory(block)); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agent: 写入私钥: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("agent: 关闭私钥临时文件: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("agent: 原子替换私钥文件: %w", err)
	}
	return nil
}

// parseSSHClientPrivateKey 解析私钥 PEM（OpenSSH/PKCS#8，ssh.ParseRawPrivateKey），
// 须为 ed25519（本平台节点 SSH Client 密钥算法）。
func parseSSHClientPrivateKey(data []byte) (ed25519.PrivateKey, error) {
	parsed, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, err
	}
	switch k := parsed.(type) {
	case ed25519.PrivateKey:
		return k, nil
	case *ed25519.PrivateKey:
		return *k, nil
	default:
		return nil, fmt.Errorf("须为 ed25519 私钥（实际 %T）", parsed)
	}
}
