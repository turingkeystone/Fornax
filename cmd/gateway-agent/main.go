// Command gateway-agent 是节点侧 Gateway Agent 入口（设计 §3、§4，任务
// F10/F12）：维护对 Controller 的 mTLS 管理连接，协调本机任务、状态与
// 授权同步；本地 SQLite 持久化协调状态、最后有效 SSH 配置、未确认回执与
// 任务执行记录；客户端证书过半自动续期（原子切换）。本机 Executor gRPC
// F12 接入（缺省真实 Unix Socket 客户端，不可达 fail-closed）；Adapter
// gRPC F14 接入（此前占位客户端 fail-closed 上报组件健康）。
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/turingkeystone/fornax/internal/agent"
	"github.com/turingkeystone/fornax/internal/buildinfo"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "gateway-agent:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string) error {
	cfg, err := loadConfig(args, getenv)
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		fmt.Println(buildinfo.String())
		return nil
	}

	// 启动自检：持久化目录权限（保护凭据）、CA 证书加载。
	caPEM, err := selfCheck(cfg)
	if err != nil {
		return fmt.Errorf("启动自检: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 就绪标记（F20 compose healthcheck 依据）：先清除上次运行残留，引导
	// （凭据 + 节点 SSH Client Key 置备）成功后写入；Warpgate 经 depends_on
	// 健康等待本标记，确保 Client Key 已置备再启动导入（避免自行生成密钥）。
	readyPath := filepath.Join(cfg.StateDir, "ready")
	_ = os.Remove(readyPath)

	ag, err := agent.New(cfg.agentConfig(caPEM))
	if err != nil {
		return err
	}
	defer ag.Close()

	if err := os.WriteFile(readyPath, []byte("ok\n"), 0o600); err != nil {
		return fmt.Errorf("写入就绪标记: %w", err)
	}

	slog.Info("gateway-agent 启动", "node_id", cfg.NodeID.String(),
		"controller", cfg.ControllerAddr, "state_dir", cfg.StateDir, "version", buildVersion())
	return ag.Run(ctx)
}

// selfCheck 校验持久化目录权限（须 0700，保护私钥/凭据）并加载 CA 公共证书。
func selfCheck(cfg config) ([]byte, error) {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建持久化目录: %w", err)
	}
	info, err := os.Stat(cfg.StateDir)
	if err != nil {
		return nil, fmt.Errorf("读取持久化目录: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("持久化目录不是目录: %s", cfg.StateDir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("持久化目录权限过宽（须 0700 以保护凭据）: %s", cfg.StateDir)
	}
	caPEM, err := os.ReadFile(cfg.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("读取 CA 证书: %w", err)
	}
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("CA 证书 PEM 非法")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 证书: %w", err)
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid {
		return nil, fmt.Errorf("CA 证书缺少 CA 基本约束")
	}
	return caPEM, nil
}

func buildVersion() string { return buildinfo.String() }
