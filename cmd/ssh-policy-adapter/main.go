// Command ssh-policy-adapter 是节点侧 SSH Policy Adapter 本机 gRPC 服务入口
// （设计 §4.1/§4.2/§9.2，任务 F14）：用 Warpgate 管理 API（Token 认证，经独立
// 容器网络访问）应用每节点完整 SSH 期望快照（先撤后增 + 实际核验 + 版本登记），
// 独立 SQLite 保存对象映射与配置版本；Agent 经文件系统 Unix Socket（0600，
// 服务端创建）调用。SSH 期望快照生成（F15）与 Warpgate 部署（F20）不在本服务
// 范围；首版不启用浏览器客户端与会话录制相关 API。
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/turingkeystone/fornax/internal/adapter"
	"github.com/turingkeystone/fornax/internal/buildinfo"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "ssh-policy-adapter:", err)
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

	// 启动自检：持久化目录权限（须 0700，保护对象映射与配置版本）。
	if err := selfCheck(cfg); err != nil {
		return fmt.Errorf("启动自检: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ad, err := adapter.New(cfg.adapterConfig())
	if err != nil {
		return err
	}

	// Token 为凭据，日志只引用地址/socket/目录，绝不输出 Token 值。
	slog.Info("ssh-policy-adapter 配置就绪", "warpgate_addr", cfg.WarpgateAddr,
		"socket", cfg.SocketPath, "state_dir", cfg.StateDir, "version", buildinfo.String())
	return ad.Run(ctx)
}

// selfCheck 校验持久化目录权限（须 0700，过宽拒绝）。Warpgate 客户端构造在
// adapter.New 内核验地址/Token（失败报错退出，不降级）。
func selfCheck(cfg config) error {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("创建持久化目录: %w", err)
	}
	info, err := os.Stat(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("读取持久化目录: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("持久化目录不是目录: %s", cfg.StateDir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("持久化目录权限过宽（须 0700）: %s", cfg.StateDir)
	}
	return nil
}
