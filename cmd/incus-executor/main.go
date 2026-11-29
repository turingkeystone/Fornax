// Command incus-executor 是节点侧 Incus Executor 本机 gRPC 服务入口
// （设计 §4、§5.1、§7，任务 F11/F12）：经宿主机 Incus 管理 Unix Socket
// 管理 Project 隔离、库存/事件/漂移对账、本机互斥锁与执行记录；实例
// 生命周期执行（创建/初始化/清理/重建/启停，F12）；Agent 经文件系统
// Unix Socket（0600，服务端创建）调用。存储/资源执行面 F13 接入；
// 资源监控采样（PSI/内存/OOM/池/GPU/实例观测）F18-fix 接入。
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/turingkeystone/fornax/internal/buildinfo"
	"github.com/turingkeystone/fornax/internal/executor"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "incus-executor:", err)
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

	// 启动自检：持久化目录权限（须 0700，保护本地执行记录）。
	if err := selfCheck(cfg); err != nil {
		return fmt.Errorf("启动自检: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ex, err := executor.New(cfg.executorConfig())
	if err != nil {
		return err
	}

	slog.Info("incus-executor 配置就绪", "incus_socket", cfg.IncusSocket,
		"socket", cfg.SocketPath, "state_dir", cfg.StateDir, "network_bridge", cfg.NetworkBridge,
		"version", buildinfo.String())
	return ex.Run(ctx)
}

// selfCheck 校验持久化目录权限（须 0700，过宽拒绝）。Incus socket 连接
// 在 executor.New 内核验（失败报错退出，不降级）。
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
