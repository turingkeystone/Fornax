// Command worker 是异步任务领取与分发服务入口（设计 §2.4，任务 F05/F09）。
// 启动时运行数据库迁移，随后以可配置并发/间隔短事务领取任务并经 Dispatcher 分发。
//
// F09 分发循环进程归属裁定：Worker 独立进程短事务领取（SKIP LOCKED 并发安全），
// 经 Controller 内部 dispatch 端点（nodemgr.DispatchClient，共享密钥鉴权）交由
// nodehub 管理流下发；回执/确认仍由 Controller 侧 nodehub 落库。占位分发器已移除。
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/buildinfo"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodemgr"
	"github.com/turingkeystone/fornax/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "worker:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string) error {
	cfg, err := loadConfig(args, getenv)
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		fmt.Println(buildinfo.String())
		return nil
	}

	st, err := store.New(ctx, store.DefaultConfig(cfg.DatabaseURL))
	if err != nil {
		return err
	}
	defer st.Close()
	if _, err := store.NewMigrator(st.Pool()).Up(ctx); err != nil {
		return fmt.Errorf("运行数据库迁移: %w", err)
	}

	engine, err := authz.NewEngine(st)
	if err != nil {
		return err
	}
	svc, err := jobs.NewService(st, engine)
	if err != nil {
		return err
	}
	// F09 写入接受判定注入分发前校验（与 Controller 受理同一判定式）。
	svc.SetWriteGate(nodemgr.WriteGate)
	disp := &nodemgr.DispatchClient{
		BaseURL:  cfg.ControllerInternalURL,
		Token:    cfg.InternalToken,
		WorkerID: cfg.Worker.WorkerID,
	}
	w, err := jobs.NewWorker(svc, disp, cfg.Worker)
	if err != nil {
		return err
	}
	slog.Info("worker 启动", "version", buildinfo.String(), "worker_id", cfg.Worker.WorkerID,
		"controller_internal_url", cfg.ControllerInternalURL)
	return w.Run(ctx)
}
