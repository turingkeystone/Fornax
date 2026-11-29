// Package adapter 实现节点侧 SSH Policy Adapter（设计 §4.1/§4.2/§9.2，任务
// F14）：用 Go 调用 Warpgate 管理 API（v0.30.4，Token 认证，经独立容器网络
// 访问），应用每节点完整 SSH 期望快照（用户、公钥、实例目标、登录账户、
// Host Key、角色与授权关系）；与 Warpgate 实际配置比较，先撤销无效授权，再
// 应用新增及更新，实际核验通过后才登记已应用版本并保存为最后有效授权；
// 独立 SQLite 保存对象映射（平台标识 ↔ Warpgate 对象 ID）、配置版本与应用
// 流水；本机 gRPC 服务（Unix Socket，服务端创建并控制 0600 权限）供 Agent
// 调用。SSH 期望快照生成（Controller，F15）与 Warpgate 部署（F20）不在本
// 功能范围；首版不启用浏览器客户端与会话录制相关 API（部署配置项，F20）。
package adapter

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"
)

// Config 为 Adapter 运行配置（cmd/ssh-policy-adapter 注入，FNX_AD_ 前缀）。
type Config struct {
	// WarpgateAddr 为 Warpgate 服务基础地址（scheme://host:port，独立容器网络）。
	WarpgateAddr string
	// WarpgateToken 为管理 API Token（只经配置注入，绝不入日志/仓库）。
	WarpgateToken string
	// SocketPath 为本机 gRPC Unix Socket（服务端创建，0600）。
	SocketPath string
	// StateDir 为持久化目录（adapter.db：对象映射 + 配置版本 + 应用流水）。
	StateDir string
	// RequestTimeout 为 Warpgate 管理 API 单次调用超时（缺省 30s）。
	RequestTimeout time.Duration
	// ShutdownTimeout 为优雅退出超时（缺省 10s）。
	ShutdownTimeout time.Duration
	// Logger 为日志器（缺省 slog.Default）。
	Logger *slog.Logger
}

func (c *Config) applyDefaults() {
	if c.WarpgateAddr == "" {
		c.WarpgateAddr = "http://127.0.0.1:8888"
	}
	if c.SocketPath == "" {
		c.SocketPath = "/run/ssh-policy-adapter/adapter.sock"
	}
	if c.StateDir == "" {
		c.StateDir = "state"
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 30 * time.Second
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = 10 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Adapter 为 SSH Policy Adapter 服务核心。
type Adapter struct {
	cfg    Config
	client *Client
	store  *Store
	log    *slog.Logger

	// applyMu 串行化快照应用（设计 §4.3：SSH 配置按节点和版本串行应用）。
	applyMu sync.Mutex
}

// New 构造 Warpgate 客户端并打开本地库（不启动服务，Run 启动）。
func New(cfg Config) (*Adapter, error) {
	cfg.applyDefaults()
	client, err := NewClient(cfg.WarpgateAddr, cfg.WarpgateToken, cfg.RequestTimeout)
	if err != nil {
		return nil, err
	}
	store, err := openStore(filepath.Join(cfg.StateDir, "adapter.db"))
	if err != nil {
		return nil, err
	}
	// 启动清理超期流水（复查 M9：保留策略，best-effort）。
	if _, err := store.cleanupJournal(time.Now()); err != nil {
		cfg.Logger.Warn("adapter: 清理超期应用流水", "error", err)
	}
	return &Adapter{cfg: cfg, client: client, store: store, log: cfg.Logger}, nil
}

// Run 启动本机 gRPC 服务（启动重建 socket）。ctx 取消优雅退出。
func (a *Adapter) Run(ctx context.Context) error {
	lis, err := listenSocket(a.cfg.SocketPath)
	if err != nil {
		a.closeResources()
		return err
	}
	srv := a.newGRPCServer()

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		<-ctx.Done()
		stopped := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(a.cfg.ShutdownTimeout):
			srv.Stop()
		}
	}()

	a.log.Info("ssh-policy-adapter 启动", "socket", a.cfg.SocketPath, "warpgate_addr", a.cfg.WarpgateAddr)
	serveErr := srv.Serve(lis)
	<-stopDone
	a.closeResources()
	if serveErr != nil {
		return fmt.Errorf("adapter: gRPC 服务: %w", serveErr)
	}
	return nil
}

// closeResources 关闭本地库（socket 文件随进程退出清理，下次启动重建）。
func (a *Adapter) closeResources() {
	if err := a.store.Close(); err != nil {
		a.log.Error("adapter: 关闭本地库", "error", err)
	}
}

// Close 释放本地资源。
func (a *Adapter) Close() error { return a.store.Close() }

// Status 读取持久化版本状态（GetStatus RPC 来源）。
func (a *Adapter) Status() (ApplyState, error) { return a.store.ApplyState() }

// HealthStatus 为健康探测结果（Adapter 自身 + Warpgate 管理接口）。
type HealthStatus struct {
	Healthy         bool
	Detail          string
	WarpgateHealthy bool
	WarpgateDetail  string
}

// Health 探测 Adapter 自身（本地库可用）与 Warpgate 管理接口可达/认证。
// Warpgate 探测经轻量 GET /roles（Token 认证）；不可达如实上报不健康。
func (a *Adapter) Health(ctx context.Context) HealthStatus {
	hs := HealthStatus{}
	if err := a.store.ping(); err != nil {
		hs.Detail = "本地库不可用: " + err.Error()
	} else {
		hs.Healthy = true
	}
	probeCtx, cancel := context.WithTimeout(ctx, a.cfg.RequestTimeout)
	defer cancel()
	if err := a.client.Ping(probeCtx); err != nil {
		hs.WarpgateDetail = "Warpgate 管理接口不可达: " + err.Error()
	} else {
		hs.WarpgateHealthy = true
	}
	return hs
}
