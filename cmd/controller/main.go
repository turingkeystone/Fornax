// Command controller 是中央控制面管理 API 服务入口（设计 §2）。
// F03 接入身份与会话（internal/auth）；F04 接入授权管理与有效权限
// （internal/authz）；F05 接入异步任务提交与查询（internal/jobs）；
// F06 接入私有 CA 与凭据管理（internal/pki，启动迁移后引导）；
// F07 接入节点注册/续期/恢复（internal/enroll）：面板 HTTP（管理员节点 API）、
// enrollment TLS 入口（注册/恢复，仅服务端 TLS）与管理 mTLS 入口（续期 +
// gRPC 管理通道）三监听分离；F08 接入管理通道（internal/nodehub）：gRPC
// 双向管理流与 unary 指标上报挂载管理 mTLS 入口，任务领取/分发循环以
// nodehub 为 Dispatcher 在本进程运行；其余业务路由为占位，按
// docs/feature-plan.md 后续填充。
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"

	"github.com/turingkeystone/fornax/internal/auth"
	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/buildinfo"
	"github.com/turingkeystone/fornax/internal/enroll"
	"github.com/turingkeystone/fornax/internal/images"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/nodemgr"
	"github.com/turingkeystone/fornax/internal/observ"
	"github.com/turingkeystone/fornax/internal/panel"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/proxy"
	"github.com/turingkeystone/fornax/internal/resources"
	"github.com/turingkeystone/fornax/internal/sshgen"
	"github.com/turingkeystone/fornax/internal/store"
	"github.com/turingkeystone/fornax/internal/webui"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "controller:", err)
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

	// 公开基址为 http 时告警：明文外部访问，会话 Cookie 不带 Secure
	//（生产应由外部反代终止 TLS，公开基址用 https）。
	pubBase := cfg.Auth.PublicURL
	if pubBase == "" {
		pubBase = cfg.Auth.RedirectURL
	}
	if u, err := url.Parse(pubBase); err == nil && u.Scheme == "http" {
		slog.Warn("公开基址为 http 明文外部访问，会话 Cookie 不带 Secure；生产建议 https（外部反代终止 TLS）")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.New(ctx, store.DefaultConfig(cfg.DatabaseURL))
	if err != nil {
		return err
	}
	defer st.Close()
	migrated, err := store.NewMigrator(st.Pool()).Up(ctx)
	if err != nil {
		return fmt.Errorf("运行数据库迁移: %w", err)
	}
	// 首次启动初始化（设计 §10.5）：有未决迁移即应用并记录到达版本；
	// 已初始化的实例无未决迁移，跳过生成步骤，后续由 buildPKI 加载既有信任根。
	if len(migrated) > 0 {
		var version int64
		if src := migrated[len(migrated)-1].Source; src != nil {
			version = src.Version
		}
		slog.Info("数据库初始化：应用迁移", "count", len(migrated), "version", version)
	} else {
		slog.Info("数据库已初始化，跳过迁移")
	}

	// F22 一次性模式：CA 信任根轮换后退出（不启动监听）。
	if cfg.CARotate {
		return runCARotate(ctx, cfg, st)
	}

	serverCerts, ca, enc, err := buildPKI(ctx, cfg, st)
	if err != nil {
		return err
	}
	// 服务端证书过半自动续期（原子热替换）；两个节点 TLS 入口经
	// serverCerts.TLSConfig() / gate.TLSConfig() 共享热续期证书。
	go serverCerts.RunRenewalLoop(ctx, pki.DefaultRenewalCheckInterval)

	creds, err := pki.NewCredentialService(st, enc)
	if err != nil {
		return err
	}
	events := enroll.NewNotifier()
	svc, err := enroll.NewService(st, ca, creds, cfg.ControllerAddr, events)
	if err != nil {
		return err
	}
	gate, err := enroll.NewGate(ca, st, events)
	if err != nil {
		return err
	}
	enrollHandler, err := enroll.NewHandler(svc, gate)
	if err != nil {
		return err
	}

	// F09 写入接受判定注入 F05 受理与 Worker 分发前校验（连接/心跳/组件健康/同步/对账）。
	engine, err := authz.NewEngine(st)
	if err != nil {
		return err
	}
	jobsSvc, err := jobs.NewService(st, engine)
	if err != nil {
		return err
	}
	jobsSvc.SetWriteGate(nodemgr.WriteGate)

	// F08 管理通道：gRPC 服务挂载管理 mTLS 入口；订阅 F07 状态事件关断现存流。
	// 最终回执经 F05 服务层确认（复查 B2：资源推进/审计/SSH 通知接线）。
	hub, err := nodehub.New(nodehub.Config{Store: st, Gate: gate, Events: events, Confirmer: jobsSvc.ConfirmReceipt})
	if err != nil {
		return err
	}
	defer hub.Close()

	// F15 SSH 期望配置：快照生成/就绪门控/破坏性前置撤权。触发点接线：
	// 任务受理/确认（jobs）、ssh 授权授予/撤销（authz）、公钥管理（HTTP）；
	// 删除/重建分发前置门控注入 nodehub（两条分发路径共用 hub.Send）。
	sshSvc, err := sshgen.New(sshgen.Config{Store: st, Pusher: hub})
	if err != nil {
		return err
	}
	jobsSvc.SetSSHNotifier(sshSvc.OnJobConfirmed)
	engine.SetSSHRefresh(sshSvc.OnJobConfirmed)
	hub.SetDestructiveGate(sshSvc)

	// F09 节点管理服务：消费 F08 状态事件，驱动对账编排/离线处置/兜底巡检。
	mgr, err := nodemgr.NewManager(nodemgr.ManagerConfig{Store: st, Hub: hub, Jobs: jobsSvc, SSHRegenerate: sshSvc.Regenerate})
	if err != nil {
		return err
	}
	mgrDone := make(chan struct{})
	go func() {
		defer close(mgrDone)
		if err := mgr.Run(ctx); err != nil {
			slog.Error("节点管理服务退出", "error", err)
		}
	}()

	// F09 漂移处置服务与节点管理面板路由。
	driftSvc, err := nodemgr.NewDriftService(st, engine)
	if err != nil {
		return err
	}
	nmHandler, err := nodemgr.NewHandler(st, driftSvc)
	if err != nil {
		return err
	}

	// F18 可观测性与审计：审计写入钩子注入既有管理路径（最小侵入）；指标查询/
	// 告警评估服务；指标入库即时评估钩子；告警周期巡检与指标采样保留清理。
	recorder := observ.NewRecorder(st)
	svc.SetAuditRecorder(recorder)
	enrollHandler.SetAuditRecorder(recorder)
	jobsSvc.SetAuditRecorder(recorder)
	driftSvc.SetAuditRecorder(recorder)
	engine.SetAuditRecorder(recorder)
	metricsSvc, err := observ.NewMetricsService(st, engine)
	if err != nil {
		return err
	}
	alertSvc, err := observ.NewAlertService(st)
	if err != nil {
		return err
	}
	hub.SetMetricsHook(alertSvc.EvaluateNode)
	obsHandler, err := observ.NewHandler(st, metricsSvc, alertSvc)
	if err != nil {
		return err
	}
	retentionCleaner, err := observ.NewRetentionCleaner(st, cfg.MetricsRetention)
	if err != nil {
		return err
	}
	go alertSvc.Run(ctx, cfg.AlertEvalInterval)
	go retentionCleaner.Run(ctx, cfg.RetentionCleanupInterval)
	// F22-fix（承接 F03-R5）：过期/撤销会话行周期清理，防 sessions 表无界
	// 增长（F03 规格 §10 遗留）；共用保留清理周期，宽限期 session-retention。
	sessionCleaner, err := auth.NewSessionCleaner(st, cfg.SessionRetention)
	if err != nil {
		return err
	}
	go sessionCleaner.Run(ctx, cfg.RetentionCleanupInterval)

	mux, err := buildMux(ctx, cfg, st, enrollHandler, jobsSvc, nmHandler, sshSvc, obsHandler, recorder)
	if err != nil {
		return err
	}

	// F09 分发循环进程归属：缺省由独立 cmd/worker 领取并经内部 dispatch 端点分发；
	// 内嵌领取循环（F08 临时态）可配置开启（单进程部署便利，进程职责须单一）。
	if cfg.EnableDispatchLoop {
		worker, err := jobs.NewWorker(jobsSvc, hub, jobs.DefaultWorkerConfig())
		if err != nil {
			return err
		}
		go func() {
			if err := worker.Run(ctx); err != nil {
				slog.Error("任务领取循环退出", "error", err)
			}
		}()
		slog.Info("Controller 内嵌任务领取/分发循环已启用")
	}

	// F09 内部 dispatch 端点（仅内部网络/凭据可达，非面板 API）：Worker 领取后
	// 经此交由 nodehub 流下发；回执/确认仍由 nodehub 落库。
	dispatchServer, err := nodemgr.NewDispatchServer(hub, st, cfg.InternalToken)
	if err != nil {
		return err
	}
	internalMux := http.NewServeMux()
	internalMux.Handle("POST "+nodemgr.DispatchPath, dispatchServer)
	internalSrv := &http.Server{
		Addr:              cfg.InternalListenAddr,
		Handler:           internalMux,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	// 面板 HTTP（内嵌面板 SPA + 管理 API，含 F07 管理员节点路由）。
	// 可信反代中间件只包裹本监听：解析可信网段内反代的 X-Forwarded-*、
	// 校验外部域名；enrollment/管理/internal 入口为直连 TLS 或内部网络，不套用。
	panelHandler := proxy.Config{
		ExternalURL:    cfg.PublicURL,
		TrustedProxies: cfg.TrustedProxies,
	}.Middleware(mux)
	panelSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           panelHandler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}
	// enrollment 入口：注册/恢复，仅服务端 TLS（Agent 以 JWT 身份接入）。
	enrollMux := http.NewServeMux()
	enrollHandler.RegisterEnrollment(enrollMux)
	enrollSrv := &http.Server{
		Addr:              cfg.EnrollmentListenAddr,
		Handler:           enrollMux,
		TLSConfig:         serverCerts.TLSConfig(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}
	// 管理入口：mTLS（RequireAnyClientCert + CA 链 + 门控核验），续期 HTTP +
	// gRPC 管理通道（F08）。
	mgmtSrv := buildManagementServer(cfg, enrollHandler, hub, gate, serverCerts)

	servers := []*http.Server{panelSrv, enrollSrv, mgmtSrv, internalSrv}
	errCh := make(chan error, len(servers))
	go func() {
		slog.Info("controller 启动", "panel", cfg.ListenAddr, "enrollment", cfg.EnrollmentListenAddr,
			"management", cfg.ManagementListenAddr, "internal", cfg.InternalListenAddr,
			"issuer", cfg.Auth.Issuer, "public-url", cfg.PublicURL,
			"trusted-proxies", len(cfg.TrustedProxies), "version", buildinfo.String())
		errCh <- panelSrv.ListenAndServe()
	}()
	// 证书经 TLSConfig.GetCertificate 热读取，ListenAndServeTLS 无需证书文件
	//（GOROOT net/http server.go setupTLSConfig）。
	go func() { errCh <- enrollSrv.ListenAndServeTLS("", "") }()
	go func() { errCh <- mgmtSrv.ListenAndServeTLS("", "") }()
	go func() { errCh <- internalSrv.ListenAndServe() }()

	select {
	case err := <-errCh:
		for _, s := range servers {
			_ = s.Close()
		}
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("HTTP 服务: %w", err)
	case <-ctx.Done():
		slog.Info("收到退出信号，开始优雅退出")
		// 先关断管理流（gRPC 长连接请求结束），等待节点管理服务退出，再优雅退出 HTTP 监听。
		hub.Close()
		<-mgrDone
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		var firstErr error
		for _, s := range servers {
			if err := s.Shutdown(shutdownCtx); err != nil {
				_ = s.Close()
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			return fmt.Errorf("优雅退出: %w", firstErr)
		}
		return nil
	}
}

// buildManagementServer 构建管理 mTLS 入口 HTTP 服务（F07 续期 + F08 gRPC
// 管理通道同监听）：ALPN 通告 h2（gRPC/HTTP2）与 http/1.1（续期）；服务端
// Keepalive 60s/20s 经 http.HTTP2Config（SendPingTimeout/PingTimeout）落实；
// gRPC 长流经 ResponseController 清除读写截止（internal/nodehub.HTTPHandler）。
func buildManagementServer(cfg config, eh *enroll.Handler, hub *nodehub.Hub, gate *enroll.Gate, serverCerts *pki.ServerCertManager) *http.Server {
	mux := http.NewServeMux()
	eh.RegisterManagement(mux)
	mux.Handle("/node.v1.NodeManagement/", hub.HTTPHandler())
	tlsCfg := gate.TLSConfig(serverCerts)
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	return &http.Server{
		Addr:              cfg.ManagementListenAddr,
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: nodehub.DefaultKeepaliveTime,
			PingTimeout:     nodehub.DefaultKeepaliveTimeout,
		},
	}
}

// buildPKI 在启动迁移后引导私有 CA 并签发 Controller 服务端证书（F06，设计 §3.1）。
// 主密钥缺失/非法、CA 材料缺失或不一致时启动失败（恢复流程见 ErrRecoveryRequired）。
// 返回服务端证书管理器（TLSConfig() 含续期热替换）、CA 与加密器（F07 凭据服务用）。
func buildPKI(ctx context.Context, cfg config, st *store.Store) (*pki.ServerCertManager, *pki.CA, *pki.Encryptor, error) {
	masterKey, err := pki.ParseMasterKey(cfg.CredentialMasterKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("凭据加密主密钥: %w", err)
	}
	enc, err := pki.NewEncryptor(masterKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("凭据加密器: %w", err)
	}
	ca, err := pki.Bootstrap(ctx, st, enc)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("PKI 引导: %w", err)
	}
	slog.Info("私有 CA 就绪", "serial", ca.Record.SerialNumber, "fingerprint", ca.Record.FingerprintSHA256)
	serverCerts, err := pki.NewServerCertManager(ctx, ca, st, cfg.TLSDNSNames)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("服务端证书签发: %w", err)
	}
	return serverCerts, ca, enc, nil
}

// runCARotate 为 F22 CA 信任根轮换一次性模式（设计 §3.1/§10.2）：生成新 CA
// 并原子替换信任根与登记（pki.RotateCA），新 CA 公共证书 PEM 写 -ca-rotate-out
// 文件或打印到 stdout（供带外分发给节点），运行摘要走 stderr。不启动监听。
// 后续步骤（重启 controller/worker 重签服务端证书、节点更新 CA 并重新注册）
// 见 docs/deployment/ca-rotation.md。错误只含标识，不含密钥材料。
func runCARotate(ctx context.Context, cfg config, st *store.Store) error {
	masterKey, err := pki.ParseMasterKey(cfg.CredentialMasterKey)
	if err != nil {
		return fmt.Errorf("凭据加密主密钥: %w", err)
	}
	enc, err := pki.NewEncryptor(masterKey)
	if err != nil {
		return fmt.Errorf("凭据加密器: %w", err)
	}
	oldRec, err := st.ActiveCertificateByKind(ctx, store.CertificateCA)
	if err != nil {
		return fmt.Errorf("读取既有 CA 登记: %w", err)
	}
	ca, err := pki.RotateCA(ctx, st, enc)
	if err != nil {
		return err
	}
	// RotateCA 返回即数据库事务已提交（复查应修-1）：先输出轮换摘要，再写
	// 输出文件——写失败不得丢失摘要，错误须明确「已提交」，避免调用方误判
	// 数据库未变更而再次轮换或恢复不必要的备份。
	fmt.Fprintf(os.Stderr, "CA 信任根已轮换：旧 serial %s → 新 serial %s（指纹 %s）\n",
		oldRec.SerialNumber, ca.Record.SerialNumber, ca.Record.FingerprintSHA256)
	if cfg.CARotateOut != "" {
		if err := os.WriteFile(cfg.CARotateOut, []byte(ca.CertificatePEM), 0o644); err != nil {
			return fmt.Errorf("轮换已提交，仅新 CA 公共证书输出文件写入失败（公共 PEM 可从平台库 ca_material 导出，勿再次轮换）: %w", err)
		}
	} else {
		fmt.Print(ca.CertificatePEM)
	}
	fmt.Fprintln(os.Stderr, "后续：重启 controller/worker 重签服务端证书；向节点分发新 CA 公共证书并重新注册（docs/deployment/ca-rotation.md）")
	return nil
}

// buildMux 构建面板路由：身份与会话（F03）、授权管理与有效权限（F04）、
// 异步任务提交与查询（F05）、管理员节点 API（F07）、节点状态/漂移（F09）、
// 存储与资源目录管理员配置（F13）、业务占位、探活与内嵌面板 SPA 兜底（F19）。
// 独立成函数便于测试完整挂载。jobsSvc 由调用方注入 WriteGate。
func buildMux(ctx context.Context, cfg config, st *store.Store, eh *enroll.Handler, jobsSvc *jobs.Service, nh *nodemgr.Handler, sshSvc *sshgen.Service, obsHandler *observ.Handler, recorder store.AuditRecorder) (*http.ServeMux, error) {
	authHandler, err := auth.NewHandler(ctx, cfg.Auth, st)
	if err != nil {
		return nil, err
	}
	engine, err := authz.NewEngine(st)
	if err != nil {
		return nil, err
	}
	engine.SetAuditRecorder(recorder)
	authzHandler, err := authz.NewHandler(engine)
	if err != nil {
		return nil, err
	}
	jobsHandler, err := jobs.NewHandler(jobsSvc)
	if err != nil {
		return nil, err
	}
	resSvc, err := resources.NewService(st, engine)
	if err != nil {
		return nil, err
	}
	resHandler, err := resources.NewHandler(resSvc)
	if err != nil {
		return nil, err
	}
	// F16-fix：面板资源读取（Project/实例/卷/用户，按 F04 可见性）与镜像目录。
	panelSvc, err := panel.NewService(st, engine)
	if err != nil {
		return nil, err
	}
	// 管理员显式开通受管 Project（设计 §5.1）：面板开通端点转任务受理。
	panelSvc.SetJobsService(jobsSvc)
	panelHandler, err := panel.NewHandler(panelSvc)
	if err != nil {
		return nil, err
	}
	imagesSvc, err := images.NewService(images.Config{Store: st, TTL: cfg.ImageCatalogTTL})
	if err != nil {
		return nil, err
	}
	imagesHandler, err := images.NewHandler(imagesSvc)
	if err != nil {
		return nil, err
	}
	// F15：授权管理引擎同样接线 SSH 快照刷新（授予/撤销经此引擎）。
	engine.SetSSHRefresh(sshSvc.OnJobConfirmed)
	sshHandler, err := sshgen.NewHandler(sshSvc, engine)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	authHandler.Register(mux)
	authzHandler.Register(mux, authHandler)
	jobsHandler.Register(mux, authHandler)
	eh.RegisterAdmin(mux, authHandler, authzHandler)
	nh.Register(mux, authHandler, authzHandler)
	resHandler.Register(mux, authHandler, authzHandler)
	panelHandler.Register(mux, authHandler, authzHandler)
	imagesHandler.Register(mux, authHandler)
	sshHandler.Register(mux, authHandler, authzHandler)
	obsHandler.Register(mux, authHandler, authzHandler)
	// 业务路由占位：已认证 + CSRF 防护后返回 501，后续功能按路径细化挂载。
	mux.Handle("/api/", authHandler.RequireSession(authHandler.CSRFProtect(
		http.HandlerFunc(handleNotImplemented))))
	mux.HandleFunc("GET /healthz", handleHealthz)
	// 面板 SPA 兜底路由（F19 入口形态变更：静态资源内嵌 controller）：
	// 未命中更具体路由的 GET/HEAD 请求服务内嵌前端产物；/api/ 占位与
	// /healthz 为更具体模式，不会被 SPA 吞掉。
	mux.Handle("/", webui.NewHandler())
	return mux, nil
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func handleNotImplemented(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte(`{"error":{"code":"not_implemented","message":"业务接口尚未实现"}}`))
}
