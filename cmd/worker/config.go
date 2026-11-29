package main

import (
	"flag"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/turingkeystone/fornax/internal/jobs"
)

// config 是 worker 运行配置。来源优先级：flag > 环境变量 > 默认值。
// 凭据（数据库口令）只经配置注入，错误与日志只引用配置项名，绝不输出其值。
type config struct {
	ShowVersion bool
	DatabaseURL string
	Worker      jobs.WorkerConfig
	// ControllerInternalURL 为 Controller 内部 dispatch 端点基地址（F09，跨进程分发）。
	ControllerInternalURL string
	// InternalToken 为内部 dispatch 端点共享密钥（F09，只经配置注入，不入仓库/日志）。
	InternalToken string
}

// envName 与 flag 名的对应关系（环境变量统一 FNX_ 前缀，与 controller 一致）。
var envNames = map[string]string{
	"database-url":     "FNX_DATABASE_URL",
	"worker-id":        "FNX_WORKER_ID",
	"claim-interval":   "FNX_CLAIM_INTERVAL",
	"concurrency":      "FNX_CONCURRENCY",
	"lease":            "FNX_LEASE",
	"dispatch-timeout": "FNX_DISPATCH_TIMEOUT",
	"max-attempts":     "FNX_MAX_ATTEMPTS",
	"reclaim-interval": "FNX_RECLAIM_INTERVAL",

	"controller-internal-url": "FNX_CONTROLLER_INTERNAL_URL",
	"internal-token":          "FNX_INTERNAL_TOKEN",
}

// loadConfig 解析 flag 与环境变量并校验。getenv 便于测试注入。
func loadConfig(args []string, getenv func(string) string) (config, error) {
	def := jobs.DefaultWorkerConfig()
	var cfg config
	cfg.Worker = def
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印构建版本信息并退出")
	fs.StringVar(&cfg.DatabaseURL, "database-url", "", "PostgreSQL 连接串（必需）")
	fs.StringVar(&cfg.Worker.WorkerID, "worker-id", def.WorkerID, "领取者标识")
	fs.DurationVar(&cfg.Worker.ClaimInterval, "claim-interval", def.ClaimInterval, "领取轮询间隔")
	fs.IntVar(&cfg.Worker.Concurrency, "concurrency", def.Concurrency, "并发处理上限")
	fs.DurationVar(&cfg.Worker.Lease, "lease", def.Lease, "领取租约时长")
	fs.DurationVar(&cfg.Worker.DispatchTimeout, "dispatch-timeout", def.DispatchTimeout, "单次分发超时")
	fs.IntVar(&cfg.Worker.MaxAttempts, "max-attempts", def.MaxAttempts, "分发尝试上限")
	fs.DurationVar(&cfg.Worker.ReclaimInterval, "reclaim-interval", def.ReclaimInterval, "租约到期回收间隔")
	fs.StringVar(&cfg.ControllerInternalURL, "controller-internal-url", "", "Controller 内部 dispatch 端点基地址（必需，如 http://127.0.0.1:9080）")
	fs.StringVar(&cfg.InternalToken, "internal-token", "", "内部 dispatch 端点共享密钥（必需）")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}

	// 未显式设置的 flag 回退到环境变量。
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var envErrs []string
	for name, env := range envNames {
		if set[name] {
			continue
		}
		v := getenv(env)
		if v == "" {
			continue
		}
		if err := fs.Set(name, v); err != nil {
			envErrs = append(envErrs, fmt.Sprintf("%s 取值非法", env))
		}
	}
	if len(envErrs) > 0 {
		return config{}, fmt.Errorf("worker: %s", strings.Join(envErrs, "; "))
	}

	if cfg.ShowVersion {
		return cfg, nil
	}
	if err := cfg.validate(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

// validate 校验必需项与取值。错误只含配置项名（flag 名与对应环境变量名）。
func (c config) validate() error {
	if c.DatabaseURL == "" {
		return fmt.Errorf("worker: 缺少必需配置: -database-url（或 %s）", envNames["database-url"])
	}
	if c.ControllerInternalURL == "" {
		return fmt.Errorf("worker: 缺少必需配置: -controller-internal-url（或 %s）", envNames["controller-internal-url"])
	}
	if u, err := url.Parse(c.ControllerInternalURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("worker: -controller-internal-url（%s）必须为绝对 http(s) URL", envNames["controller-internal-url"])
	}
	if c.InternalToken == "" {
		return fmt.Errorf("worker: 缺少必需配置: -internal-token（或 %s）", envNames["internal-token"])
	}
	if c.Worker.WorkerID == "" {
		return fmt.Errorf("worker: -worker-id（%s）不能为空", envNames["worker-id"])
	}
	for _, item := range []struct {
		name  string
		value time.Duration
	}{
		{"claim-interval", c.Worker.ClaimInterval},
		{"lease", c.Worker.Lease},
		{"dispatch-timeout", c.Worker.DispatchTimeout},
		{"reclaim-interval", c.Worker.ReclaimInterval},
	} {
		if item.value <= 0 {
			return fmt.Errorf("worker: -%s（%s）必须为正", item.name, envNames[item.name])
		}
	}
	if c.Worker.Lease <= c.Worker.DispatchTimeout {
		return fmt.Errorf("worker: -lease（%s）必须大于 -dispatch-timeout（%s）",
			envNames["lease"], envNames["dispatch-timeout"])
	}
	if c.Worker.Concurrency <= 0 {
		return fmt.Errorf("worker: -concurrency（%s）必须为正", envNames["concurrency"])
	}
	if c.Worker.MaxAttempts <= 0 {
		return fmt.Errorf("worker: -max-attempts（%s）必须为正", envNames["max-attempts"])
	}
	return nil
}
