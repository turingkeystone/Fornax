// Package images 提供受信任镜像来源目录与镜像目录读取（F16-fix，设计 §7.1）：
// 来源列表（F02 image_sources）与来源内 LXC 镜像目录。Controller 服务端从管理员
// 登记的受信任 simplestreams 源拉取索引（默认 images: →
// https://images.linuxcontainers.org/streams/v1/），按官方 simplestreams 格式解析
// （复用 Incus 官方 Go Client v7.0.2 的 shared/simplestreams 解析器与 osarch 架构
// 映射），过滤 LXC/架构，进程内缓存（TTL 可配，并发刷新按来源单飞，失败短
// 退避）；单轮拉取受产品文件数量/累计字节/总时限聚合约束。
//
// 防 SSRF：仅拉取库内登记的来源主机（来源 URL 由管理员登记，调用方只能以
// source_id 选择，不能传入任意 URL）；索引内的产品文件路径解析后须与来源同
// scheme/host，跨源重定向拒绝；响应体大小上限。拉取/解析失败返回明确错误，
// 不伪造目录数据。镜像指纹取 Incus 原生别名解析优先的容器变体（squashfs 优先，
// 回退 root.tar.xz），与节点经 Incus 原生机制缓存的镜像指纹一致（设计 §7.1）。
package images

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	incusapi "github.com/lxc/incus/v7/shared/api"
	"github.com/lxc/incus/v7/shared/simplestreams"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// 错误种类哨兵（HTTP 映射见 handler.go）。
var (
	// ErrUpstream 镜像源拉取/解析失败（502，明确错误不伪造）。
	ErrUpstream = errors.New("images: 镜像源不可用")
	// ErrUnsupportedProtocol 来源协议非 simplestreams（409）。
	ErrUnsupportedProtocol = errors.New("images: 不支持的来源协议")
)

// DefaultTTL 为镜像目录缓存默认有效期。
const DefaultTTL = 10 * time.Minute

// DefaultFetchTimeout 为单次镜像源出站请求默认超时。
const DefaultFetchTimeout = 30 * time.Second

// 响应体大小上限（防异常源耗尽内存；官方 images.json 约 1.2MB）。
const (
	maxIndexBytes    = 8 << 20
	maxProductsBytes = 64 << 20
)

// 单轮目录拉取聚合约束（F16 复查 M9）：产品文件数量上限、累计字节预算与
// 整轮总时限，防止异常登记源以索引条目数耗尽控制器内存与出站时间。
const (
	defaultMaxProductFiles = 8
	defaultMaxTotalBytes   = 128 << 20
	defaultFetchBudget     = 60 * time.Second
)

// failureBackoff 为拉取失败后的负缓存窗口（F16 复查 M8）：窗口内直接返回
// 失败错误，不再逐请求触发出站尝试（上游故障期间无退避会堆积出站连接）。
const failureBackoff = 10 * time.Second

// Entry 为镜像目录条目（字段对齐 web/src/api/types.ts ImageCatalogEntry，
// 并按设计 §7.1 附带版本/别名/变体/rootfs 类型）。
type Entry struct {
	Fingerprint  string   `json:"fingerprint"`
	Architecture string   `json:"architecture"`
	Distribution string   `json:"distribution"`
	Release      string   `json:"release"`
	Version      string   `json:"version"`
	Variant      string   `json:"variant"`
	Type         string   `json:"type"`
	Aliases      []string `json:"aliases"`
}

// Config 为镜像目录服务配置。
type Config struct {
	Store        *store.Store
	TTL          time.Duration // 缓存有效期；<=0 用 DefaultTTL
	FetchTimeout time.Duration // 出站请求超时；<=0 用 DefaultFetchTimeout
	// HTTPClient 可选注入（测试用 fake 传输）；nil 用带超时与同源重定向策略的客户端。
	HTTPClient *http.Client
}

// Service 为镜像来源与目录读取服务。
type Service struct {
	st     *store.Store
	ttl    time.Duration
	client *http.Client

	// 单轮拉取聚合约束覆盖（零值用缺省；测试可注入更小值验证机制）。
	maxProductFiles int
	maxTotalBytes   int64
	fetchBudget     time.Duration

	mu       sync.Mutex
	cache    map[uuid.UUID]cacheEntry
	inflight map[uuid.UUID]*fetchCall
	failures map[uuid.UUID]failureEntry
}

type cacheEntry struct {
	entries   []Entry
	fetchedAt time.Time
}

// fetchCall 为按来源单飞的在途拉取（M8）：并发请求共享同一次拉取结果。
type fetchCall struct {
	done    chan struct{}
	entries []Entry
	err     error
}

// failureEntry 为失败负缓存（M8）：退避窗口内直接返回该错误。
type failureEntry struct {
	at  time.Time
	err error
}

// NewService 构建服务；store 不能为空。
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("images: store 不能为空")
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	timeout := cfg.FetchTimeout
	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("images: 重定向次数过多")
				}
				orig := via[0].URL
				if req.URL.Scheme != orig.Scheme || req.URL.Host != orig.Host {
					return fmt.Errorf("images: 拒绝跨源重定向 %s", req.URL.Redacted())
				}
				return nil
			},
		}
	}
	return &Service{
		st: cfg.Store, ttl: ttl, client: client,
		cache:    make(map[uuid.UUID]cacheEntry),
		inflight: make(map[uuid.UUID]*fetchCall),
		failures: make(map[uuid.UUID]failureEntry),
	}, nil
}

// ListSources 列出全部受信任镜像来源（含启用标记，按 name 排序）。
func (s *Service) ListSources(ctx context.Context) ([]store.ImageSource, error) {
	return s.st.ListImageSources(ctx)
}

// Catalog 返回来源内 LXC 镜像目录（按 arch 过滤，arch 为空返回全部架构）。
// 来源不存在 → not_found；未启用 → image_not_trusted；协议非 simplestreams →
// protocol_unsupported；拉取/解析失败 → ErrUpstream（明确错误不伪造）。
func (s *Service) Catalog(ctx context.Context, sourceID uuid.UUID, arch string) ([]Entry, error) {
	src, err := s.st.ImageSourceByID(ctx, sourceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, &jobs.Error{Kind: jobs.ErrNotFound, Reason: "image_source_not_found", Message: "镜像来源不存在"}
		}
		return nil, err
	}
	if !src.Enabled {
		return nil, &jobs.Error{Kind: jobs.ErrPrecondition, Reason: "image_not_trusted", Message: "镜像来源未启用"}
	}
	if src.Protocol != "simplestreams" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedProtocol, src.Protocol)
	}
	entries, err := s.cachedEntries(ctx, src)
	if err != nil {
		return nil, err
	}
	if arch == "" {
		return entries, nil
	}
	out := make([]Entry, 0)
	for _, e := range entries {
		if e.Architecture == arch {
			out = append(out, e)
		}
	}
	return out, nil
}

// cachedEntries 读取来源目录缓存；过期或缺失时拉取刷新。按来源单飞（M8）：
// TTL 过期瞬间的并发请求共享同一次拉取，不 N 倍放大出站与瞬时内存；拉取
// 失败后负缓存窗口内直接返回错误（不再出站）。拉取失败返回错误（不以过期
// 数据冒充新鲜目录）。
func (s *Service) cachedEntries(ctx context.Context, src store.ImageSource) ([]Entry, error) {
	s.mu.Lock()
	if cached, ok := s.cache[src.ID]; ok && time.Since(cached.fetchedAt) < s.ttl {
		s.mu.Unlock()
		return cached.entries, nil
	}
	if f, ok := s.failures[src.ID]; ok && time.Since(f.at) < failureBackoff {
		s.mu.Unlock()
		return nil, f.err
	}
	if call, ok := s.inflight[src.ID]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.entries, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &fetchCall{done: make(chan struct{})}
	s.inflight[src.ID] = call
	s.mu.Unlock()

	// 共享拉取与首个请求的取消解耦（调用方断开不拖累其他等待者）；整轮
	// 总时限在 fetchCatalog 内以拉取预算约束。
	entries, err := s.fetchCatalog(context.WithoutCancel(ctx), src)

	s.mu.Lock()
	if err != nil {
		s.failures[src.ID] = failureEntry{at: time.Now(), err: err}
	} else {
		s.cache[src.ID] = cacheEntry{entries: entries, fetchedAt: time.Now()}
		delete(s.failures, src.ID)
	}
	delete(s.inflight, src.ID)
	call.entries, call.err = entries, err
	close(call.done)
	s.mu.Unlock()
	return entries, err
}

// fetchCatalog 从来源拉取 simplestreams 索引与产品文件并解析为 LXC 目录条目。
// 整轮受聚合约束（M9）：产品文件数量上限、累计字节预算与总时限；单文件
// 大小上限见 fetch。超限整轮拒绝（ErrUpstream），不返回部分目录。
func (s *Service) fetchCatalog(ctx context.Context, src store.ImageSource) ([]Entry, error) {
	maxFiles, maxBytes, budget := s.maxProductFiles, s.maxTotalBytes, s.fetchBudget
	if maxFiles <= 0 {
		maxFiles = defaultMaxProductFiles
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxTotalBytes
	}
	if budget <= 0 {
		budget = defaultFetchBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	base, err := parseSourceBase(src.RemoteURL)
	if err != nil {
		return nil, fmt.Errorf("%w: 来源 URL 非法: %v", ErrUpstream, err)
	}
	indexURL, err := resolveSourceURL(base, "streams/v1/index.json")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	indexBody, err := s.fetch(ctx, indexURL, maxIndexBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: 拉取索引失败: %v", ErrUpstream, err)
	}
	var stream simplestreams.Stream
	if err := json.Unmarshal(indexBody, &stream); err != nil {
		return nil, fmt.Errorf("%w: 索引解析失败: %v", ErrUpstream, err)
	}
	var images []incusapi.Image
	files := 0
	total := int64(len(indexBody))
	for _, entry := range stream.Index {
		if entry.DataType != "image-downloads" || len(entry.Products) == 0 {
			continue
		}
		if files >= maxFiles {
			return nil, fmt.Errorf("%w: 产品文件数量超出上限 %d", ErrUpstream, maxFiles)
		}
		if total >= maxBytes {
			return nil, fmt.Errorf("%w: 目录累计字节超出预算", ErrUpstream)
		}
		prodURL, err := resolveSourceURL(base, entry.Path)
		if err != nil {
			return nil, fmt.Errorf("%w: 产品路径越界: %v", ErrUpstream, err)
		}
		body, err := s.fetch(ctx, prodURL, maxProductsBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: 拉取产品文件失败: %v", ErrUpstream, err)
		}
		total += int64(len(body))
		if total > maxBytes {
			return nil, fmt.Errorf("%w: 目录累计字节超出预算", ErrUpstream)
		}
		files++
		var products simplestreams.Products
		if err := json.Unmarshal(body, &products); err != nil {
			return nil, fmt.Errorf("%w: 产品文件解析失败: %v", ErrUpstream, err)
		}
		imgs, _ := products.ToAPI()
		images = append(images, imgs...)
	}
	return selectEntries(images), nil
}

// fetch 执行带上下文与大小上限的 GET。
func (s *Service) fetch(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "fornax-image-catalog")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("响应体超出大小上限")
	}
	if len(body) == 0 {
		return nil, errors.New("响应体为空")
	}
	return body, nil
}

// parseSourceBase 校验来源 URL（仅 http/https、有主机、无用户信息）。
func parseSourceBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("须为绝对 http(s) URL")
	}
	if u.User != nil {
		return nil, fmt.Errorf("不得携带用户信息")
	}
	return u, nil
}

// resolveSourceURL 把来源内相对路径解析为绝对 URL，并强制与来源同 scheme/host
// （防 SSRF：拒绝索引指向其他主机）。
func resolveSourceURL(base *url.URL, ref string) (string, error) {
	if u, err := url.Parse(ref); err == nil && u.IsAbs() {
		if u.Scheme != base.Scheme || u.Host != base.Host {
			return "", fmt.Errorf("产品路径指向其他来源 %s", u.Redacted())
		}
	}
	joined, err := url.JoinPath(base.String(), ref)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(joined)
	if err != nil {
		return "", err
	}
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return "", fmt.Errorf("产品路径越界 %s", u.Redacted())
	}
	return joined, nil
}

// rootfsRank 为容器 rootfs 变体优先级（与 Incus shared/simplestreams/sort.go
// 一致：squashfs 优先于 root.tar.xz）；数值越小越优先。
func rootfsRank(t string) int {
	switch t {
	case "squashfs":
		return 0
	case "root.tar.xz":
		return 1
	default:
		return 2
	}
}

// selectEntries 过滤 LXC（container）镜像，按 (os, release, variant, serial, arch)
// 取 Incus 原生优先变体，映射为目录条目并稳定排序。
func selectEntries(images []incusapi.Image) []Entry {
	type groupKey struct{ os, release, variant, serial, arch string }
	best := make(map[groupKey]incusapi.Image)
	for _, img := range images {
		if img.Type != "container" || img.Fingerprint == "" {
			continue
		}
		k := groupKey{img.Properties["os"], img.Properties["release"], img.Properties["variant"], img.Properties["serial"], img.Architecture}
		cur, ok := best[k]
		if !ok || rootfsRank(img.Properties["type"]) < rootfsRank(cur.Properties["type"]) {
			best[k] = img
		}
	}
	out := make([]Entry, 0, len(best))
	for _, img := range best {
		aliases := make([]string, 0, len(img.Aliases))
		for _, a := range img.Aliases {
			aliases = append(aliases, a.Name)
		}
		out = append(out, Entry{
			Fingerprint:  img.Fingerprint,
			Architecture: img.Architecture,
			Distribution: img.Properties["os"],
			Release:      img.Properties["release"],
			Version:      img.Properties["serial"],
			Variant:      img.Properties["variant"],
			Type:         img.Properties["type"],
			Aliases:      aliases,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Distribution != b.Distribution {
			return a.Distribution < b.Distribution
		}
		if a.Release != b.Release {
			return a.Release < b.Release
		}
		if a.Variant != b.Variant {
			return a.Variant < b.Variant
		}
		if a.Version != b.Version {
			return a.Version > b.Version // 新构建在前
		}
		if a.Architecture != b.Architecture {
			return a.Architecture < b.Architecture
		}
		return a.Fingerprint < b.Fingerprint
	})
	return out
}
