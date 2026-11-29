package images

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	incusapi "github.com/lxc/incus/v7/shared/api"

	"github.com/turingkeystone/fornax/internal/store"
)

// 镜像目录解析/SSRF/失败语义测试（httptest 假源，不依赖真实外部镜像源；
// 解析复用 Incus 官方 v7.0.2 simplestreams 解析器）。

const (
	fpRootXz   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpSquashfs = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	fpArm      = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// fakeProducts 为最小官方 simplestreams 产品文件（含 LXC squashfs/root.tar.xz
// 变体、arm64 产品与一个仅 VM 产品）。
func fakeProducts() string {
	return `{
	  "content_id":"images","datatype":"image-downloads","format":"products:1.0",
	  "products":{
	    "ubuntu:noble:amd64:default":{
	      "aliases":"ubuntu/noble/default,ubuntu/24.04/default",
	      "arch":"amd64","os":"Ubuntu","release":"noble","release_title":"24.04 LTS","variant":"default",
	      "versions":{"20261118_07:42":{"items":{
	        "incus.tar.xz":{"ftype":"incus.tar.xz","path":"images/ubuntu/noble/amd64/default/20261118_07:42/incus.tar.xz","sha256":"meta","size":692,
	          "combined_rootxz_sha256":"` + fpRootXz + `","combined_squashfs_sha256":"` + fpSquashfs + `","combined_sha256":"` + fpRootXz + `"},
	        "root.tar.xz":{"ftype":"root.tar.xz","path":"images/ubuntu/noble/amd64/default/20261118_07:42/rootfs.tar.xz","sha256":"root","size":100},
	        "squashfs":{"ftype":"squashfs","path":"images/ubuntu/noble/amd64/default/20261118_07:42/rootfs.squashfs","sha256":"sq","size":200}
	      }}}
	    },
	    "ubuntu:noble:arm64:default":{
	      "aliases":"ubuntu/noble/default",
	      "arch":"arm64","os":"Ubuntu","release":"noble","release_title":"24.04 LTS","variant":"default",
	      "versions":{"20261118_07:42":{"items":{
	        "incus.tar.xz":{"ftype":"incus.tar.xz","path":"images/ubuntu/noble/arm64/default/20261118_07:42/incus.tar.xz","sha256":"meta","size":692,
	          "combined_rootxz_sha256":"` + fpArm + `","combined_sha256":"` + fpArm + `"},
	        "root.tar.xz":{"ftype":"root.tar.xz","path":"images/ubuntu/noble/arm64/default/20261118_07:42/rootfs.tar.xz","sha256":"root","size":100}
	      }}}
	    },
	    "ubuntu:noble:amd64:vm":{
	      "aliases":"ubuntu/noble/vm",
	      "arch":"amd64","os":"Ubuntu","release":"noble","variant":"vm",
	      "versions":{"20261118_07:42":{"items":{
	        "incus.tar.xz":{"ftype":"incus.tar.xz","path":"images/ubuntu/noble/amd64/vm/20261118_07:42/incus.tar.xz","sha256":"meta","size":692,
	          "combined_disk-kvm-img_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
	        "disk.qcow2":{"ftype":"disk-kvm.img","path":"images/ubuntu/noble/amd64/vm/20261118_07:42/disk.qcow2","sha256":"disk","size":300}
	      }}}
	    }
	  }
	}`
}

func fakeIndex(productPath string) string {
	return fmt.Sprintf(`{"format":"index:1.0","index":{"images":{"datatype":"image-downloads","path":%q,"format":"products:1.0","products":["ubuntu:noble:amd64:default"]}}}`, productPath)
}

// newFakeSource 启动假 simplestreams 源；indexOverride 非空时替换索引内容。
func newFakeSource(t *testing.T, indexOverride string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /streams/v1/index.json", func(w http.ResponseWriter, _ *http.Request) {
		idx := fakeIndex("streams/v1/images.json")
		if indexOverride != "" {
			idx = indexOverride
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(idx))
	})
	mux.HandleFunc("GET /streams/v1/images.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeProducts()))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestService(client *http.Client) *Service {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Service{
		ttl: DefaultTTL, client: client,
		cache:    make(map[uuid.UUID]cacheEntry),
		inflight: make(map[uuid.UUID]*fetchCall),
		failures: make(map[uuid.UUID]failureEntry),
	}
}

// TestFetchCatalog 验证官方 simplestreams 解析：LXC 过滤、优先变体（squashfs）、
// 架构映射（amd64→x86_64 / arm64→aarch64）、VM 排除、别名/版本字段。
func TestFetchCatalog(t *testing.T) {
	srv := newFakeSource(t, "")
	s := newTestService(srv.Client())
	src := store.ImageSource{RemoteURL: srv.URL, Protocol: "simplestreams", Enabled: true}
	entries, err := s.fetchCatalog(context.Background(), src)
	if err != nil {
		t.Fatalf("fetchCatalog: %v", err)
	}
	// 仅 2 个 LXC 条目（amd64 + arm64），VM 排除。
	if len(entries) != 2 {
		t.Fatalf("应仅 2 个 LXC 条目: %d (%+v)", len(entries), entries)
	}
	byArch := map[string]Entry{}
	for _, e := range entries {
		byArch[e.Architecture] = e
	}
	x86, ok := byArch["x86_64"]
	if !ok {
		t.Fatalf("应含 x86_64（amd64 映射）: %+v", entries)
	}
	// squashfs 优先变体。
	if x86.Fingerprint != fpSquashfs || x86.Type != "squashfs" {
		t.Fatalf("应取 squashfs 优先变体: %+v", x86)
	}
	if x86.Distribution != "Ubuntu" || x86.Release != "noble" || x86.Version != "20261118_07:42" || x86.Variant != "default" {
		t.Fatalf("发行版/版本/变体字段不符: %+v", x86)
	}
	if len(x86.Aliases) == 0 {
		t.Fatalf("应含别名: %+v", x86)
	}
	arm, ok := byArch["aarch64"]
	if !ok || arm.Fingerprint != fpArm {
		t.Fatalf("应含 aarch64（arm64 映射，root.tar.xz 回退）: %+v", entries)
	}
}

// TestFetchCatalogFailures 验证拉取/解析失败返回明确错误（不伪造）。
func TestFetchCatalogFailures(t *testing.T) {
	ctx := context.Background()
	// HTTP 500。
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(bad.Close)
	s := newTestService(bad.Client())
	if _, err := s.fetchCatalog(ctx, store.ImageSource{RemoteURL: bad.URL, Protocol: "simplestreams", Enabled: true}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("HTTP 500 应 ErrUpstream: %v", err)
	}
	// 索引 JSON 非法。
	badIdx := newFakeSource(t, `{not json`)
	s2 := newTestService(badIdx.Client())
	if _, err := s2.fetchCatalog(ctx, store.ImageSource{RemoteURL: badIdx.URL, Protocol: "simplestreams", Enabled: true}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("非法索引应 ErrUpstream: %v", err)
	}
	// 来源 URL 非法（非 http）。
	s3 := newTestService(nil)
	if _, err := s3.fetchCatalog(ctx, store.ImageSource{RemoteURL: "ftp://example.test", Protocol: "simplestreams", Enabled: true}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("非法来源 URL 应 ErrUpstream: %v", err)
	}
}

// TestSSRFProtection 验证防 SSRF：索引产品路径跨源拒绝、跨源重定向拒绝、
// 来源 URL 校验。
func TestSSRFProtection(t *testing.T) {
	ctx := context.Background()
	// 索引指向其他主机的绝对产品路径 → 拒绝。
	crossIdx := newFakeSource(t, fakeIndex("https://evil.example.test/streams/v1/images.json"))
	s := newTestService(crossIdx.Client())
	if _, err := s.fetchCatalog(ctx, store.ImageSource{RemoteURL: crossIdx.URL, Protocol: "simplestreams", Enabled: true}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("跨源产品路径应 ErrUpstream: %v", err)
	}
	// 跨源重定向 → 拒绝（经 NewService 构建的生产缺省客户端本身，M10：
	// 不用策略复制品，生产路径回归可检出）。重定向目标为可达的其他源：
	// 若策略回归为放行，拉取将成功返回，测试可检出（不可达目标会因连接
	// 失败同样返回 ErrUpstream，掩盖策略回归）。
	other := newFakeSource(t, "")
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/streams/v1/index.json", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	s2, err := NewService(Config{Store: &store.Store{}})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := s2.fetchCatalog(ctx, store.ImageSource{RemoteURL: redirect.URL, Protocol: "simplestreams", Enabled: true}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("跨源重定向应 ErrUpstream: %v", err)
	}
	// resolveSourceURL 纯函数：跨源绝对路径拒绝，同源相对路径放行。
	base, _ := parseSourceBase("https://images.example.test")
	if _, err := resolveSourceURL(base, "https://evil.example.test/x.json"); err == nil {
		t.Fatal("跨源绝对路径应拒绝")
	}
	if _, err := resolveSourceURL(base, "streams/v1/images.json"); err != nil {
		t.Fatalf("同源相对路径应放行: %v", err)
	}
	// 来源 URL 校验：无主机/带用户信息拒绝。
	if _, err := parseSourceBase("https://user:pass@images.example.test"); err == nil {
		t.Fatal("带用户信息的来源 URL 应拒绝")
	}
	if _, err := parseSourceBase("not-a-url"); err == nil {
		t.Fatal("非绝对 URL 应拒绝")
	}
}

// TestSelectEntriesPreference 验证同产品多变体取优先（squashfs > root.tar.xz）与稳定排序。
func TestSelectEntriesPreference(t *testing.T) {
	mk := func(fp, arch, typ, serial string) incusapi.Image {
		return incusapi.Image{
			Fingerprint: fp, Architecture: arch, Type: "container",
			Properties: map[string]string{"os": "Ubuntu", "release": "noble", "variant": "default", "serial": serial, "type": typ},
		}
	}
	images := []incusapi.Image{
		mk(fpRootXz, "x86_64", "root.tar.xz", "20261118_07:42"),
		mk(fpSquashfs, "x86_64", "squashfs", "20261118_07:42"),
		mk("eeee", "x86_64", "root.tar.xz", "20261117_07:42"),
	}
	entries := selectEntries(images)
	if len(entries) != 2 {
		t.Fatalf("应按 serial 分组取优先变体: %d", len(entries))
	}
	if entries[0].Version != "20261118_07:42" || entries[0].Fingerprint != fpSquashfs {
		t.Fatalf("新构建在前且取 squashfs: %+v", entries[0])
	}
	// VM 与非容器排除。
	vm := incusapi.Image{Fingerprint: "ffff", Architecture: "x86_64", Type: "virtual-machine", Properties: map[string]string{"type": "disk-kvm.img"}}
	if got := selectEntries([]incusapi.Image{vm}); len(got) != 0 {
		t.Fatalf("VM 应排除: %+v", got)
	}
}

// TestDefaultClientPolicy（M10）：NewService 构建的生产缺省客户端本身
// （HTTPClient=nil）做重定向策略与超时断言，守护生产路径而非测试复制品。
func TestDefaultClientPolicy(t *testing.T) {
	ctx := context.Background()
	s, err := NewService(Config{Store: &store.Store{}})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if s.client.Timeout != DefaultFetchTimeout {
		t.Fatalf("缺省客户端超时应为 DefaultFetchTimeout: %v", s.client.Timeout)
	}
	s5, err := NewService(Config{Store: &store.Store{}, FetchTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if s5.client.Timeout != 5*time.Second {
		t.Fatalf("配置超时应生效: %v", s5.client.Timeout)
	}
	// 同源重定向 → 跟随并正常解析。
	mux := http.NewServeMux()
	mux.HandleFunc("GET /streams/v1/index.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/moved/index.json", http.StatusFound)
	})
	mux.HandleFunc("GET /moved/index.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeIndex("streams/v1/images.json")))
	})
	mux.HandleFunc("GET /streams/v1/images.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeProducts()))
	})
	same := httptest.NewServer(mux)
	t.Cleanup(same.Close)
	entries, err := s.fetchCatalog(ctx, store.ImageSource{RemoteURL: same.URL, Protocol: "simplestreams", Enabled: true})
	if err != nil || len(entries) != 2 {
		t.Fatalf("同源重定向应跟随并解析: entries=%d err=%v", len(entries), err)
	}
	// 同源重定向循环 → 次数上限拒绝。
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(loop.Close)
	if _, err := s.fetchCatalog(ctx, store.ImageSource{RemoteURL: loop.URL, Protocol: "simplestreams", Enabled: true}); !errors.Is(err, ErrUpstream) {
		t.Fatalf("重定向循环应 ErrUpstream: %v", err)
	}
}
