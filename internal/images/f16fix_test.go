package images

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

// F16 复查 M8/M9 验证：并发刷新单飞、失败退避、产品文件数量上限。

// slowSource 为带延迟与请求计数的假 simplestreams 源（索引+产品各计一次）。
func slowSource(t *testing.T, hits *atomic.Int64, delay time.Duration) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /streams/v1/index.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeIndex("streams/v1/images.json")))
	})
	mux.HandleFunc("GET /streams/v1/images.json", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fakeProducts()))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestCatalogConcurrentRefreshSingleFlight（M8）：TTL 过期瞬间并发请求应
// 单飞共享一次拉取（一轮索引+产品=2 次出站），不得 N 倍放大。
func TestCatalogConcurrentRefreshSingleFlight(t *testing.T) {
	st := newTestStore(t)
	var hits atomic.Int64
	srv := slowSource(t, &hits, 80*time.Millisecond)
	srcID := insertSource(t, st, "singleflight", srv.URL, "simplestreams", true)
	s, err := NewService(Config{Store: st, TTL: time.Millisecond, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	if _, err := s.Catalog(ctx, srcID, ""); err != nil {
		t.Fatalf("预热 Catalog: %v", err)
	}
	time.Sleep(5 * time.Millisecond) // TTL 过期
	before := hits.Load()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.Catalog(ctx, srcID, "")
		}()
	}
	wg.Wait()
	if added := hits.Load() - before; added > 2 {
		t.Fatalf("TTL 过期并发刷新应单飞（一轮索引+产品=2 次出站），实际出站 %d 次", added)
	}
}

// TestCatalogFailureBackoff（M8）：拉取失败后短退避窗口内直接返回 ErrUpstream，
// 不再逐请求触发出站尝试。
func TestCatalogFailureBackoff(t *testing.T) {
	st := newTestStore(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	srcID := insertSource(t, st, "backoff", srv.URL, "simplestreams", true)
	s, err := NewService(Config{Store: st, TTL: time.Millisecond, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	if _, err := s.Catalog(ctx, srcID, ""); !errors.Is(err, ErrUpstream) {
		t.Fatalf("首次拉取失败应 ErrUpstream: %v", err)
	}
	first := hits.Load()
	if _, err := s.Catalog(ctx, srcID, ""); !errors.Is(err, ErrUpstream) {
		t.Fatalf("退避窗口内应仍返回 ErrUpstream: %v", err)
	}
	if hits.Load() != first {
		t.Fatalf("失败退避窗口内不应再次出站: %d → %d", first, hits.Load())
	}
}

// TestCatalogProductFileLimit（M9）：索引列出超量产品文件（9 > 上限 8）应
// 整轮拒绝（ErrUpstream），不得无界串行拉取。
func TestCatalogProductFileLimit(t *testing.T) {
	var idx strings.Builder
	idx.WriteString(`{"format":"index:1.0","index":{`)
	for i := 0; i < 9; i++ {
		if i > 0 {
			idx.WriteString(",")
		}
		fmt.Fprintf(&idx, `"p%d":{"datatype":"image-downloads","path":"streams/v1/p%d.json","format":"products:1.0","products":["ubuntu:noble:amd64:default"]}`, i, i)
	}
	idx.WriteString(`}}`)
	indexBody := idx.String()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /streams/v1/index.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(indexBody))
	})
	for i := 0; i < 9; i++ {
		mux.HandleFunc(fmt.Sprintf("GET /streams/v1/p%d.json", i), func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(fakeProducts()))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s := newTestService(srv.Client())
	_, err := s.fetchCatalog(context.Background(), store.ImageSource{RemoteURL: srv.URL, Protocol: "simplestreams", Enabled: true})
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("产品文件数量超出上限应 ErrUpstream 拒绝: %v", err)
	}
}

// TestCatalogAggregateByteBudget（M9 机制级）：累计字节预算（索引+产品合计）
// 超限整轮拒绝。注入极小预算验证约束生效。
func TestCatalogAggregateByteBudget(t *testing.T) {
	srv := newFakeSource(t, "")
	s := newTestService(srv.Client())
	s.maxTotalBytes = 16 // 索引本身即超出预算
	_, err := s.fetchCatalog(context.Background(), store.ImageSource{RemoteURL: srv.URL, Protocol: "simplestreams", Enabled: true})
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("累计字节超出预算应 ErrUpstream 拒绝: %v", err)
	}
}

// TestCatalogTotalFetchTimeout（M9 机制级）：整轮拉取总时限生效——单文件
// 均未超单次超时，但索引+产品合计耗时超出整轮预算时拒绝。
func TestCatalogTotalFetchTimeout(t *testing.T) {
	var hits atomic.Int64
	srv := slowSource(t, &hits, 60*time.Millisecond) // 索引+产品合计约 120ms
	s := newTestService(srv.Client())
	s.fetchBudget = 30 * time.Millisecond
	_, err := s.fetchCatalog(context.Background(), store.ImageSource{RemoteURL: srv.URL, Protocol: "simplestreams", Enabled: true})
	if !errors.Is(err, ErrUpstream) {
		t.Fatalf("整轮拉取超出总时限应 ErrUpstream 拒绝: %v", err)
	}
}
