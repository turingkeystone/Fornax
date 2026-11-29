package nodehub

import (
	"context"
	"sync"
	"testing"
	"time"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
)

// 本文件为 F09 复查 M9 的验证测试：无截止上下文的流写须有写超时上界——
// stuck 流（对端停读但心跳存活）下发送协程不得无界累积。

// TestSendCtxWithoutDeadlineBounded 无截止 ctx 的 sendCtx 在阻塞流上须于
// 写超时内返回并关断连接（而非永久阻塞、协程随发送次数累积）。
func TestSendCtxWithoutDeadlineBounded(t *testing.T) {
	ss := &stallStream{started: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &nodeConn{stream: ss, ctx: ctx, cancel: cancel, sendTimeout: 100 * time.Millisecond}

	done := make(chan error, 1)
	go func() { done <- c.sendCtx(context.Background(), &nodev1.ControllerMessage{}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("阻塞写应返回错误")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("M9: 无截止 ctx 的流写应有写超时上界，否则 stuck 流下发送协程无界累积")
	}
	<-ss.started
	if ctx.Err() == nil {
		t.Fatal("M9: 写超时应关断连接（解除钉住的写）")
	}
	close(ss.release)
}

// TestSendCtxNoDeadlineNoAccumulation 并发多次无截止发送在 stuck 流上须
// 全部有界返回（每连接至多一个待决发送被钉住，超时即关断解除其余）。
func TestSendCtxNoDeadlineNoAccumulation(t *testing.T) {
	ss := &stallStream{started: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &nodeConn{stream: ss, ctx: ctx, cancel: cancel, sendTimeout: 100 * time.Millisecond}

	const n = 5
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- c.sendCtx(context.Background(), &nodev1.ControllerMessage{})
		}()
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("M9: stuck 流下并发无截止发送应全部有界返回，不得累积阻塞协程")
	}
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("阻塞写应返回错误")
		}
	}
	close(ss.release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.pendingWrites.Load() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := c.pendingWrites.Load(); got != 0 {
		t.Fatalf("M9: 释放后在途写协程应全部退出，计数 %d", got)
	}
}
