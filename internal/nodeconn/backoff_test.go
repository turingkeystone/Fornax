package nodeconn

import (
	"math/rand"
	"testing"
	"time"

	"google.golang.org/grpc/keepalive"
)

// --- 退避序列：范围与抖动（设计 §3.3：1–60s 带抖动） ---

func TestBackoffRangeAndJitter(t *testing.T) {
	b := NewBackoff(rand.New(rand.NewSource(42)))
	// 首次尝试上限 1s → 恰 1s。
	if d := b.Next(); d != time.Second {
		t.Fatalf("首次退避应为 1s，得到 %v", d)
	}
	// 指数上限内均匀抖动：attempt n 的取值落在 [1s, min(60s, 2^n s)]。
	for attempt := 1; attempt <= 12; attempt++ {
		cap := time.Second << min(attempt, 6)
		if cap > BackoffMax {
			cap = BackoffMax
		}
		for i := 0; i < 50; i++ {
			b.Reset()
			for j := 0; j < attempt; j++ {
				b.Next()
			}
			d := b.Next()
			if d < BackoffMin || d > cap {
				t.Fatalf("attempt %d 退避 %v 超出 [1s, %v]", attempt, d, cap)
			}
			if d > BackoffMax {
				t.Fatalf("退避 %v 超过 60s 上限", d)
			}
		}
	}
}

func TestBackoffJitterVaries(t *testing.T) {
	// 大上限下不同随机源应产生不同取值（抖动存在）。
	seen := make(map[time.Duration]bool)
	for seed := int64(1); seed <= 20; seed++ {
		b := NewBackoff(rand.New(rand.NewSource(seed)))
		for i := 0; i < 7; i++ {
			b.Next()
		}
		seen[b.Next()] = true
	}
	if len(seen) < 5 {
		t.Fatalf("抖动不足：20 个随机源仅 %d 种取值", len(seen))
	}
}

func TestBackoffReset(t *testing.T) {
	b := NewBackoff(rand.New(rand.NewSource(7)))
	for i := 0; i < 10; i++ {
		b.Next()
	}
	b.Reset()
	if d := b.Next(); d != time.Second {
		t.Fatalf("重置后首次退避应为 1s，得到 %v", d)
	}
}

func TestBackoffDefaultSource(t *testing.T) {
	b := NewBackoff(nil)
	for i := 0; i < 100; i++ {
		d := b.Next()
		if d < BackoffMin || d > BackoffMax {
			t.Fatalf("缺省随机源退避 %v 超出 [1s, 60s]", d)
		}
	}
}

// --- Keepalive 参数（设计 §3.3：周期 60s、超时 20s） ---

func TestDefaultClientKeepalive(t *testing.T) {
	kp := DefaultClientKeepalive()
	want := keepalive.ClientParameters{
		Time:                60 * time.Second,
		Timeout:             20 * time.Second,
		PermitWithoutStream: true,
	}
	if kp != want {
		t.Fatalf("客户端 Keepalive 参数应为 60s/20s/无流许可，得到 %+v", kp)
	}
}

func TestDefaultHeartbeatInterval(t *testing.T) {
	if DefaultHeartbeatInterval != 15*time.Second {
		t.Fatalf("应用心跳周期应为 15s，得到 %v", DefaultHeartbeatInterval)
	}
}
