package nodehub

import (
	"testing"
	"time"
)

// TestChannelInitialParameters 断言管理通道联调初始值（设计 §3.3）：
// 应用心跳 15s、超时 45s、完整对账 60s、监控上报 10s、Keepalive 60s/20s。
func TestChannelInitialParameters(t *testing.T) {
	cases := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"心跳周期", DefaultHeartbeatInterval, 15 * time.Second},
		{"心跳超时", DefaultHeartbeatTimeout, 45 * time.Second},
		{"完整对账", DefaultReconcileInterval, 60 * time.Second},
		{"监控上报", DefaultMetricsInterval, 10 * time.Second},
		{"Keepalive 周期", DefaultKeepaliveTime, 60 * time.Second},
		{"Keepalive 超时", DefaultKeepaliveTimeout, 20 * time.Second},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Fatalf("%s应为 %v，得到 %v", c.name, c.want, c.got)
		}
	}
}
