package main

import (
	"strings"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/auth"
)

// TestLoadConfigSessionRetention（F22-fix 承接 F03-R5）：会话清理宽限期
// 缺省 24h，环境变量/flag 覆盖，非正取值启动失败（错误只含配置项名）。
func TestLoadConfigSessionRetention(t *testing.T) {
	cfg, err := loadConfig(nil, envFromMap(validEnv()))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.SessionRetention != auth.DefaultSessionRetention {
		t.Fatalf("缺省宽限期应为 %v，得到 %v", auth.DefaultSessionRetention, cfg.SessionRetention)
	}
	env := validEnv()
	env["FNX_SESSION_RETENTION"] = "48h"
	cfg, err = loadConfig(nil, envFromMap(env))
	if err != nil || cfg.SessionRetention != 48*time.Hour {
		t.Fatalf("环境变量覆盖不符: %v, %v", cfg.SessionRetention, err)
	}
	cfg, err = loadConfig([]string{"-session-retention", "12h"}, envFromMap(env))
	if err != nil || cfg.SessionRetention != 12*time.Hour {
		t.Fatalf("flag 优先于环境变量不符: %v, %v", cfg.SessionRetention, err)
	}
	bad := validEnv()
	bad["FNX_SESSION_RETENTION"] = "0"
	if _, err := loadConfig(nil, envFromMap(bad)); err == nil || !strings.Contains(err.Error(), "session-retention") {
		t.Fatalf("非正宽限期应启动失败并引用项名，得到 %v", err)
	}
}
