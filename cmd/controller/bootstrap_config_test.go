package main

import (
	"strings"
	"testing"
)

// F19-fix：首管理员自举清单配置接入（flag > 环境变量 > 缺省空；非法启动失败）。

func TestLoadConfigBootstrapAdminSubjects(t *testing.T) {
	// 缺省空（不生效）。
	cfg, err := loadConfig(nil, envFromMap(validEnv()))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Auth.BootstrapAdminSubjects != "" {
		t.Fatalf("缺省自举清单应为空: %q", cfg.Auth.BootstrapAdminSubjects)
	}

	// 环境变量注入。
	env := validEnv()
	env["FNX_BOOTSTRAP_ADMIN_SUBJECTS"] = "sub-1, https://id.example.test|sub-2"
	cfg, err = loadConfig(nil, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Auth.BootstrapAdminSubjects != env["FNX_BOOTSTRAP_ADMIN_SUBJECTS"] {
		t.Fatalf("环境变量未接入: %q", cfg.Auth.BootstrapAdminSubjects)
	}

	// flag 优先于环境变量。
	cfg, err = loadConfig([]string{"-bootstrap-admin-subjects", "sub-9"}, envFromMap(env))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Auth.BootstrapAdminSubjects != "sub-9" {
		t.Fatalf("flag 应优先于环境变量: %q", cfg.Auth.BootstrapAdminSubjects)
	}
}

func TestLoadConfigBootstrapAdminSubjectsInvalid(t *testing.T) {
	for _, raw := range []string{
		"https://id.example.test|", // 缺 subject
		"|sub-1",                   // 缺 issuer
		"not-a-url|sub-1",          // issuer 非绝对 http(s) URL
		"a|b|c",                    // 多个分隔符
	} {
		env := validEnv()
		env["FNX_BOOTSTRAP_ADMIN_SUBJECTS"] = raw
		_, err := loadConfig(nil, envFromMap(env))
		if err == nil || !strings.Contains(err.Error(), "FNX_BOOTSTRAP_ADMIN_SUBJECTS") {
			t.Fatalf("非法清单 %q 应启动失败并引用配置项名: %v", raw, err)
		}
	}
}
