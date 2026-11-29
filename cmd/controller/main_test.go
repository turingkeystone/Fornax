package main

import "testing"

func TestRunVersion(t *testing.T) {
	if err := run([]string{"-version"}, envFromMap(map[string]string{})); err != nil {
		t.Fatalf("-version 应正常退出: %v", err)
	}
}

func TestRunMissingConfig(t *testing.T) {
	if err := run(nil, envFromMap(map[string]string{})); err == nil {
		t.Fatal("缺少必需配置应启动失败")
	}
}

func TestRunUnreachableDB(t *testing.T) {
	env := validEnv()
	env["FNX_DATABASE_URL"] = "postgres://u:p@127.0.0.1:1/db?sslmode=disable"
	if err := run(nil, envFromMap(env)); err == nil {
		t.Fatal("数据库不可达应启动失败")
	}
}

func TestRunCARotateUnreachableDB(t *testing.T) {
	env := validEnv()
	env["FNX_DATABASE_URL"] = "postgres://u:p@127.0.0.1:1/db?sslmode=disable"
	if err := run([]string{"-ca-rotate"}, envFromMap(env)); err == nil {
		t.Fatal("-ca-rotate 数据库不可达应失败")
	}
}

func TestRunCARotateMissingMasterKey(t *testing.T) {
	env := validEnv()
	delete(env, "FNX_CREDENTIAL_MASTER_KEY")
	if err := run([]string{"-ca-rotate"}, envFromMap(env)); err == nil {
		t.Fatal("-ca-rotate 缺主密钥应失败")
	}
}
