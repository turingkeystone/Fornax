package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/turingkeystone/fornax/internal/store"
)

// TestRunCARotateOutWriteFailure（F22 复查应修-1）：RotateCA 返回即数据库事务
// 已提交；-ca-rotate-out 写失败时错误信息必须明确「轮换已提交」，且轮换摘要
// 须在写文件之前输出到 stderr（否则操作者得到「数据库未变更」的误导断言，
// 且丢失新 CA serial/指纹摘要）。修复前：摘要在写文件之后才打印，写失败
// 直接返回「写入新 CA 公共证书」错误，stderr 无任何摘要 → 本测试失败。
func TestRunCARotateOutWriteFailure(t *testing.T) {
	ctx := context.Background()
	st := newControllerTestStore(t)
	mk := testMasterKeyB64(t)
	_, ca, _, err := buildPKI(ctx, config{CredentialMasterKey: mk, TLSDNSNames: []string{"localhost"}}, st)
	if err != nil {
		t.Fatalf("buildPKI: %v", err)
	}
	oldSerial := ca.Record.SerialNumber

	// 只读目录（非 root 进程不可写）：输出文件写入必然失败。
	roDir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(roDir, 0o500); err != nil {
		t.Fatalf("创建只读目录: %v", err)
	}
	out := filepath.Join(roDir, "ca-new.crt")

	// 捕获 stderr（runCARotate 摘要输出口）。
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	oldStderr := os.Stderr
	os.Stderr = w
	runErr := runCARotate(ctx, config{CredentialMasterKey: mk, CARotateOut: out}, st)
	_ = w.Close()
	os.Stderr = oldStderr
	stderrBytes, _ := io.ReadAll(r)
	_ = r.Close()
	stderr := string(stderrBytes)

	if runErr == nil {
		t.Fatal("输出文件不可写应返回错误")
	}
	// 数据库事实：轮换事务已提交（active CA 已更换）。
	rec, err := st.ActiveCertificateByKind(ctx, store.CertificateCA)
	if err != nil {
		t.Fatalf("读取 active CA: %v", err)
	}
	if rec.SerialNumber == oldSerial {
		t.Fatal("RotateCA 返回后事务应已提交（active CA 应已更换）")
	}
	// 错误信息须明确「已提交」，不得让调用方误判数据库未变更。
	if !strings.Contains(runErr.Error(), "已提交") {
		t.Fatalf("写输出失败的错误应明确轮换已提交，得到: %v", runErr)
	}
	// 摘要须在写文件失败前已输出（含新 serial）。
	if !strings.Contains(stderr, "CA 信任根已轮换") || !strings.Contains(stderr, rec.SerialNumber) {
		t.Fatalf("写输出失败前 stderr 应已含轮换摘要与新 serial，得到: %q", stderr)
	}
}
