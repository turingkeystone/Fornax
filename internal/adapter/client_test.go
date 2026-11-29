package adapter

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// 客户端构造校验（地址/Token 必需，地址格式）。
func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient("", "tok", time.Second); err == nil {
		t.Fatal("空地址应拒绝")
	}
	if _, err := NewClient("http://h:8888", "", time.Second); err == nil {
		t.Fatal("空 Token 应拒绝")
	}
	if _, err := NewClient("ftp://h:8888", "tok", time.Second); err == nil {
		t.Fatal("非 http(s) 地址应拒绝")
	}
	if _, err := NewClient("http://h:8888", "tok", time.Second); err != nil {
		t.Fatalf("合法配置应通过: %v", err)
	}
}

// 错误分类：404 → IsNotFound，409 → IsConflict，传输错误非 APIError。
func TestErrorClassification(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	c, err := NewClient(f.addr(), testToken, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	// 404：删除不存在的目标。
	err = c.DeleteTarget(ctx, "00000000-0000-0000-0000-000000000000")
	if !IsNotFound(err) {
		t.Fatalf("删除不存在目标应 404 IsNotFound: %v", err)
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
		t.Fatalf("应为 APIError 404: %v", err)
	}

	// 409：重名角色。
	if _, err := c.CreateRole(ctx, "dup", ""); err != nil {
		t.Fatalf("创建角色: %v", err)
	}
	_, err = c.CreateRole(ctx, "dup", "")
	if !IsConflict(err) {
		t.Fatalf("重名角色应 409 IsConflict: %v", err)
	}

	// 传输错误（服务关闭）非 APIError。
	addr := f.addr()
	f.close()
	c2, _ := NewClient(addr, testToken, time.Second)
	if _, err := c2.ListUsers(ctx); err == nil {
		t.Fatal("服务关闭应传输错误")
	} else if IsNotFound(err) || IsConflict(err) {
		t.Fatalf("传输错误不应分类为 API 404/409: %v", err)
	}
}
