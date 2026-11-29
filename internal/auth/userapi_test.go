package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestZitadelUserAPIUsernameByID(t *testing.T) {
	pat := "pat-" + strings.Repeat("a", 32) // 测试假值
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		writeTestJSON(w, map[string]any{"user": map[string]any{
			"userId":   "123456",
			"username": "alice",
		}})
	}))
	t.Cleanup(srv.Close)

	api := newZitadelUserAPI(srv.URL+"/", pat, &http.Client{Timeout: 5 * time.Second})
	username, err := api.usernameByID(context.Background(), "123456")
	if err != nil {
		t.Fatalf("usernameByID: %v", err)
	}
	if username != "alice" {
		t.Fatalf("用户名不符: %s", username)
	}
	if gotAuth != "Bearer "+pat {
		t.Fatal("Authorization 头应为 Bearer PAT")
	}
	if gotPath != "/v2/users/123456" {
		t.Fatalf("请求路径不符: %s", gotPath)
	}
}

func TestZitadelUserAPIHumanFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, map[string]any{"user": map[string]any{
			"human": map[string]any{"username": "bob"},
		}})
	}))
	t.Cleanup(srv.Close)
	api := newZitadelUserAPI(srv.URL, "pat-test", srv.Client())
	username, err := api.usernameByID(context.Background(), "1")
	if err != nil || username != "bob" {
		t.Fatalf("应回退 human.username: %q %v", username, err)
	}
}

func TestZitadelUserAPIFailures(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"500", http.StatusInternalServerError, ""},
		{"404", http.StatusNotFound, ""},
		{"401", http.StatusUnauthorized, ""},
		{"坏 JSON", http.StatusOK, "{not-json"},
		{"缺用户名", http.StatusOK, `{"user":{"userId":"1"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.body != "" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
					return
				}
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(srv.Close)
			api := newZitadelUserAPI(srv.URL, "pat-test", srv.Client())
			if _, err := api.usernameByID(context.Background(), "1"); err == nil {
				t.Fatal("应返回错误")
			}
		})
	}
	t.Run("空用户 ID", func(t *testing.T) {
		api := newZitadelUserAPI("http://127.0.0.1:1", "pat-test", &http.Client{})
		if _, err := api.usernameByID(context.Background(), ""); err == nil {
			t.Fatal("空用户 ID 应报错")
		}
	})
	t.Run("错误不含 PAT", func(t *testing.T) {
		pat := "pat-secret-value-12345"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)
		api := newZitadelUserAPI(srv.URL, pat, srv.Client())
		_, err := api.usernameByID(context.Background(), "1")
		if err == nil || strings.Contains(err.Error(), pat) {
			t.Fatalf("错误不得包含 PAT: %v", err)
		}
	})
}
