package buildinfo

import "testing"

func TestDefaults(t *testing.T) {
	if Version != "dev" {
		t.Errorf("Version 默认值 = %q, 期望 %q", Version, "dev")
	}
	if Commit != "unknown" {
		t.Errorf("Commit 默认值 = %q, 期望 %q", Commit, "unknown")
	}
	if Date != "unknown" {
		t.Errorf("Date 默认值 = %q, 期望 %q", Date, "unknown")
	}
}

func TestStringDefaults(t *testing.T) {
	want := "version=dev commit=unknown date=unknown"
	if got := String(); got != want {
		t.Errorf("String() = %q, 期望 %q", got, want)
	}
}

func TestStringInjected(t *testing.T) {
	origVersion, origCommit, origDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origVersion, origCommit, origDate
	})

	// 模拟 ldflags -X 注入后的取值。
	Version = "v1.2.3"
	Commit = "abc1234"
	Date = "2026-11-24T00:00:00Z"

	want := "version=v1.2.3 commit=abc1234 date=2026-11-24T00:00:00Z"
	if got := String(); got != want {
		t.Errorf("String() = %q, 期望 %q", got, want)
	}
}
