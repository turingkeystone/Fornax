package executor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// PSI 数值边界与 meminfo 换算溢出回归（复查 M4）：avg 须为 0–100 有限百分比，
// NaN/Inf/负值/超 100 按非法行降级不伪造；meminfo kB×1024 须有溢出防护。

func TestParsePSIStallRejectsNonFiniteAndOutOfRange(t *testing.T) {
	for _, bad := range []string{"NaN", "Inf", "+Inf", "-Inf", "-0.5", "150", "100.01"} {
		fields := []string{"avg10=" + bad, "avg60=0", "avg300=0", "total=0"}
		if _, err := parsePSIStall(fields); err == nil {
			t.Fatalf("avg10=%s 应拒绝（非有限/越界）", bad)
		}
	}
	for _, good := range []string{"0", "0.00", "100", "99.99", "50.5"} {
		fields := []string{"avg10=" + good, "avg60=0", "avg300=0", "total=0"}
		if _, err := parsePSIStall(fields); err != nil {
			t.Fatalf("avg10=%s 应接受: %v", good, err)
		}
	}
}

func TestProcSamplePSIInvalidValueDegraded(t *testing.T) {
	root := writeFakeProc(t, true)
	// some 行 avg10=NaN：非法 → CPU 降级不伪造。
	if err := os.WriteFile(filepath.Join(root, "pressure", "cpu"),
		[]byte("some avg10=NaN avg60=0 avg300=0 total=0\nfull avg10=0 avg60=0 avg300=0 total=0\n"), 0o644); err != nil {
		t.Fatalf("写文件: %v", err)
	}
	s := procFS{root: root}.SampleProc(context.Background())
	if s.CPU != nil {
		t.Fatalf("非法 PSI 不得伪造: %+v", s.CPU)
	}
	var found bool
	for _, d := range s.Degraded {
		if strings.HasPrefix(d, "procfs/pressure/cpu:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应降级标注 procfs/pressure/cpu: %v", s.Degraded)
	}
}

func TestReadMeminfoOverflowGuard(t *testing.T) {
	dir := t.TempDir()
	// MemTotal kB 值 ×1024 溢出 uint64（18446744073709551615 kB）。
	content := "MemTotal:       18446744073709551615 kB\nMemAvailable:    1 kB\n"
	path := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("写文件: %v", err)
	}
	if _, err := readMeminfo(path); err == nil {
		t.Fatal("meminfo 换算溢出应拒绝（不伪造回绕值）")
	}
}
