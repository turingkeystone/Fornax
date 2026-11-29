package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

func TestNeedsRenewalThreshold(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	half := nb.Add(45 * 24 * time.Hour)
	cases := []struct {
		name string
		now  time.Time
		want bool
	}{
		{"签发时刻", nb, false},
		{"过半前一秒", half.Add(-time.Second), false},
		{"恰过半", half, true},
		{"过半后一秒", half.Add(time.Second), true},
		{"到期时刻", na, true},
		{"已过期", na.Add(time.Hour), true},
	}
	for _, c := range cases {
		if got := NeedsRenewal(nb, na, c.now); got != c.want {
			t.Fatalf("%s: 期望 %v，得到 %v", c.name, c.want, got)
		}
	}
}

func TestServerCertManagerRenewIfDue(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	m, err := NewServerCertManager(ctx, ca, st, []string{"controller.example.test"})
	if err != nil {
		t.Fatalf("NewServerCertManager: %v", err)
	}
	first := m.Record()

	// 过半前不续。
	renewed, err := m.RenewIfDue(ctx, first.NotBefore.Add(44*24*time.Hour))
	if err != nil || renewed {
		t.Fatalf("过半前不应续期: %v %v", renewed, err)
	}
	if m.Record().SerialNumber != first.SerialNumber {
		t.Fatal("未续期不应更换证书")
	}

	// 过半后续期：新证书 active，旧证书 superseded。
	renewed, err = m.RenewIfDue(ctx, first.NotBefore.Add(46*24*time.Hour))
	if err != nil || !renewed {
		t.Fatalf("过半后应续期: %v %v", renewed, err)
	}
	second := m.Record()
	if second.SerialNumber == first.SerialNumber {
		t.Fatal("续期应签发新证书")
	}
	old, err := st.CertificateBySerial(ctx, first.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != store.CertSuperseded {
		t.Fatalf("旧证书应 superseded，得到 %s", old.Status)
	}
	if second.Status != store.CertActive {
		t.Fatalf("新证书应 active，得到 %s", second.Status)
	}

	// 并发触发只续期一次（双检）。注入时刻取旧证书恰过半：续期后的新证书
	// NotBefore 严格更晚，其过半时刻晚于注入时刻，故不会被重复判定为到期。
	// x509 有效期精度为秒：先等待跨过整秒边界，保证新证书 NotBefore 严格更晚。
	time.Sleep(time.Until(second.NotBefore.Add(time.Second)) + 10*time.Millisecond)
	var wg sync.WaitGroup
	results := make([]bool, 8)
	errs := make([]error, 8)
	due := second.NotBefore.Add(45 * 24 * time.Hour)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = m.RenewIfDue(ctx, due)
		}()
	}
	wg.Wait()
	n := 0
	for i, r := range results {
		if errs[i] != nil {
			t.Fatalf("并发续期[%d]: %v", i, errs[i])
		}
		if r {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("并发续期应恰一次成功，得到 %d", n)
	}
}

// dialTLS 以 CA 信任池握手并返回对端证书。
func dialTLS(t *testing.T, addr string, ca *CA, serverName string) *x509.Certificate {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:    ca.CertPool(),
		ServerName: serverName,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("TLS 握手: %v", err)
	}
	defer conn.Close()
	peer := conn.ConnectionState().PeerCertificates
	if len(peer) == 0 {
		t.Fatal("握手未取得对端证书")
	}
	return peer[0]
}

func TestServerCertHotSwap(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	const serverName = "controller.example.test"
	m, err := NewServerCertManager(ctx, ca, st, []string{serverName})
	if err != nil {
		t.Fatal(err)
	}

	// TLS 监听使用管理器的配置；续期不重建监听。
	ln, err := tls.Listen("tcp", "127.0.0.1:0", m.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn) // echo
			}()
		}
	}()
	addr := ln.Addr().String()

	firstSerial := m.Record().SerialNumber
	leaf := dialTLS(t, addr, ca, serverName)
	if leaf.SerialNumber.String() != firstSerial {
		t.Fatal("握手证书应为当前登记证书")
	}

	// 保持旧连接可用（不中断），同时续期。
	oldConn, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs: ca.CertPool(), ServerName: serverName, MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer oldConn.Close()

	renewed, err := m.RenewIfDue(ctx, m.Record().NotBefore.Add(46*24*time.Hour))
	if err != nil || !renewed {
		t.Fatalf("续期: %v %v", renewed, err)
	}
	newSerial := m.Record().SerialNumber
	if newSerial == firstSerial {
		t.Fatal("续期应更换证书")
	}

	// 旧连接仍可读写（监听与既有连接不受影响）。
	msg := []byte("ping-after-renewal")
	if _, err := oldConn.Write(msg); err != nil {
		t.Fatalf("旧连接写入: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(oldConn, buf); err != nil {
		t.Fatalf("旧连接读取: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatal("旧连接回显不符")
	}

	// 新握手取得续期后的证书。
	leaf = dialTLS(t, addr, ca, serverName)
	if leaf.SerialNumber.String() != newSerial {
		t.Fatal("续期后新握手应取得新证书")
	}

	// 续期期间并发握手（竞争检测：GetCertificate 原子读取）。
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				conn, err := tls.Dial("tcp", addr, &tls.Config{
					RootCAs: ca.CertPool(), ServerName: serverName, MinVersion: tls.VersionTLS13,
				})
				if err != nil {
					t.Errorf("并发握手: %v", err)
					return
				}
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()
}

func TestRunRenewalLoopStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	m, err := NewServerCertManager(ctx, ca, st, []string{"controller.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		m.RunRenewalLoop(ctx, 5*time.Millisecond)
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunRenewalLoop 应在 ctx 取消后退出")
	}
	// 未到期不续期。
	if m.Record().Status != store.CertActive {
		t.Fatal("未到期证书应保持 active")
	}
}

func TestVerifyServerCertificate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	const serverName = "controller.example.test"
	issued, err := ca.IssueServerCertificate(ctx, st, []string{serverName})
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.VerifyServerCertificate(ctx, st, issued.Certificate, serverName, time.Now()); err != nil {
		t.Fatalf("VerifyServerCertificate: %v", err)
	}
	// DNS 名称不符拒绝。
	if err := ca.VerifyServerCertificate(ctx, st, issued.Certificate, "other.example.test", time.Now()); err == nil {
		t.Fatal("DNS 名称不符应拒绝")
	}
	// 过期拒绝。
	if err := ca.VerifyServerCertificate(ctx, st, issued.Certificate, serverName, issued.Certificate.NotAfter.Add(time.Hour)); err == nil {
		t.Fatal("过期证书应拒绝")
	}
	// 撤销拒绝。
	if err := st.RevokeCertificate(ctx, issued.Record.SerialNumber, "test"); err != nil {
		t.Fatal(err)
	}
	err = ca.VerifyServerCertificate(ctx, st, issued.Certificate, serverName, time.Now())
	if !errors.Is(err, ErrCertRevoked) {
		t.Fatalf("撤销后应拒绝，得到 %v", err)
	}
}
