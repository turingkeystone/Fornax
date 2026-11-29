package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/turingkeystone/fornax/internal/store"
)

func TestBootstrapFirstInstall(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	ca := newTestCA(t, st, enc)

	if !ca.Certificate.IsCA || !ca.Certificate.BasicConstraintsValid {
		t.Fatal("CA 证书应含 CA 基本约束")
	}
	if ca.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatal("CA 应使用 ECDSA 密钥")
	}
	if pub, ok := ca.Certificate.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		t.Fatal("CA 应使用 P-256 曲线")
	}
	// 10 年有效期（日历 AddDate，允许执行耗时误差）。
	wantAfter := ca.Certificate.NotBefore.AddDate(CAValidityYears, 0, 0)
	if d := ca.Certificate.NotAfter.Sub(wantAfter); d > time.Minute || d < -time.Minute {
		t.Fatalf("CA 有效期应为 10 年，偏差 %v", d)
	}
	if ca.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("CA 应含 CertSign 用途")
	}

	// 材料与登记落库且一致。
	if n := countRows(t, st, "ca_material"); n != 1 {
		t.Fatalf("ca_material 应恰一行，得到 %d", n)
	}
	rec, err := st.CertificateBySerial(ctx, ca.Certificate.SerialNumber.String())
	if err != nil {
		t.Fatalf("查询 CA 登记: %v", err)
	}
	if rec.Kind != store.CertificateCA || rec.Status != store.CertActive {
		t.Fatalf("CA 登记不符: %+v", rec)
	}
	if rec.FingerprintSHA256 != FingerprintSHA256(ca.Certificate.Raw) {
		t.Fatal("登记指纹与证书不符")
	}
	mat, err := st.LoadCAMaterial(ctx)
	if err != nil {
		t.Fatalf("读取材料: %v", err)
	}
	if mat.EncryptionKeyVersion != enc.KeyVersion() {
		t.Fatal("材料密钥版本不符")
	}
	// 库内不得出现明文私钥：密文解密后等于 PKCS#8 序列化。
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := enc.Open(mat.EncryptedPrivateKey)
	if err != nil {
		t.Fatalf("解密 CA 私钥: %v", err)
	}
	if string(opened) != string(keyDER) {
		t.Fatal("材料私钥与 CA 不一致")
	}
}

func TestBootstrapReloadIdempotent(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	first := newTestCA(t, st, enc)

	second, err := Bootstrap(ctx, st, enc)
	if err != nil {
		t.Fatalf("重载 Bootstrap: %v", err)
	}
	if second.Certificate.SerialNumber.Cmp(first.Certificate.SerialNumber) != 0 {
		t.Fatal("重载应加载同一 CA，而非重建")
	}
	if !second.PrivateKey.Equal(first.PrivateKey) {
		t.Fatal("重载私钥应与首装一致")
	}
	if n := countRows(t, st, "ca_material"); n != 1 {
		t.Fatalf("重载不应新增材料行，得到 %d", n)
	}
	if n := countRows(t, st, "certificates"); n != 1 {
		t.Fatalf("重载不应新增证书登记，得到 %d", n)
	}
}

func TestBootstrapConcurrentFirstInstall(t *testing.T) {
	st := newTestStore(t)
	enc := newEncryptor(t)
	const n = 8
	cas := make([]*CA, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cas[i], errs[i] = Bootstrap(context.Background(), st, enc)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("并发 Bootstrap[%d]: %v", i, err)
		}
	}
	for i := 1; i < n; i++ {
		if cas[i].Certificate.SerialNumber.Cmp(cas[0].Certificate.SerialNumber) != 0 {
			t.Fatal("并发首装应收敛到同一 CA")
		}
	}
	if n := countRows(t, st, "ca_material"); n != 1 {
		t.Fatalf("并发首装后材料应恰一行，得到 %d", n)
	}
}

// TestBootstrapConcurrentFirstInstallPoolContention 以大于连接池上限
// （DefaultConfig MaxConns=10）的并发度复现首装观察窗口：协程在材料读取与
// 登记读取之间可能等待连接，恰逢对方首装事务提交，两条语句快照跨越提交点。
// 断言与 TestBootstrapConcurrentFirstInstall 一致：全部成功且收敛到同一 CA。
func TestBootstrapConcurrentFirstInstallPoolContention(t *testing.T) {
	const rounds = 3
	const n = 32
	for r := range rounds {
		st := newTestStore(t)
		enc := newEncryptor(t)
		cas := make([]*CA, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cas[i], errs[i] = Bootstrap(context.Background(), st, enc)
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d 并发 Bootstrap[%d]: %v", r, i, err)
			}
		}
		for i := 1; i < n; i++ {
			if cas[i].Certificate.SerialNumber.Cmp(cas[0].Certificate.SerialNumber) != 0 {
				t.Fatalf("round %d 并发首装应收敛到同一 CA", r)
			}
		}
		if got := countRows(t, st, "ca_material"); got != 1 {
			t.Fatalf("round %d 并发首装后材料应恰一行，得到 %d", r, got)
		}
		st.Close()
	}
}

func TestBootstrapRecoveryMaterialMissing(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	newTestCA(t, st, enc)

	// 材料丢失但证书登记仍在 → 恢复错误，不静默重建。
	if _, err := st.Pool().Exec(ctx, "DELETE FROM ca_material"); err != nil {
		t.Fatal(err)
	}
	_, err := Bootstrap(ctx, st, enc)
	if !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("材料缺失应返回 ErrRecoveryRequired，得到 %v", err)
	}
	if n := countRows(t, st, "ca_material"); n != 0 {
		t.Fatal("不得静默重建材料")
	}
}

func TestBootstrapRecoveryInconsistent(t *testing.T) {
	ctx := context.Background()

	t.Run("私钥密文篡改", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		if _, err := st.Pool().Exec(ctx,
			`UPDATE ca_material SET encrypted_private_key = set_byte(encrypted_private_key, 5, get_byte(encrypted_private_key, 5) # 255)`); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("篡改密文应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("错误主密钥", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		other, err := NewEncryptor(randomMasterKey(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, other); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("错误主密钥应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("私钥与证书不匹配", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		// 以另一把随机密钥的密文替换材料私钥。
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(otherKey)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := enc.Seal(der)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx,
			"UPDATE ca_material SET encrypted_private_key = $1", sealed); err != nil {
			t.Fatal(err)
		}
		_, err = Bootstrap(ctx, st, enc)
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("私钥不匹配应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("证书登记指纹不一致", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		if _, err := st.Pool().Exec(ctx,
			"UPDATE certificates SET fingerprint_sha256 = 'deadbeef' WHERE kind = 'ca'"); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("登记不一致应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("材料证书被替换", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		// 另建一个 CA，把其证书 PEM 写入材料（私钥仍为原 CA）。
		otherSt := newTestStore(t)
		other := newTestCA(t, otherSt, newEncryptor(t))
		if _, err := st.Pool().Exec(ctx,
			"UPDATE ca_material SET certificate_pem = $1", other.CertificatePEM); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("材料证书被替换应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("密钥版本不符", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		if _, err := st.Pool().Exec(ctx,
			"UPDATE ca_material SET encryption_key_version = '99'"); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("密钥版本不符应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("材料 PEM 非法", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		if _, err := st.Pool().Exec(ctx,
			"UPDATE ca_material SET certificate_pem = 'not-a-pem'"); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("材料 PEM 非法应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("CA 登记缺失", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		// 材料仍在但 CA 登记丢失 → 恢复错误，不静默重建。
		if _, err := st.Pool().Exec(ctx,
			"DELETE FROM certificates WHERE kind = 'ca'"); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("CA 登记缺失应返回恢复错误，得到 %v", err)
		}
		if n := countRows(t, st, "ca_material"); n != 1 {
			t.Fatal("不得静默重建材料")
		}
	})

	t.Run("PKCS#8 损坏", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		// 密文合法（可解密）但明文不是合法 PKCS#8 结构。
		sealed, err := enc.Seal([]byte("not-a-pkcs8-key"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx,
			"UPDATE ca_material SET encrypted_private_key = $1", sealed); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("PKCS#8 损坏应返回恢复错误，得到 %v", err)
		}
	})

	t.Run("非 ECDSA 密钥", func(t *testing.T) {
		st := newTestStore(t)
		enc := newEncryptor(t)
		newTestCA(t, st, enc)
		// 合法 PKCS#8 但为 Ed25519 密钥（非 ECDSA）。
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := enc.Seal(der)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx,
			"UPDATE ca_material SET encrypted_private_key = $1", sealed); err != nil {
			t.Fatal(err)
		}
		if _, err := Bootstrap(ctx, st, enc); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("非 ECDSA 密钥应返回恢复错误，得到 %v", err)
		}
	})
}
