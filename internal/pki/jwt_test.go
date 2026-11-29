package pki

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

func TestNodeTokenRoundtrip(t *testing.T) {
	key := randomMasterKey(t)
	nodeID := uuid.New()
	digest := sha256.Sum256([]byte("test-csr-der"))
	now := time.Now()
	token, err := IssueNodeToken(key, IssueTokenParams{
		NodeID: nodeID, Purpose: store.JWTRegister, CSRDigest: digest[:], Now: now,
	})
	if err != nil {
		t.Fatalf("IssueNodeToken: %v", err)
	}
	claims, err := VerifyNodeToken(key, token, store.JWTRegister, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("VerifyNodeToken: %v", err)
	}
	if claims.NodeID != nodeID.String() || claims.Purpose != string(store.JWTRegister) {
		t.Fatalf("声明不符: %+v", claims)
	}
	if claims.CSRSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("csr_sha256 声明不符")
	}
	if claims.ID == "" {
		t.Fatal("jti 不应为空")
	}
	if d := claims.ExpiresAt.Sub(claims.IssuedAt.Time); d != TokenTTL {
		t.Fatalf("有效期应为 120 秒，得到 %v", d)
	}
	// 边界：恰到期前可用，到期即拒。
	if _, err := VerifyNodeToken(key, token, store.JWTRegister, now.Add(TokenTTL-time.Second)); err != nil {
		t.Fatalf("到期前应可用: %v", err)
	}
	if _, err := VerifyNodeToken(key, token, store.JWTRegister, now.Add(TokenTTL)); !errors.Is(err, ErrJWTExpired) {
		t.Fatalf("到期应拒绝，得到 %v", err)
	}
}

func TestNodeTokenRejects(t *testing.T) {
	key := randomMasterKey(t)
	otherKey := randomMasterKey(t)
	nodeID := uuid.New()
	now := time.Now()
	token, err := IssueNodeToken(key, IssueTokenParams{NodeID: nodeID, Purpose: store.JWTRegister, Now: now})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("过期", func(t *testing.T) {
		if _, err := VerifyNodeToken(key, token, store.JWTRegister, now.Add(TokenTTL+time.Second)); !errors.Is(err, ErrJWTExpired) {
			t.Fatalf("应 ErrJWTExpired，得到 %v", err)
		}
	})
	t.Run("错误用途", func(t *testing.T) {
		if _, err := VerifyNodeToken(key, token, store.JWTRecover, now); !errors.Is(err, ErrJWTPurpose) {
			t.Fatalf("应 ErrJWTPurpose，得到 %v", err)
		}
	})
	t.Run("错误签名密钥", func(t *testing.T) {
		if _, err := VerifyNodeToken(otherKey, token, store.JWTRegister, now); !errors.Is(err, ErrJWTSignature) {
			t.Fatalf("应 ErrJWTSignature，得到 %v", err)
		}
	})
	t.Run("篡改载荷", func(t *testing.T) {
		parts := strings.Split(token, ".")
		tampered := parts[0] + "." + parts[1] + "x" + "." + parts[2]
		if _, err := VerifyNodeToken(key, tampered, store.JWTRegister, now); err == nil {
			t.Fatal("篡改令牌应拒绝")
		}
	})
	t.Run("结构非法", func(t *testing.T) {
		if _, err := VerifyNodeToken(key, "not-a-jwt", store.JWTRegister, now); !errors.Is(err, ErrJWTMalformed) {
			t.Fatalf("应 ErrJWTMalformed，得到 %v", err)
		}
	})
	t.Run("算法不符 HS512", func(t *testing.T) {
		claims := NodeTokenClaims{
			NodeID: nodeID.String(), Purpose: string(store.JWTRegister),
			RegisteredClaims: jwt.RegisteredClaims{
				ID: uuid.NewString(), IssuedAt: jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(TokenTTL)),
			},
		}
		hs512, err := jwt.NewWithClaims(jwt.SigningMethodHS512, claims).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyNodeToken(key, hs512, store.JWTRegister, now); !errors.Is(err, ErrJWTSignature) {
			t.Fatalf("HS512 应拒绝，得到 %v", err)
		}
	})
	t.Run("长有效期", func(t *testing.T) {
		claims := NodeTokenClaims{
			NodeID: nodeID.String(), Purpose: string(store.JWTRegister),
			RegisteredClaims: jwt.RegisteredClaims{
				ID: uuid.NewString(), IssuedAt: jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			},
		}
		long, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyNodeToken(key, long, store.JWTRegister, now); !errors.Is(err, ErrJWTMalformed) {
			t.Fatalf("超过 120 秒有效期应拒绝，得到 %v", err)
		}
	})
	t.Run("缺少 exp", func(t *testing.T) {
		claims := NodeTokenClaims{
			NodeID: nodeID.String(), Purpose: string(store.JWTRegister),
			RegisteredClaims: jwt.RegisteredClaims{ID: uuid.NewString(), IssuedAt: jwt.NewNumericDate(now)},
		}
		noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyNodeToken(key, noExp, store.JWTRegister, now); !errors.Is(err, ErrJWTMalformed) {
			t.Fatalf("缺少 exp 应拒绝，得到 %v", err)
		}
	})
	t.Run("未来签发", func(t *testing.T) {
		if _, err := VerifyNodeToken(key, token, store.JWTRegister, now.Add(-time.Minute)); err == nil {
			t.Fatal("iat 在未来应拒绝")
		}
	})
}

func TestIssueNodeTokenInvalidParams(t *testing.T) {
	key := randomMasterKey(t)
	if _, err := IssueNodeToken(key[:16], IssueTokenParams{NodeID: uuid.New(), Purpose: store.JWTRegister}); err == nil {
		t.Fatal("非 32 字节密钥应拒绝")
	}
	if _, err := IssueNodeToken(key, IssueTokenParams{NodeID: uuid.New(), Purpose: "other"}); err == nil {
		t.Fatal("未知用途应拒绝")
	}
	if _, err := IssueNodeToken(key, IssueTokenParams{Purpose: store.JWTRegister}); err == nil {
		t.Fatal("空节点标识应拒绝")
	}
	if _, err := IssueNodeToken(key, IssueTokenParams{NodeID: uuid.New(), Purpose: store.JWTRegister, CSRDigest: []byte("short")}); err == nil {
		t.Fatal("非法摘要长度应拒绝")
	}
}

func TestConsumeJWTConcurrentOneWinner(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	nodeID := mustNode(t, st)
	jti := uuid.NewString()
	expires := time.Now().Add(TokenTTL)

	const n = 16
	results := make([]bool, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = st.ConsumeJWT(ctx, jti, nodeID, store.JWTRegister, expires)
		}()
	}
	wg.Wait()
	wins := 0
	for i, ok := range results {
		if errs[i] != nil {
			t.Fatalf("ConsumeJWT[%d]: %v", i, errs[i])
		}
		if ok {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("并发消费应恰一个成功，得到 %d", wins)
	}
	// 再次消费仍拒绝。
	ok, err := st.ConsumeJWT(ctx, jti, nodeID, store.JWTRegister, expires)
	if err != nil || ok {
		t.Fatalf("重放应拒绝: %v %v", ok, err)
	}
	if n := countRows(t, st, "jwt_consumptions"); n != 1 {
		t.Fatalf("消费记录应恰一行，得到 %d", n)
	}
}

func TestConsumeJWTTxAtomicWithIssue(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ca := newTestCA(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	key := randomMasterKey(t)
	digest := sha256.Sum256([]byte("test-csr-der"))
	token, err := IssueNodeToken(key, IssueTokenParams{
		NodeID: nodeID, Purpose: store.JWTRegister, CSRDigest: digest[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyNodeToken(key, token, store.JWTRegister, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// 提交路径：消费 + 签发登记同事务落库。
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.ConsumeJWTTx(ctx, tx, claims.ID, nodeID, store.JWTRegister, claims.ExpiresAt.Time)
	if err != nil || !first {
		t.Fatalf("首次消费: %v %v", first, err)
	}
	csrKey := newGatewayKey(t)
	csr, err := NewGatewayCSR(nodeID, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.IssueGatewayCertificateTx(ctx, st, tx, nodeID, csr); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, st, "jwt_consumptions"); n != 1 {
		t.Fatalf("消费应落库，得到 %d", n)
	}
	if n := countRows(t, st, "certificates"); n != 2 { // CA + 客户端
		t.Fatalf("签发应落库，得到 %d", n)
	}

	// 同一 jti 在新事务中消费失败（重放），事务内签发随之回滚。
	tx2, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err = store.ConsumeJWTTx(ctx, tx2, claims.ID, nodeID, store.JWTRegister, claims.ExpiresAt.Time)
	if err != nil {
		t.Fatal(err)
	}
	if first {
		t.Fatal("重放消费应返回 false")
	}
	_ = tx2.Rollback(ctx)
	if n := countRows(t, st, "certificates"); n != 2 {
		t.Fatal("重放不应新增登记")
	}
}

func TestConsumeJWTInvalidParams(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	nodeID := mustNode(t, st)
	if _, err := st.ConsumeJWT(ctx, "", nodeID, store.JWTRegister, time.Now()); err == nil {
		t.Fatal("空 jti 应拒绝")
	}
	if _, err := st.ConsumeJWT(ctx, uuid.NewString(), nodeID, "other", time.Now()); err == nil {
		t.Fatal("未知用途应拒绝")
	}
}
