package enroll

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

func (f *fixture) mustUser(t *testing.T) uuid.UUID {
	t.Helper()
	u, err := f.st.UpsertUser(context.Background(), "https://id.example.test", uuid.NewString(), "user-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("创建用户: %v", err)
	}
	return u.ID
}

func countActiveGatewayCerts(t *testing.T, st *store.Store, nodeID uuid.UUID) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM certificates WHERE kind='gateway_client' AND node_id=$1 AND status='active'",
		nodeID).Scan(&n); err != nil {
		t.Fatalf("统计有效网关证书: %v", err)
	}
	return n
}

// recoverRequest 构造恢复请求体（新密钥 + CSR + purpose=recover 令牌）。
func recoverRequest(t *testing.T, nodeID uuid.UUID, jwtKey []byte) map[string]string {
	t.Helper()
	key := newGatewayKey(t)
	csrPEM, digest := gatewayCSR(t, nodeID, key)
	token := nodeToken(t, jwtKey, nodeID, store.JWTRecover, digest)
	return map[string]string{"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token}
}

// TestRecoverExpiredAuto 证书过期后自动恢复：无需批准，签发新证书。
func TestRecoverExpiredAuto(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)

	// 旧证书已过期（实际有效期在过去），登记仍 active（簿记不替代时间核验）。
	key := newGatewayKey(t)
	past := time.Now().Add(-48 * time.Hour)
	f.mustGatewayCert(t, nodeID, key, past.Add(-24*time.Hour), past)

	resp := postJSON(t, client, srv.URL+"/node/v1/recover", recoverRequest(t, nodeID, jwtKey))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("过期自动恢复应 200，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	var body struct {
		ClientCertPEM string `json:"client_cert_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	leaf := parseCertPEM(t, body.ClientCertPEM)
	if _, err := f.ca.VerifyGatewayCertificate(context.Background(), f.st, leaf, time.Now()); err != nil {
		t.Fatalf("新证书核验: %v", err)
	}
	// 无批准记录被消费（自动恢复）。
	if n := countRows(t, f.st, "node_recovery_approvals"); n != 0 {
		t.Fatalf("自动恢复不应有批准记录，得到 %d", n)
	}
	if n := countActiveGatewayCerts(t, f.st, nodeID); n != 2 {
		t.Fatalf("过期旧证书(active簿记)+新证书应为 2，得到 %d", n)
	}
}

// TestRecoverValidOldRequiresApproval 旧证书仍有效：无批准拒绝。
func TestRecoverValidOldRequiresApproval(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	f.registerViaHTTP(t, srv.URL, nodeID, jwtKey) // 有效旧证书

	resp := postJSON(t, client, srv.URL+"/node/v1/recover", recoverRequest(t, nodeID, jwtKey))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || errorCode(t, resp) != "recovery_approval_required" {
		t.Fatalf("无批准应 403 recovery_approval_required，得到 %d %s", resp.StatusCode, errorCode(t, resp))
	}
	// 原子性：不留新证书、不消费 jti。
	if n := countGatewayCerts(t, f.st); n != 1 {
		t.Fatalf("拒绝后网关证书应仍为 1，得到 %d", n)
	}
	if n := countRows(t, f.st, "jwt_consumptions"); n != 1 {
		t.Fatalf("拒绝后 jti 消费应仍为 1（注册），得到 %d", n)
	}
}

// TestRecoverWithApprovalRevokesOld 管理员批准后恢复：签发新证书并撤销旧证书，
// 批准记录被消费（一次性）。
func TestRecoverWithApprovalRevokesOld(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	reg := f.registerViaHTTP(t, srv.URL, nodeID, jwtKey)

	admin := f.mustUser(t)
	approval, err := f.svc.ApproveRecovery(context.Background(), nodeID, admin)
	if err != nil {
		t.Fatalf("ApproveRecovery: %v", err)
	}

	// 订阅旧证书撤销事件。
	var events []Event
	var mu sync.Mutex
	f.events.Subscribe(func(ev Event) { mu.Lock(); events = append(events, ev); mu.Unlock() })

	resp := postJSON(t, client, srv.URL+"/node/v1/recover", recoverRequest(t, nodeID, jwtKey))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("批准后恢复应 200，得到 %d（%s）", resp.StatusCode, errorCode(t, resp))
	}
	// 旧证书撤销。
	old, err := f.st.CertificateBySerial(context.Background(), reg.rec.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != store.CertRevoked {
		t.Fatalf("旧证书应撤销，得到 %s", old.Status)
	}
	// 批准消费。
	var consumed int
	var consumedJTI string
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM node_recovery_approvals WHERE consumed_at IS NOT NULL").Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if consumed != 1 {
		t.Fatalf("批准应被消费，得到 %d", consumed)
	}
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT consumed_jti FROM node_recovery_approvals WHERE id=$1", approval.ID).Scan(&consumedJTI); err != nil {
		t.Fatal(err)
	}
	if consumedJTI == "" {
		t.Fatal("批准消费应记录 jti")
	}
	// 新证书有效，旧证书撤销事件广播。
	if n := countActiveGatewayCerts(t, f.st, nodeID); n != 1 {
		t.Fatalf("恢复后有效证书应为 1，得到 %d", n)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, ev := range events {
		if ev.Kind == EventCertRevoked && ev.SerialNumber == reg.rec.SerialNumber && ev.NodeID == nodeID {
			found = true
		}
	}
	if !found {
		t.Fatalf("应广播旧证书撤销事件，得到 %+v", events)
	}
}

// TestRecoverApprovalOneTime 批准一次性：消费后再次恢复（无新批准）拒绝。
func TestRecoverApprovalOneTime(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	f.registerViaHTTP(t, srv.URL, nodeID, jwtKey)
	admin := f.mustUser(t)
	if _, err := f.svc.ApproveRecovery(context.Background(), nodeID, admin); err != nil {
		t.Fatal(err)
	}
	resp := postJSON(t, client, srv.URL+"/node/v1/recover", recoverRequest(t, nodeID, jwtKey))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首次批准恢复应 200，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()
	// 首次恢复已签发有效新证书并消费批准；再次恢复时旧证书（新签发）仍有效，
	// 但无待消费批准 → 拒绝（批准一次性）。
	resp2 := postJSON(t, client, srv.URL+"/node/v1/recover", recoverRequest(t, nodeID, jwtKey))
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden || errorCode(t, resp2) != "recovery_approval_required" {
		t.Fatalf("批准已消费，再次恢复应 403，得到 %d %s", resp2.StatusCode, errorCode(t, resp2))
	}
}

// TestRecoverConcurrentOneApproval 一条批准 + 两个并发恢复：恰一成功。
func TestRecoverConcurrentOneApproval(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	f.registerViaHTTP(t, srv.URL, nodeID, jwtKey)
	admin := f.mustUser(t)
	if _, err := f.svc.ApproveRecovery(context.Background(), nodeID, admin); err != nil {
		t.Fatal(err)
	}

	bodies := []map[string]string{recoverRequest(t, nodeID, jwtKey), recoverRequest(t, nodeID, jwtKey)}
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := make([]int, 2)
	errCodes := make([]string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			resp := postJSON(t, client, srv.URL+"/node/v1/recover", bodies[i])
			defer resp.Body.Close()
			codes[i] = resp.StatusCode
			errCodes[i] = errorCode(t, resp)
		}(i)
	}
	close(start)
	wg.Wait()

	success := 0
	for i := 0; i < 2; i++ {
		if codes[i] == http.StatusOK {
			success++
			continue
		}
		if codes[i] != http.StatusForbidden || errCodes[i] != "recovery_approval_required" {
			t.Fatalf("并发 #%d 期望 403 recovery_approval_required，得到 %d %s", i, codes[i], errCodes[i])
		}
	}
	if success != 1 {
		t.Fatalf("一条批准应恰一恢复成功，得到 %d", success)
	}
	if n := countActiveGatewayCerts(t, f.st, nodeID); n != 1 {
		t.Fatalf("恢复后有效证书应为 1，得到 %d", n)
	}
}

// TestRecoverWrongPurpose register 令牌用于恢复拒绝。
func TestRecoverWrongPurpose(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	key := newGatewayKey(t)
	csrPEM, digest := gatewayCSR(t, nodeID, key)
	token := nodeToken(t, jwtKey, nodeID, store.JWTRegister, digest)
	resp := postJSON(t, client, srv.URL+"/node/v1/recover", map[string]string{
		"node_id": nodeID.String(), "csr_pem": string(csrPEM), "jwt": token,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || errorCode(t, resp) != "token_purpose_mismatch" {
		t.Fatalf("用途不符应 401 token_purpose_mismatch，得到 %d %s", resp.StatusCode, errorCode(t, resp))
	}
}

// TestRecoverJTIReplay 恢复令牌重放拒绝。
func TestRecoverJTIReplay(t *testing.T) {
	f := newFixture(t)
	nodeID, jwtKey := f.mustNodeWithKey(t)
	srv := f.enrollmentServer(t)
	client := tlsClient(t, f.ca, nil)
	// 过期旧证书 → 自动恢复路径（无需批准），便于重放同一令牌。
	key := newGatewayKey(t)
	past := time.Now().Add(-48 * time.Hour)
	f.mustGatewayCert(t, nodeID, key, past.Add(-24*time.Hour), past)

	body := recoverRequest(t, nodeID, jwtKey)
	resp := postJSON(t, client, srv.URL+"/node/v1/recover", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("首次恢复应 200，得到 %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp2 := postJSON(t, client, srv.URL+"/node/v1/recover", body)
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict || errorCode(t, resp2) != "token_replayed" {
		t.Fatalf("重放应 409 token_replayed，得到 %d %s", resp2.StatusCode, errorCode(t, resp2))
	}
}
