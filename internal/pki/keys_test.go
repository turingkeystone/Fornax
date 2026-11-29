package pki

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

func newCredentialService(t *testing.T, st *store.Store, enc *Encryptor) *CredentialService {
	t.Helper()
	svc, err := NewCredentialService(st, enc)
	if err != nil {
		t.Fatalf("NewCredentialService: %v", err)
	}
	return svc
}

func TestNodeJWTKeyLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	svc := newCredentialService(t, st, enc)
	nodeID := mustNode(t, st)

	// 生成：v1 active，明文与解密一致，库内只有密文。
	key1, rec1, err := svc.CreateNodeJWTKey(ctx, nodeID)
	if err != nil {
		t.Fatalf("CreateNodeJWTKey: %v", err)
	}
	if len(key1) != MasterKeySize || rec1.KeyVersion != 1 || rec1.Status != store.NodeKeyActive {
		t.Fatalf("首个密钥登记不符: %+v", rec1)
	}
	if bytes.Equal(rec1.EncryptedKey, key1) {
		t.Fatal("库内不得存明文密钥")
	}
	loaded, err := svc.ActiveNodeJWTKey(ctx, nodeID)
	if err != nil {
		t.Fatalf("ActiveNodeJWTKey: %v", err)
	}
	if !bytes.Equal(loaded, key1) {
		t.Fatal("解密结果与生成密钥不一致")
	}

	// 已有 active 时拒绝再次生成。
	if _, _, err := svc.CreateNodeJWTKey(ctx, nodeID); err == nil {
		t.Fatal("已有有效密钥应拒绝重复生成")
	}

	// 轮换：v2 active，v1 superseded，新密钥不同。
	key2, rec2, err := svc.RotateNodeJWTKey(ctx, nodeID)
	if err != nil {
		t.Fatalf("RotateNodeJWTKey: %v", err)
	}
	if rec2.KeyVersion != 2 || rec2.Status != store.NodeKeyActive {
		t.Fatalf("轮换登记不符: %+v", rec2)
	}
	if bytes.Equal(key2, key1) {
		t.Fatal("轮换应生成新随机密钥")
	}
	var oldStatus string
	if err := st.Pool().QueryRow(ctx,
		"SELECT status FROM node_jwt_keys WHERE id = $1", rec1.ID).Scan(&oldStatus); err != nil {
		t.Fatal(err)
	}
	if oldStatus != store.NodeKeySuperseded {
		t.Fatalf("旧密钥应 superseded，得到 %s", oldStatus)
	}
	loaded, err = svc.ActiveNodeJWTKey(ctx, nodeID)
	if err != nil || !bytes.Equal(loaded, key2) {
		t.Fatalf("轮换后应读取新密钥: %v", err)
	}

	// 撤销：无 active，读取拒绝。
	if err := svc.RevokeNodeJWTKey(ctx, nodeID); err != nil {
		t.Fatalf("RevokeNodeJWTKey: %v", err)
	}
	if _, err := svc.ActiveNodeJWTKey(ctx, nodeID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("撤销后应无有效密钥，得到 %v", err)
	}
	if err := svc.RevokeNodeJWTKey(ctx, nodeID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("重复撤销应 ErrNotFound，得到 %v", err)
	}

	// 撤销后仍可轮换恢复（管理员场景）：v3 active。
	key3, rec3, err := svc.RotateNodeJWTKey(ctx, nodeID)
	if err != nil {
		t.Fatalf("撤销后轮换: %v", err)
	}
	if rec3.KeyVersion != 3 || rec3.Status != store.NodeKeyActive {
		t.Fatalf("恢复轮换登记不符: %+v", rec3)
	}
	loaded, err = svc.ActiveNodeJWTKey(ctx, nodeID)
	if err != nil || !bytes.Equal(loaded, key3) {
		t.Fatalf("恢复后应读取新密钥: %v", err)
	}
}

func TestNodeJWTKeyWrongMasterKey(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	svc := newCredentialService(t, st, enc)
	nodeID := mustNode(t, st)
	if _, _, err := svc.CreateNodeJWTKey(ctx, nodeID); err != nil {
		t.Fatal(err)
	}

	other := newCredentialService(t, st, newEncryptor(t))
	if _, err := other.ActiveNodeJWTKey(ctx, nodeID); err == nil {
		t.Fatal("错误主密钥应解密失败")
	}
}

func TestNodeJWTKeyVersionMismatch(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	svc := newCredentialService(t, st, enc)
	nodeID := mustNode(t, st)
	if _, _, err := svc.CreateNodeJWTKey(ctx, nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx,
		"UPDATE node_jwt_keys SET encryption_key_version = '99' WHERE node_id = $1", nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ActiveNodeJWTKey(ctx, nodeID); err == nil {
		t.Fatal("密钥版本不符应拒绝")
	}
}

func TestNodeJWTKeyPerNodeIsolation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	svc := newCredentialService(t, st, newEncryptor(t))
	a, b := mustNode(t, st), mustNode(t, st)
	keyA, _, err := svc.CreateNodeJWTKey(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	keyB, _, err := svc.CreateNodeJWTKey(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keyA, keyB) {
		t.Fatal("每节点密钥应独立随机")
	}
	// 撤销 A 不影响 B。
	if err := svc.RevokeNodeJWTKey(ctx, a); err != nil {
		t.Fatal(err)
	}
	if loaded, err := svc.ActiveNodeJWTKey(ctx, b); err != nil || !bytes.Equal(loaded, keyB) {
		t.Fatalf("B 节点密钥不应受影响: %v", err)
	}
}

func TestNodeJWTKeyUnknownNode(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	svc := newCredentialService(t, st, newEncryptor(t))
	unknown := uuid.New()
	if _, _, err := svc.CreateNodeJWTKey(ctx, unknown); err == nil {
		t.Fatal("未登记节点应拒绝（外键）")
	}
	if _, err := svc.ActiveNodeJWTKey(ctx, unknown); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未登记节点应 ErrNotFound，得到 %v", err)
	}
}

// TestNodeJWTKeyConflictErrorClass 唯一冲突的哨兵错误归类（规格 §7：已有
// active 拒绝、并发由 UNIQUE 兜底；与 store 层 isUniqueViolation 惯例一致，
// API 层据此呈现 409 而非 500）。
func TestNodeJWTKeyConflictErrorClass(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	enc := newEncryptor(t)
	svc := newCredentialService(t, st, enc)
	nodeID := mustNode(t, st)
	if _, _, err := svc.CreateNodeJWTKey(ctx, nodeID); err != nil {
		t.Fatalf("CreateNodeJWTKey: %v", err)
	}

	// 预检路径：已有 active 拒绝再次生成，归类资源冲突。
	if _, _, err := svc.CreateNodeJWTKey(ctx, nodeID); !errors.Is(err, store.ErrResourceConflict) {
		t.Fatalf("重复生成应 ErrResourceConflict，得到 %v", err)
	}
	// UNIQUE(node_id, key_version) 兜底：同版本重复登记。
	if _, err := st.InsertNodeJWTKey(ctx, nodeID, 1, []byte("c1"), enc.KeyVersion()); !errors.Is(err, store.ErrResourceConflict) {
		t.Fatalf("同版本冲突应 ErrResourceConflict，得到 %v", err)
	}
	// uq_node_jwt_keys_active 兜底：不同版本登记第二个 active。
	if _, err := st.InsertNodeJWTKey(ctx, nodeID, 2, []byte("c2"), enc.KeyVersion()); !errors.Is(err, store.ErrResourceConflict) {
		t.Fatalf("第二个 active 冲突应 ErrResourceConflict，得到 %v", err)
	}
}

// TestNodeJWTKeyConcurrentCreate 并发生成同一节点首个密钥：key_version 固定
// 为 1，预检在事务外可能双双通过，由唯一约束兜底——恰好一个成功，其余
// ErrResourceConflict，库内恰一行 active v1。
func TestNodeJWTKeyConcurrentCreate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	svc := newCredentialService(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	const n = 8
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, errs[i] = svc.CreateNodeJWTKey(ctx, nodeID)
		}()
	}
	close(start)
	wg.Wait()
	success := 0
	for _, err := range errs {
		if err == nil {
			success++
			continue
		}
		if !errors.Is(err, store.ErrResourceConflict) {
			t.Fatalf("并发生成冲突方应 ErrResourceConflict，得到 %v", err)
		}
	}
	if success != 1 {
		t.Fatalf("并发生成应恰好一个成功，得到 %d", success)
	}
	rec, err := st.ActiveNodeJWTKey(ctx, nodeID)
	if err != nil || rec.KeyVersion != 1 || rec.Status != store.NodeKeyActive {
		t.Fatalf("并发后应恰一个 active v1: %v %+v", err, rec)
	}
	if got := countRows(t, st, "node_jwt_keys"); got != 1 {
		t.Fatalf("冲突方应整体回滚不留行，得到 %d 行", got)
	}
}

// TestNodeJWTKeyConcurrentRotate 并发轮换：各方计算 max+1 相同，胜者提交后
// 冲突方 INSERT 命中 UNIQUE(node_id, key_version) 整体回滚。晚于胜者提交的
// 轮换可合法再次成功（max+1 前进），故断言至少一个成功、失败方一律
// ErrResourceConflict，且不变量保持：恰一个 active，其版本为最大版本。
func TestNodeJWTKeyConcurrentRotate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	svc := newCredentialService(t, st, newEncryptor(t))
	nodeID := mustNode(t, st)
	if _, _, err := svc.CreateNodeJWTKey(ctx, nodeID); err != nil {
		t.Fatalf("CreateNodeJWTKey: %v", err)
	}
	const n = 8
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, errs[i] = svc.RotateNodeJWTKey(ctx, nodeID)
		}()
	}
	close(start)
	wg.Wait()
	success := 0
	for _, err := range errs {
		if err == nil {
			success++
			continue
		}
		if !errors.Is(err, store.ErrResourceConflict) {
			t.Fatalf("并发轮换冲突方应 ErrResourceConflict，得到 %v", err)
		}
	}
	if success < 1 {
		t.Fatal("并发轮换应至少一个成功")
	}
	var activeCount, maxVersion, activeVersion int
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'active'),
			max(key_version),
			max(key_version) FILTER (WHERE status = 'active')
		FROM node_jwt_keys WHERE node_id = $1`, nodeID).
		Scan(&activeCount, &maxVersion, &activeVersion); err != nil {
		t.Fatalf("统计密钥状态: %v", err)
	}
	if activeCount != 1 || activeVersion != maxVersion {
		t.Fatalf("应恰一个 active 且为最大版本（无双 active）: active=%d max=%d activeVersion=%d",
			activeCount, maxVersion, activeVersion)
	}
}
