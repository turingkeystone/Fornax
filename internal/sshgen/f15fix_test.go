package sshgen

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/turingkeystone/fornax/internal/adapter"
	"github.com/turingkeystone/fornax/internal/store"
)

// F15 复查应修项回归测试（M1/M2/M3/M5）。

// TestF15M1RegenerateSerializesPerNode 并发触发点下 Regenerate 读-算-写
// 须按节点串行（复查 M1）：T1 构建含用户 U 授权的快照期间 U 撤权、T2
// 生成并保存新期望后，T1 的过期构建不得再覆盖（已撤权访问复活）。
//
// 复现机制：独立连接持 user_ssh_keys ACCESS EXCLUSIVE 锁，把 T1 钉在
// build 的 ActiveUserSSHKeys 读取上（此时 T1 已读完含 U 的授权）；撤权后
// 启动 T2（无授权用户 → 不读 user_ssh_keys，可完整保存）；释放锁后 T1
// 以过期授权内容保存。修复前最终快照仍含 U；修复后 T2 等待每节点互斥，
// 最终快照为 T2 的新期望（不含 U）。
func TestF15M1RegenerateSerializesPerNode(t *testing.T) {
	f := newReadyFixture(t)
	st := f.st
	ctx := context.Background()
	svc, err := New(Config{Store: st, Pusher: &fakePusher{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := svc.Regenerate(ctx, f.node); err != nil {
		t.Fatalf("初始生成: %v", err)
	}

	// 独立连接持有 user_ssh_keys 排他锁（钉住 T1 的公钥读取）。
	cc := st.Pool().Config().ConnConfig
	lockDSN := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable",
		cc.User, cc.Password, cc.Host, cc.Port, cc.Database)
	lockConn, err := pgx.Connect(ctx, lockDSN)
	if err != nil {
		t.Fatalf("连接锁连接: %v", err)
	}
	defer lockConn.Close(ctx)
	if _, err := lockConn.Exec(ctx, "BEGIN"); err != nil {
		t.Fatalf("BEGIN: %v", err)
	}
	if _, err := lockConn.Exec(ctx, "LOCK TABLE user_ssh_keys IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("LOCK: %v", err)
	}
	released := false
	release := func() {
		if !released {
			_, _ = lockConn.Exec(context.Background(), "ROLLBACK")
			released = true
		}
	}
	defer release()

	t1done := make(chan error, 1)
	go func() {
		_, err := svc.Regenerate(ctx, f.node)
		t1done <- err
	}()
	// 等待 T1 阻塞在 user_ssh_keys 读取（授权已读完，含 U）。
	waitFor(t, 5*time.Second, func() bool {
		var n int
		if err := st.Pool().QueryRow(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE '%FROM user_ssh_keys%'`).Scan(&n); err != nil {
			return false
		}
		return n > 0
	}, "T1 阻塞在公钥读取")

	// U 撤权（grants 表不受锁影响）。
	if err := st.DeleteGrant(ctx, f.owner, store.ScopeInstance, &f.instance, store.PermissionSSH); err != nil {
		t.Fatalf("撤权: %v", err)
	}
	t2done := make(chan struct{})
	var t2err error
	go func() {
		_, t2err = svc.Regenerate(ctx, f.node)
		close(t2done)
	}()
	// 串行化断言：T1 读-算-写未完成期间 T2 不得完成保存。
	select {
	case <-t2done:
		t.Errorf("M1: 并发 Regenerate 未按节点串行（T2 在 T1 构建期间完成）: %v", t2err)
	case <-time.After(500 * time.Millisecond):
	}
	release()
	select {
	case err := <-t1done:
		if err != nil {
			t.Fatalf("T1 生成: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("T1 未退出")
	}
	select {
	case <-t2done:
		if t2err != nil {
			t.Fatalf("T2 生成: %v", t2err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("T2 未退出")
	}

	// 最终期望不得含已撤权用户（修复前 T1 过期构建最后保存 → 含 U）。
	st2, err := st.SSHSnapshotStatus(ctx, f.node)
	if err != nil {
		t.Fatalf("读取快照: %v", err)
	}
	if strings.Contains(string(st2.Snapshot), f.owner.String()) {
		t.Fatalf("M1: 已撤权用户在最终期望快照中复活（过期构建覆盖新期望）: version=%d", st2.Version)
	}
}

// waitFor 轮询等待条件成立（超时失败）。
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", msg)
}

// TestF15M3TargetNameDisambiguationCollision 消歧名仍碰撞时须继续消歧
// （复查 M3）：构造名占用 8 位前缀消歧名/完整 ID 消歧名/递增后缀名，
// 整节点 build 不得因目标名重复持续失败。
//
// ID 序：D < E < A < C < B。A/B 同名 "web"（不同 Project）；C 名
// "web-"+B.ID[:8]；D 名 "web-"+B 完整 ID；E 名 "web-"+B 完整 ID+"-2"。
// B 的消歧链：web（A 占）→ web-30000000（C 占）→ 完整 ID（D 占）→
// -2（E 占）→ -3（唯一）。
func TestF15M3TargetNameDisambiguationCollision(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, st)
	// projects 每节点×用户唯一：两个 Project 用不同属主（各配账户映射）。
	owner1 := mustUser(t, st, "alice")
	owner2 := mustUser(t, st, "bob")
	mustAccount(t, st, node, owner1, "alice")
	mustAccount(t, st, node, owner2, "bob")
	p1 := mustProject(t, st, node, owner1)
	p2 := mustProject(t, st, node, owner2)

	idA := uuid.MustParse("10000000-0000-0000-0000-000000000000")
	idB := uuid.MustParse("30000000-0000-0000-0000-000000000000")
	idC := uuid.MustParse("20000000-0000-0000-0000-000000000000")
	idD := uuid.MustParse("01000000-0000-0000-0000-000000000000")
	idE := uuid.MustParse("05000000-0000-0000-0000-000000000000")
	fullB := "web-" + idB.String()
	seed := func(id, proj uuid.UUID, name, addr string) {
		t.Helper()
		if _, err := st.Pool().Exec(ctx, `
			INSERT INTO instances (id, project_id, node_id, name, desired_config, lifecycle_state, ssh_address)
			VALUES ($1, $2, $3, $4, '{}'::jsonb, 'running', $5)`,
			id, proj, node, name, addr); err != nil {
			t.Fatalf("创建实例 %s: %v", name, err)
		}
		mustHostKeys(t, st, id, testHostKeyLine(t))
	}
	seed(idD, p1, fullB, "10.0.0.11")
	seed(idE, p1, fullB+"-2", "10.0.0.12")
	seed(idA, p1, "web", "10.0.0.13")
	seed(idC, p2, "web-"+idB.String()[:8], "10.0.0.14")
	seed(idB, p2, "web", "10.0.0.15")

	svc, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	v1, err := svc.Regenerate(ctx, node)
	if err != nil {
		t.Fatalf("M3: 消歧名碰撞不得阻断整节点快照生成: %v", err)
	}
	status, err := st.SSHSnapshotStatus(ctx, node)
	if err != nil {
		t.Fatalf("读取快照: %v", err)
	}
	snap, err := adapter.ParseSnapshot(status.Snapshot)
	if err != nil {
		t.Fatalf("解析快照: %v", err)
	}
	names := make(map[string]bool)
	var nameB string
	for _, tg := range snap.Targets {
		if names[tg.Name] {
			t.Fatalf("目标名重复: %s", tg.Name)
		}
		names[tg.Name] = true
		if tg.ID == idB.String() {
			nameB = tg.Name
		}
	}
	if nameB != fullB+"-3" {
		t.Fatalf("B 消歧名应为完整 ID+递增后缀 -3，得到 %q", nameB)
	}
	// 确定性：同输入再生成版本不变。
	v2, err := svc.Regenerate(ctx, node)
	if err != nil || v2 != v1 {
		t.Fatalf("确定性: v1=%d v2=%d err=%v", v1, v2, err)
	}
}

// TestF15M2RefreshUserNodesSurvivesRequestCancel 提交后公钥刷新不得随
// 请求 ctx 取消（复查 M2）：客户端断开（ctx 已取消）时期望仍须落库。
func TestF15M2RefreshUserNodesSurvivesRequestCancel(t *testing.T) {
	f := newReadyFixture(t)
	svc, err := New(Config{Store: f.st, Pusher: &fakePusher{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.RefreshUserNodes(ctx, f.owner); err != nil {
		t.Fatalf("M2: 请求 ctx 取消不得使提交后刷新失败: %v", err)
	}
	if _, err := f.st.SSHSnapshotStatus(context.Background(), f.node); err != nil {
		t.Fatalf("M2: 期望快照应已落库: %v", err)
	}
}

// TestF15M5CommentControlCharacters comment 须拒绝全部控制字符
// （复查 M5：规格 §9 无控制字符；修复前仅拒 CR/LF/NUL）。
func TestF15M5CommentControlCharacters(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	svc, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u := mustUser(t, st, "alice")
	line := testHostKeyLine(t)
	for _, comment := range []string{"x\x1b", "x\x07", "x\t", "x\x7f", "x\x01", "x\r", "x\n", "x\x00"} {
		if _, err := svc.AddKey(ctx, u, line, comment); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("M5: comment %q 含控制字符应拒绝（ErrInvalidKey），得到 %v", comment, err)
		}
	}
	if _, err := svc.AddKey(ctx, u, line, "laptop-2026"); err != nil {
		t.Fatalf("合法 comment 应登记: %v", err)
	}
}
