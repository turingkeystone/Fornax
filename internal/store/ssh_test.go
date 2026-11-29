package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// F15 SSH 期望配置存储层：用户公钥、实例 Host Key、SSH 地址/节点入口、
// 期望快照版本化保存与状态、快照生成目录联读。

func TestUserSSHKeyLifecycle(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	user := mustUser(t, s)

	k, err := s.CreateUserSSHKey(ctx, user, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest", "SHA256:test1", "laptop")
	if err != nil {
		t.Fatalf("登记公钥: %v", err)
	}
	if k.Status != "active" || k.Comment != "laptop" {
		t.Fatalf("公钥字段: %+v", k)
	}
	// 指纹全局唯一（同用户重复）。
	if _, err := s.CreateUserSSHKey(ctx, user, "ssh-ed25519 other", "SHA256:test1", "dup"); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("重复指纹应冲突: %v", err)
	}
	// 跨用户同指纹。
	other := mustUser(t, s)
	if _, err := s.CreateUserSSHKey(ctx, other, "ssh-ed25519 other", "SHA256:test1", "dup"); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("跨用户重复指纹应冲突: %v", err)
	}
	// 列表。
	keys, err := s.ListUserSSHKeys(ctx, user)
	if err != nil || len(keys) != 1 {
		t.Fatalf("列表: %+v %v", keys, err)
	}
	// 属主限定撤销。
	if err := s.RevokeUserSSHKey(ctx, k.ID, other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("他人撤销应 ErrNotFound: %v", err)
	}
	if err := s.RevokeUserSSHKey(ctx, k.ID, user); err != nil {
		t.Fatalf("撤销: %v", err)
	}
	if err := s.RevokeUserSSHKey(ctx, k.ID, user); !errors.Is(err, ErrNotFound) {
		t.Fatalf("重复撤销应 ErrNotFound: %v", err)
	}
	got, err := s.UserSSHKeyByID(ctx, k.ID)
	if err != nil || got.Status != "revoked" || got.RevokedAt == nil {
		t.Fatalf("撤销状态: %+v %v", got, err)
	}
	// 有效公钥批量读取不含已撤销。
	active, err := s.ActiveUserSSHKeys(ctx, []uuid.UUID{user})
	if err != nil || len(active) != 0 {
		t.Fatalf("有效公钥应为空: %+v %v", active, err)
	}
	// 撤销后同指纹可再登记（唯一约束跨状态 → 冲突仍在，fail-closed）。
	if _, err := s.CreateUserSSHKey(ctx, user, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest", "SHA256:test1", "again"); !errors.Is(err, ErrResourceConflict) {
		t.Fatalf("已撤销同指纹再登记应冲突（材料唯一）: %v", err)
	}
}

func TestInstanceHostKeyRegistration(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	inst := mustInstance(t, s, proj, node)

	tx, _ := s.Pool().Begin(ctx)
	err := RegisterInstanceHostKeysTx(ctx, tx, inst, []HostKeyInput{
		{Algorithm: "ssh-ed25519", PublicKey: "ssh-ed25519 AAAA1", FingerprintSHA256: "SHA256:h1"},
		{Algorithm: "ssh-rsa", PublicKey: "ssh-rsa AAAA2", FingerprintSHA256: "SHA256:h2"},
	})
	if err != nil {
		t.Fatalf("登记: %v", err)
	}
	_ = tx.Commit(ctx)
	keys, err := s.ActiveInstanceHostKeys(ctx, inst)
	if err != nil || len(keys) != 2 {
		t.Fatalf("有效 Host Key: %+v %v", keys, err)
	}

	// 替换：撤销旧有效 + 登记新（同指纹复活）。
	tx, _ = s.Pool().Begin(ctx)
	err = RegisterInstanceHostKeysTx(ctx, tx, inst, []HostKeyInput{
		{Algorithm: "ssh-ed25519", PublicKey: "ssh-ed25519 AAAA1", FingerprintSHA256: "SHA256:h1"},
	})
	if err != nil {
		t.Fatalf("替换登记: %v", err)
	}
	_ = tx.Commit(ctx)
	keys, _ = s.ActiveInstanceHostKeys(ctx, inst)
	if len(keys) != 1 || keys[0].FingerprintSHA256 != "SHA256:h1" {
		t.Fatalf("替换后应仅 h1 有效: %+v", keys)
	}

	// 全部撤销。
	tx, _ = s.Pool().Begin(ctx)
	if err := RevokeInstanceHostKeysTx(ctx, tx, inst); err != nil {
		t.Fatalf("撤销: %v", err)
	}
	_ = tx.Commit(ctx)
	keys, _ = s.ActiveInstanceHostKeys(ctx, inst)
	if len(keys) != 0 {
		t.Fatalf("撤销后应无有效 Host Key: %+v", keys)
	}
}

func TestInstanceSSHAddressAndNodeEndpoint(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	user := mustUser(t, s)
	proj := mustProject(t, s, node, user)
	inst := mustInstance(t, s, proj, node)

	// 地址登记/读取/清空。
	tx, _ := s.Pool().Begin(ctx)
	if err := SetInstanceSSHAddressTx(ctx, tx, inst, "10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	addr, err := s.InstanceSSHAddress(ctx, inst)
	if err != nil || addr != "10.0.0.5" {
		t.Fatalf("地址: %q %v", addr, err)
	}
	tx, _ = s.Pool().Begin(ctx)
	if err := SetInstanceSSHAddressTx(ctx, tx, inst, ""); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	addr, _ = s.InstanceSSHAddress(ctx, inst)
	if addr != "" {
		t.Fatalf("空串应置 NULL: %q", addr)
	}
	if _, err := s.InstanceSSHAddress(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在实例应 ErrNotFound: %v", err)
	}

	// 节点入口：缺省未登记。
	host, port, err := s.NodeSSHEndpoint(ctx, node)
	if err != nil || host != "" || port != 0 {
		t.Fatalf("缺省入口: %q %d %v", host, port, err)
	}
	if err := s.SetNodeSSHEndpoint(ctx, node, "node.example.test", 2222); err != nil {
		t.Fatal(err)
	}
	host, port, _ = s.NodeSSHEndpoint(ctx, node)
	if host != "node.example.test" || port != 2222 {
		t.Fatalf("入口: %q %d", host, port)
	}
	if err := s.SetNodeSSHEndpoint(ctx, uuid.New(), "h", 22); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在节点应 ErrNotFound: %v", err)
	}
	if _, _, err := s.NodeSSHEndpoint(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在节点读取应 ErrNotFound: %v", err)
	}
}

func TestSaveSSHDesiredSnapshotVersioning(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)

	v1 := json.RawMessage(`{"version":0,"users":[],"roles":[],"targets":[]}`)
	v, changed, err := s.SaveSSHDesiredSnapshot(ctx, node, v1)
	if err != nil || v != 1 || !changed {
		t.Fatalf("首次保存应版本 1: %d %v %v", v, changed, err)
	}
	// 内容相同（version 字段忽略）→ 不递增。
	v, changed, err = s.SaveSSHDesiredSnapshot(ctx, node, json.RawMessage(`{"version":99,"users":[],"roles":[],"targets":[]}`))
	if err != nil || v != 1 || changed {
		t.Fatalf("内容不变应保持版本: %d %v %v", v, changed, err)
	}
	// 应用状态不受期望保存影响。
	if err := s.UpdateSSHApplyStatus(ctx, node, 1, 1); err != nil {
		t.Fatal(err)
	}
	v2 := json.RawMessage(`{"version":0,"users":[{"id":"u1"}],"roles":[],"targets":[]}`)
	v, changed, err = s.SaveSSHDesiredSnapshot(ctx, node, v2)
	if err != nil || v != 2 || !changed {
		t.Fatalf("内容变化应版本 2: %d %v %v", v, changed, err)
	}
	st, err := s.SSHSnapshotStatus(ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != 2 || st.AppliedVersion == nil || *st.AppliedVersion != 1 {
		t.Fatalf("期望推进不应改应用状态: %+v", st)
	}
	// 落库 JSON 内 version 与列一致。
	var embedded struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(st.Snapshot, &embedded); err != nil {
		t.Fatal(err)
	}
	if embedded.Version != 2 {
		t.Fatalf("快照内 version 应为 2: %d", embedded.Version)
	}
	// 无登记节点。
	if _, err := s.SSHSnapshotStatus(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("无登记应 ErrNotFound: %v", err)
	}
}

func TestSSHDirectoryReads(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)
	owner := mustUser(t, s)
	proj := mustProject(t, s, node, owner)
	grantee := mustUser(t, s)

	// running + 地址 → 候选；pending/无地址 → 不在候选。
	inst := mustInstance(t, s, proj, node)
	if _, err := s.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state='running', ssh_address='10.0.0.2' WHERE id=$1`, inst); err != nil {
		t.Fatal(err)
	}
	mustInstance(t, s, proj, node)
	noAddr := mustInstance(t, s, proj, node)
	if _, err := s.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state='running' WHERE id=$1`, noAddr); err != nil {
		t.Fatal(err)
	}

	rows, err := s.SSHTargetRows(ctx, node)
	if err != nil || len(rows) != 1 || rows[0].InstanceID != inst {
		t.Fatalf("目标候选: %+v %v", rows, err)
	}
	if rows[0].AccountUsername != "" {
		t.Fatal("未分配账户时 AccountUsername 应为空")
	}
	// 账户映射联读。
	tx, _ := s.Pool().Begin(ctx)
	if _, err := AllocateLinuxAccountTx(ctx, tx, node, owner, "alice"); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	rows, _ = s.SSHTargetRows(ctx, node)
	if rows[0].AccountUsername != "alice" || rows[0].OwnerUserID != owner {
		t.Fatalf("账户联读: %+v", rows[0])
	}

	// ssh 授权联读（仅 instance ssh；view/他节点不计）。
	mustGrantSSH(t, s, grantee, inst)
	mustGrantSSH(t, s, owner, inst)
	grants, err := s.SSHGrantsByNode(ctx, node)
	if err != nil || len(grants) != 2 {
		t.Fatalf("SSH 授权: %+v %v", grants, err)
	}
	has, err := s.InstanceHasSSHGrant(ctx, inst)
	if err != nil || !has {
		t.Fatalf("实例授权判定: %v %v", has, err)
	}
	// 删除实例后授权不计入。
	if _, err := s.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state='deleted' WHERE id=$1`, inst); err != nil {
		t.Fatal(err)
	}
	has, _ = s.InstanceHasSSHGrant(ctx, inst)
	if has {
		t.Fatal("已删除实例授权不应计入")
	}
	grants, _ = s.SSHGrantsByNode(ctx, node)
	if len(grants) != 0 {
		t.Fatalf("已删除实例授权不应列出: %+v", grants)
	}

	// 用户授权节点范围。
	nodes, err := s.NodesWithUserSSHGrants(ctx, grantee)
	if err != nil || len(nodes) != 0 {
		t.Fatalf("删除后用户授权节点应为空: %+v %v", nodes, err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state='running' WHERE id=$1`, inst); err != nil {
		t.Fatal(err)
	}
	nodes, _ = s.NodesWithUserSSHGrants(ctx, grantee)
	if len(nodes) != 1 || nodes[0] != node {
		t.Fatalf("用户授权节点: %+v", nodes)
	}

	// 批量用户读取。
	users, err := s.UsersByIDs(ctx, []uuid.UUID{owner, grantee})
	if err != nil || len(users) != 2 {
		t.Fatalf("批量用户: %+v %v", users, err)
	}
	empty, err := s.UsersByIDs(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("空输入: %+v %v", empty, err)
	}
}

func mustGrantSSH(t *testing.T, s *Store, userID, instanceID uuid.UUID) {
	t.Helper()
	grantor := mustUser(t, s)
	if _, err := s.CreateGrant(context.Background(), CreateGrantParams{
		UserID: userID, Scope: ScopeInstance, TargetID: &instanceID, Permission: PermissionSSH, GrantedBy: grantor,
	}); err != nil {
		t.Fatalf("写入 ssh 授权: %v", err)
	}
}

func TestSSHDesiredMigration(t *testing.T) {
	s := newRawStore(t)
	ctx := context.Background()
	m := NewMigrator(s.Pool())
	colExists := func(table, col string) bool {
		var n int
		if err := s.Pool().QueryRow(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_name=$1 AND column_name=$2`, table, col).Scan(&n); err != nil {
			t.Fatalf("查询列: %v", err)
		}
		return n > 0
	}
	if _, err := m.UpTo(ctx, 14); err != nil {
		t.Fatalf("UpTo(14): %v", err)
	}
	if colExists("nodes", "warpgate_host") || colExists("instances", "ssh_address") {
		t.Fatal("迁移 00015 前不应有新列")
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !colExists("nodes", "warpgate_host") || !colExists("nodes", "warpgate_port") || !colExists("instances", "ssh_address") {
		t.Fatal("迁移 00015 后应有新列")
	}
	// 端口 CHECK 生效。
	node := mustNode(t, s)
	if _, err := s.Pool().Exec(ctx, `UPDATE nodes SET warpgate_port=70000 WHERE id=$1`, node); err == nil {
		t.Fatal("非法端口应被 CHECK 拒绝")
	}
	if _, err := m.DownTo(ctx, 14); err != nil {
		t.Fatalf("DownTo(14): %v", err)
	}
	if colExists("nodes", "warpgate_host") || colExists("instances", "ssh_address") {
		t.Fatal("Down 后新列应删除")
	}
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("重新 Up: %v", err)
	}
}

// F20：节点 SSH Client 公钥登记（node_ssh_material 幂等 upsert）。
func TestRegisterNodeSSHClientKey(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	node := mustNode(t, s)

	// 未登记 → ErrNotFound（富化 fail-closed 依据）。
	if _, err := s.NodeSSHClientKey(ctx, node); !errors.Is(err, ErrNotFound) {
		t.Fatalf("未登记应 ErrNotFound: %v", err)
	}
	// 首次登记。
	if err := s.RegisterNodeSSHClientKey(ctx, node, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA", "SHA256:fp1"); err != nil {
		t.Fatalf("登记: %v", err)
	}
	got, err := s.NodeSSHClientKey(ctx, node)
	if err != nil || got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA" {
		t.Fatalf("读取公钥: %q %v", got, err)
	}
	// 幂等更新（重跑引导复用密钥重新登记）：覆盖 client 列。
	if err := s.RegisterNodeSSHClientKey(ctx, node, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5BBBB", "SHA256:fp2"); err != nil {
		t.Fatalf("更新登记: %v", err)
	}
	got, err = s.NodeSSHClientKey(ctx, node)
	if err != nil || got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5BBBB" {
		t.Fatalf("更新后公钥: %q %v", got, err)
	}
	// 仍只有一行（按 node_id upsert，不重复插入）。
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM node_ssh_material WHERE node_id=$1`, node).Scan(&n); err != nil || n != 1 {
		t.Fatalf("应恰一行: %d %v", n, err)
	}
	// host 列保留（首次置空串，更新不触碰）。
	var hostKey string
	if err := s.Pool().QueryRow(ctx, `SELECT host_public_key FROM node_ssh_material WHERE node_id=$1`, node).Scan(&hostKey); err != nil || hostKey != "" {
		t.Fatalf("host 列应保持空串: %q %v", hostKey, err)
	}
	// 节点不存在（外键）→ ErrNotFound。
	if err := s.RegisterNodeSSHClientKey(ctx, uuid.New(), "ssh-ed25519 AAAA", "SHA256:x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在节点应 ErrNotFound: %v", err)
	}
}
