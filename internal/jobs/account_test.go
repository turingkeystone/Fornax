package jobs

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// F12-fix 账户映射受理接入：创建受理同事务分配/复用、用户名合法性/
// 保留名/同节点冲突拒绝、卷数字身份一致性、失败整体回滚。

func accountRow(t *testing.T, st *store.Store, nodeID, userID uuid.UUID) store.LinuxAccount {
	t.Helper()
	a, err := st.LinuxAccountByNodeUser(context.Background(), nodeID, userID)
	if err != nil {
		t.Fatalf("读取账户映射: %v", err)
	}
	return a
}

func instanceDesired(t *testing.T, st *store.Store, instID uuid.UUID) InstanceDesiredConfig {
	t.Helper()
	var raw json.RawMessage
	if err := st.Pool().QueryRow(context.Background(),
		`SELECT desired_config FROM instances WHERE id = $1`, instID).Scan(&raw); err != nil {
		t.Fatalf("读取期望配置: %v", err)
	}
	var cfg InstanceDesiredConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("解析期望配置: %v", err)
	}
	return cfg
}

func TestCreateAllocatesAccount(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol

	res, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("受理创建: %v", err)
	}

	// 中央映射：段起点 uid=gid，username 为 ZITADEL 原始用户名。
	user, err := st.UserByID(ctx, f.user)
	if err != nil {
		t.Fatalf("读取用户: %v", err)
	}
	acct := accountRow(t, st, f.node, f.user)
	if acct.UID != store.AccountIDMin || acct.GID != store.AccountIDMin || acct.Username != user.Username {
		t.Fatalf("账户映射不符: %+v", acct)
	}

	// 期望配置携带账户映射。
	cfg := instanceDesired(t, st, *res.Job.TargetID)
	if cfg.Account == nil || cfg.Account.Username != acct.Username ||
		cfg.Account.UID != acct.UID || cfg.Account.GID != acct.GID {
		t.Fatalf("期望配置账户不符: %+v", cfg.Account)
	}

	// 任务期望变更携带账户映射（分发富化同源）。
	var changes struct {
		Account *AccountMapping `json:"account"`
	}
	if err := json.Unmarshal(res.Job.DesiredChanges, &changes); err != nil {
		t.Fatalf("解析期望变更: %v", err)
	}
	if changes.Account == nil || *changes.Account != *cfg.Account {
		t.Fatalf("期望变更账户不符: %+v", changes.Account)
	}

	// 卷账户记录（设计 §6.3：重新选用沿用数字身份）。
	vd, err := st.VolumeDetailByID(ctx, vol)
	if err != nil {
		t.Fatalf("读取卷: %v", err)
	}
	if vd.LinuxAccount == nil || *vd.LinuxAccount != acct.Username ||
		vd.LinuxUID == nil || *vd.LinuxUID != acct.UID ||
		vd.LinuxGID == nil || *vd.LinuxGID != acct.GID {
		t.Fatalf("卷账户记录不符: %+v", vd)
	}

	// 原始受理参数保持不变（F05 语义：重试辨别/回执确认解析）。
	var raw InstanceCreateParams
	if err := json.Unmarshal(res.Job.Params, &raw); err != nil {
		t.Fatalf("解析受理参数: %v", err)
	}
	if raw.ProjectID != f.project || raw.Name != p.Name {
		t.Fatalf("受理参数应保持原始平台标识: %+v", raw)
	}
}

func TestCreateReusesStableAccount(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	p := f.createParams()
	p.VolumeID = &vol

	first, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	if err != nil {
		t.Fatalf("首次受理: %v", err)
	}
	acct := accountRow(t, st, f.node, f.user)

	// 取消首个任务释放 project:create 锁（底层从未创建，登记撤销）。
	if _, err := svc.CancelOrVerify(ctx, first.Job.ID, false, "测试取消"); err != nil {
		t.Fatalf("取消: %v", err)
	}

	// ZITADEL 改名后再次创建：沿用既有映射（不自动迁移）。
	if _, err := st.Pool().Exec(ctx, `UPDATE users SET username = 'renamed-user' WHERE id = $1`, f.user); err != nil {
		t.Fatalf("改名: %v", err)
	}
	p2 := f.createParams()
	p2.VolumeID = &vol
	second, err := svc.AcceptInstanceCreate(ctx, f.user, p2, "")
	if err != nil {
		t.Fatalf("再次受理: %v", err)
	}
	cfg := instanceDesired(t, st, *second.Job.TargetID)
	if cfg.Account == nil || cfg.Account.UID != acct.UID || cfg.Account.Username != acct.Username {
		t.Fatalf("应复用既有映射（改名不迁移）: %+v vs %+v", cfg.Account, acct)
	}
	if n := countRows(t, st, "linux_accounts"); n != 1 {
		t.Fatalf("映射应恰好一条，得到 %d", n)
	}
}

func TestCreateRejectsInvalidUsername(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)

	for _, name := range []string{"Bad.Name", "user@domain", "with space", "UPPER", "-lead", "a;rm", ""} {
		if _, err := st.Pool().Exec(ctx, `UPDATE users SET username = $2 WHERE id = $1`, f.user, name); err != nil {
			t.Fatalf("设置用户名 %q: %v", name, err)
		}
		_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
		assertErrKind(t, err, ErrInvalid, "invalid_username")
		assertNoJobs(t, st)
	}
	if n := countRows(t, st, "linux_accounts"); n != 0 {
		t.Fatalf("拒绝后不应留映射，得到 %d", n)
	}
}

func TestCreateRejectsReservedUsername(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)

	for _, name := range []string{"root", "nobody", "www-data", "sshd", "systemd-foo"} {
		if _, err := st.Pool().Exec(ctx, `UPDATE users SET username = $2 WHERE id = $1`, f.user, name); err != nil {
			t.Fatalf("设置用户名 %q: %v", name, err)
		}
		_, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), "")
		assertErrKind(t, err, ErrPrecondition, "reserved_username")
		assertNoJobs(t, st)
	}
	if n := countRows(t, st, "linux_accounts"); n != 0 {
		t.Fatalf("拒绝后不应留映射，得到 %d", n)
	}
}

func TestCreateUsernameConflictSameNode(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)

	// 另一用户同节点同名（不同 Project）。
	other := mustUser(t, st)
	otherProj := mustProject(t, st, f.node, other)
	grantProject(t, st, other, otherProj, store.PermissionInstanceCreate)
	if _, err := st.Pool().Exec(ctx, `UPDATE users SET username = 'alice' WHERE id = ANY($1)`,
		[]uuid.UUID{f.user, other}); err != nil {
		t.Fatalf("设置同名: %v", err)
	}

	if _, err := svc.AcceptInstanceCreate(ctx, f.user, f.createParams(), ""); err != nil {
		t.Fatalf("首个用户受理: %v", err)
	}
	p := f.createParams()
	p.ProjectID = otherProj
	_, err := svc.AcceptInstanceCreate(ctx, other, p, "")
	assertErrKind(t, err, ErrConflict, "username_conflict")
	if n := countRows(t, st, "jobs"); n != 1 {
		t.Fatalf("冲突受理不应新建任务，得到 %d", n)
	}
	if n := countRows(t, st, "linux_accounts"); n != 1 {
		t.Fatalf("冲突不应留映射，得到 %d", n)
	}
}

func TestCreateVolumeAccountMismatch(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	vol := mustVolume(t, st, f.project, f.node, f.pool)
	// 卷已记录其他数字身份（异常数据）→ fail-closed。
	if _, err := st.Pool().Exec(ctx,
		`UPDATE volumes SET linux_account = 'other', linux_uid = 12345, linux_gid = 12345 WHERE id = $1`, vol); err != nil {
		t.Fatalf("设置卷账户: %v", err)
	}
	p := f.createParams()
	p.VolumeID = &vol
	_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	assertErrKind(t, err, ErrPrecondition, "volume_account_mismatch")
	assertNoJobs(t, st)
	assertNoPendingLocks(t, st)
	if n := countRows(t, st, "linux_accounts"); n != 0 {
		t.Fatalf("回滚后不应留映射，得到 %d", n)
	}
	if _, attached := volumeState(t, st, vol); attached != nil {
		t.Fatal("回滚后卷关联应撤销")
	}
}

func TestCreateAccountRollsBackOnConflict(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	f := newCreateFixture(t, st)
	p := f.createParams()
	// 活跃同名实例占位 → 登记唯一冲突，分配同事务回滚。
	if _, err := st.Pool().Exec(ctx, `
		INSERT INTO instances (project_id, node_id, name, desired_config, lifecycle_state)
		VALUES ($1, $2, $3, '{}'::jsonb, 'running')`, f.project, f.node, p.Name); err != nil {
		t.Fatalf("占位实例: %v", err)
	}
	_, err := svc.AcceptInstanceCreate(ctx, f.user, p, "")
	assertErrKind(t, err, ErrConflict, "resource_locked")
	assertNoJobs(t, st)
	if n := countRows(t, st, "linux_accounts"); n != 0 {
		t.Fatalf("受理失败不应留映射，得到 %d", n)
	}
}
