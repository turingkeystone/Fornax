package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// 受管 Project 开通登记（设计 §5.1）：EnsureProjectRow upsert 幂等、
// EnsureProjectRowTx 受理事务内复用既有行、ProjectByNodeUser 预读。

func TestEnsureProjectRowUpsert(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	limit := int32(5)

	p, err := s.EnsureProjectRow(ctx, node, user, "fornax-u-test", &limit)
	if err != nil {
		t.Fatalf("首次登记: %v", err)
	}
	if p.ID == uuid.Nil || p.NodeID != node || p.UserID != user || p.IncusName != "fornax-u-test" {
		t.Fatalf("登记字段不符: %+v", p)
	}
	if p.InstanceLimit == nil || *p.InstanceLimit != 5 {
		t.Fatalf("容器上限未登记: %+v", p)
	}

	// 幂等复用：同 (node,user) 再登记不新增行，更新上限，保留原名。
	limit2 := int32(10)
	p2, err := s.EnsureProjectRow(ctx, node, user, "fornax-u-test", &limit2)
	if err != nil {
		t.Fatalf("重复登记: %v", err)
	}
	if p2.ID != p.ID {
		t.Fatalf("重复登记应复用既有行: %s != %s", p2.ID, p.ID)
	}
	if p2.InstanceLimit == nil || *p2.InstanceLimit != 10 {
		t.Fatalf("重复登记应更新上限: %+v", p2)
	}
	var n int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM projects`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("upsert 不应新增行: n=%d err=%v", n, err)
	}

	// nil 上限清除既有配置。
	p3, err := s.EnsureProjectRow(ctx, node, user, "fornax-u-test", nil)
	if err != nil {
		t.Fatalf("清除上限: %v", err)
	}
	if p3.ID != p.ID || p3.InstanceLimit != nil {
		t.Fatalf("nil 上限应清除: %+v", p3)
	}

	// 不同用户同节点：独立行。
	other := mustUser(t, s)
	p4, err := s.EnsureProjectRow(ctx, node, other, "fornax-u-other", nil)
	if err != nil {
		t.Fatalf("其他用户登记: %v", err)
	}
	if p4.ID == p.ID {
		t.Fatal("不同用户应登记独立行")
	}
}

func TestEnsureProjectRowTxReusesExistingID(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	existing := mustProject(t, s, node, user)

	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// 预生成 ID 与既有行冲突：复用既有行（返回既有 ID，预生成 ID 作废）。
	p, err := EnsureProjectRowTx(ctx, tx, uuid.New(), node, user, "fornax-u-derived", nil)
	if err != nil {
		t.Fatalf("事务内登记: %v", err)
	}
	if p.ID != existing {
		t.Fatalf("冲突复用应返回既有行 ID: %s != %s", p.ID, existing)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("提交: %v", err)
	}

	// 首次登记（无既有行）：使用调用方预生成 ID。
	user2 := mustUser(t, s)
	preID := uuid.New()
	tx2, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	defer func() { _ = tx2.Rollback(ctx) }()
	p2, err := EnsureProjectRowTx(ctx, tx2, preID, node, user2, "fornax-u-new", nil)
	if err != nil {
		t.Fatalf("事务内首次登记: %v", err)
	}
	if p2.ID != preID {
		t.Fatalf("首次登记应使用预生成 ID: %s != %s", p2.ID, preID)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatalf("提交: %v", err)
	}
}

func TestProjectByNodeUser(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)

	p, err := s.ProjectByNodeUser(ctx, node, user)
	if err != nil {
		t.Fatalf("ProjectByNodeUser: %v", err)
	}
	if p.ID != project {
		t.Fatalf("行不符: %s != %s", p.ID, project)
	}
	if _, err := s.ProjectByNodeUser(ctx, node, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在应 ErrNotFound，得到 %v", err)
	}
}

func TestSetProjectPoolGrantsTx(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	poolA := mustPool(t, s, node)
	poolB := mustPool(t, s, node)

	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	if err := SetProjectPoolGrantsTx(ctx, tx, project, []uuid.UUID{poolA, poolB, poolA}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("写入获准池: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("提交: %v", err)
	}
	grants, err := s.ListProjectPoolGrants(ctx, project)
	if err != nil {
		t.Fatalf("读取获准池: %v", err)
	}
	if len(grants) != 2 {
		t.Fatalf("重复 ID 应去重: %v", grants)
	}

	// 整体替换（空清单清空）。
	tx2, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("开启事务: %v", err)
	}
	if err := SetProjectPoolGrantsTx(ctx, tx2, project, nil); err != nil {
		_ = tx2.Rollback(ctx)
		t.Fatalf("清空获准池: %v", err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatalf("提交: %v", err)
	}
	grants, err = s.ListProjectPoolGrants(ctx, project)
	if err != nil || len(grants) != 0 {
		t.Fatalf("空清单应清空配置: %v %v", grants, err)
	}
}
