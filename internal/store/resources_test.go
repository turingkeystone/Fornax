package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestProjectByID(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)

	p, err := s.ProjectByID(ctx, project)
	if err != nil {
		t.Fatalf("ProjectByID: %v", err)
	}
	if p.ID != project || p.NodeID != node || p.UserID != user || p.IncusName == "" {
		t.Fatalf("归属字段不符: %+v", p)
	}
	if _, err := s.ProjectByID(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在应 ErrNotFound，得到 %v", err)
	}
}

func TestProjectsByIDs(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	other := mustUser(t, s)
	node := mustNode(t, s)
	projectA := mustProject(t, s, node, user)
	projectB := mustProject(t, s, node, other) // UNIQUE(node_id, user_id)：每用户每节点一个 Project

	projects, err := s.ProjectsByIDs(ctx, []uuid.UUID{projectB, projectA, uuid.New()})
	if err != nil {
		t.Fatalf("ProjectsByIDs: %v", err)
	}
	if len(projects) != 2 {
		t.Fatalf("应返回 2 条（忽略不存在 ID），得到 %d", len(projects))
	}
	// 按 id 排序。
	if projects[0].ID != projectA && projects[0].ID != projectB {
		t.Fatalf("返回了其他 Project: %s", projects[0].ID)
	}
	if projects[0].ID.String() >= projects[1].ID.String() {
		t.Fatalf("应按 id 排序: %s, %s", projects[0].ID, projects[1].ID)
	}
	for _, p := range projects {
		if p.NodeID != node || p.IncusName == "" {
			t.Fatalf("归属字段不符: %+v", p)
		}
		if p.ID == projectA && p.UserID != user {
			t.Fatalf("projectA 属主不符: %+v", p)
		}
		if p.ID == projectB && p.UserID != other {
			t.Fatalf("projectB 属主不符: %+v", p)
		}
	}
	// 空入参不查询。
	if got, err := s.ProjectsByIDs(ctx, nil); err != nil || got != nil {
		t.Fatalf("空入参应返回 nil: %v, %v", got, err)
	}
	if got, err := s.ProjectsByIDs(ctx, []uuid.UUID{}); err != nil || got != nil {
		t.Fatalf("空入参应返回 nil: %v, %v", got, err)
	}
}

func TestInstanceByID(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	inst := mustInstance(t, s, project, node)

	i, err := s.InstanceByID(ctx, inst)
	if err != nil {
		t.Fatalf("InstanceByID: %v", err)
	}
	if i.ID != inst || i.ProjectID != project || i.NodeID != node || i.LifecycleState != "pending" {
		t.Fatalf("归属字段不符: %+v", i)
	}
	if _, err := s.InstanceByID(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在应 ErrNotFound，得到 %v", err)
	}

	// 已删除实例仍可读取（存在性与操作前置条件分别校验）。
	if _, err := s.Pool().Exec(ctx, `UPDATE instances SET lifecycle_state = 'deleted' WHERE id = $1`, inst); err != nil {
		t.Fatalf("置删除态: %v", err)
	}
	i, err = s.InstanceByID(ctx, inst)
	if err != nil || i.LifecycleState != "deleted" {
		t.Fatalf("已删除实例应可读: %+v, %v", i, err)
	}
}

func TestVolumeByID(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	node := mustNode(t, s)
	project := mustProject(t, s, node, user)
	pool := mustPool(t, s, node)
	vol := mustVolume(t, s, project, node, pool)

	v, err := s.VolumeByID(ctx, vol)
	if err != nil {
		t.Fatalf("VolumeByID: %v", err)
	}
	if v.ID != vol || v.ProjectID != project || v.NodeID != node {
		t.Fatalf("归属字段不符: %+v", v)
	}
	if _, err := s.VolumeByID(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在应 ErrNotFound，得到 %v", err)
	}
}

func TestInstancesByIDsAndProjects(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	user := mustUser(t, s)
	other := mustUser(t, s)
	node := mustNode(t, s)
	projectA := mustProject(t, s, node, user)
	projectB := mustProject(t, s, node, other) // UNIQUE(node_id, user_id)：每用户每节点一个 Project
	instA1 := mustInstance(t, s, projectA, node)
	instA2 := mustInstance(t, s, projectA, node)
	instB := mustInstance(t, s, projectB, node)

	byIDs, err := s.InstancesByIDs(ctx, []uuid.UUID{instA1, instB, uuid.New()})
	if err != nil {
		t.Fatalf("InstancesByIDs: %v", err)
	}
	if len(byIDs) != 2 {
		t.Fatalf("应返回 2 条（忽略不存在 ID），得到 %d", len(byIDs))
	}
	byProjects, err := s.InstancesByProjects(ctx, []uuid.UUID{projectA})
	if err != nil {
		t.Fatalf("InstancesByProjects: %v", err)
	}
	if len(byProjects) != 2 {
		t.Fatalf("projectA 应有 2 实例，得到 %d", len(byProjects))
	}
	for _, i := range byProjects {
		if i.ID != instA1 && i.ID != instA2 {
			t.Fatalf("返回了其他 Project 的实例: %s", i.ID)
		}
	}
	// 空入参不查询。
	if refs, err := s.InstancesByIDs(ctx, nil); err != nil || refs != nil {
		t.Fatalf("空入参应返回 nil: %v, %v", refs, err)
	}
	if refs, err := s.InstancesByProjects(ctx, []uuid.UUID{}); err != nil || refs != nil {
		t.Fatalf("空入参应返回 nil: %v, %v", refs, err)
	}
}
