// Package resources 实现存储与资源目录的管理员配置 API（F13，设计 §5.2/§6.1）：
// 节点存储池库存与默认根盘池选定、物理 GPU 库存与平台侧独占设置、Project
// 获准池清单配置。均为管理员即时配置写入（platform_admin / node_manage 门控，
// 不经异步任务）；池/GPU 的发现登记由 nodehub 对账报告完成（internal/store
// resource_catalog.go）。卷创建受理的获准池校验在 internal/jobs（F05 解释项 J3）。
package resources

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/store"
)

// Service 为存储与资源目录管理员配置服务。
type Service struct {
	st *store.Store
	az *authz.Engine
}

// NewService 构建服务；store 不能为空。az 用于用户侧池目录读取的按 Project
// 授权判定（F16-fix）；管理员配置写入仍由 HTTP 层 node_manage 门控。
func NewService(st *store.Store, az *authz.Engine) (*Service, error) {
	if st == nil {
		return nil, fmt.Errorf("resources: store 不能为空")
	}
	if az == nil {
		return nil, fmt.Errorf("resources: 授权引擎不能为空")
	}
	return &Service{st: st, az: az}, nil
}

func resErr(kind error, reason, format string, args ...any) *jobs.Error {
	return &jobs.Error{Kind: kind, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

func mapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	var e *jobs.Error
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, store.ErrResourceConflict) {
		return &jobs.Error{Kind: jobs.ErrConflict, Reason: "resource_conflict", Message: "资源冲突", Keys: store.ConflictKeys(err)}
	}
	if errors.Is(err, store.ErrNotFound) {
		return resErr(jobs.ErrNotFound, "not_found", "目标不存在")
	}
	return err
}

// ListPools 列出节点已登记存储池（库存）。节点不存在 → not_found。
func (s *Service) ListPools(ctx context.Context, nodeID uuid.UUID) ([]store.StoragePoolDetail, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return nil, mapStoreErr(err)
	}
	pools, err := s.st.ListPoolsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return pools, nil
}

// SetDefaultRoot 选定节点默认根盘池（设计 §6.1）。池须属于节点。
func (s *Service) SetDefaultRoot(ctx context.Context, nodeID, poolID uuid.UUID) error {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return mapStoreErr(err)
	}
	if err := s.st.SetDefaultRootPool(ctx, nodeID, poolID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return resErr(jobs.ErrNotFound, "pool_not_found", "存储池不存在或不属于节点")
		}
		return mapStoreErr(err)
	}
	return nil
}

// ListGPUs 列出节点已登记物理 GPU（库存）。节点不存在 → not_found。
func (s *Service) ListGPUs(ctx context.Context, nodeID uuid.UUID) ([]store.GPUDetail, error) {
	if _, err := s.st.NodeByID(ctx, nodeID); err != nil {
		return nil, mapStoreErr(err)
	}
	gpus, err := s.st.ListGPUsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return gpus, nil
}

// SetGPUExclusive 设置 GPU 平台侧独占（设计 §5.2）。置独占时有效分配超过
// 一个实例 → 资源冲突（须先处理分配）。
func (s *Service) SetGPUExclusive(ctx context.Context, gpuID uuid.UUID, exclusive bool) error {
	if err := s.st.SetGPUExclusive(ctx, gpuID, exclusive); err != nil {
		if errors.Is(err, store.ErrResourceConflict) {
			return &jobs.Error{Kind: jobs.ErrConflict, Reason: "gpu_exclusive_conflict",
				Message: "独占设置冲突：GPU 已授予多个实例，须先处理分配", Keys: store.ConflictKeys(err)}
		}
		if errors.Is(err, store.ErrNotFound) {
			return resErr(jobs.ErrNotFound, "gpu_not_found", "GPU 不存在")
		}
		return mapStoreErr(err)
	}
	return nil
}

// ProjectPoolsView 为用户侧池目录读取结果（F16-fix，设计 §6.1）。
// PoolIDs 为显式获准清单（空=未配置）；Pools 为生效允许池的完整登记记录
// （未配置=本节点全部已登记池；已配置=获准清单内池），供建卷选择；
// Configured 标记是否配置了显式获准清单。
type ProjectPoolsView struct {
	PoolIDs    []uuid.UUID
	Pools      []store.StoragePoolDetail
	Configured bool
}

// ListProjectPoolsForUser 按 Project 授权读取获准池目录（F16-fix）：持有该
// Project view 或 volume_manage 授权（或 platform_admin）可读取。Project 不存在
// → not_found；无授权 → forbidden。返回显式获准清单 + 生效允许池详情。
func (s *Service) ListProjectPoolsForUser(ctx context.Context, userID, projectID uuid.UUID) (ProjectPoolsView, error) {
	proj, err := s.st.ProjectByID(ctx, projectID)
	if err != nil {
		return ProjectPoolsView{}, mapStoreErr(err)
	}
	// 读取侧按 Project 授权开放：view 或 volume_manage 任一即可（admin 经引擎全通）。
	decView, err := s.az.Authorize(ctx, userID, authz.ActionProjectView, authz.ProjectTarget(projectID))
	if err != nil {
		return ProjectPoolsView{}, fmt.Errorf("resources: 授权判定: %w", err)
	}
	decVol, err := s.az.Authorize(ctx, userID, authz.ActionVolumeCreate, authz.ProjectTarget(projectID))
	if err != nil {
		return ProjectPoolsView{}, fmt.Errorf("resources: 授权判定: %w", err)
	}
	if !decView.Allowed && !decVol.Allowed {
		return ProjectPoolsView{}, resErr(jobs.ErrForbidden, "no_grant", "无此操作权限")
	}
	grants, err := s.st.ListProjectPoolGrants(ctx, projectID)
	if err != nil {
		return ProjectPoolsView{}, err
	}
	nodePools, err := s.st.ListPoolsByNode(ctx, proj.NodeID)
	if err != nil {
		return ProjectPoolsView{}, err
	}
	view := ProjectPoolsView{PoolIDs: grants, Configured: len(grants) > 0}
	if view.Configured {
		granted := make(map[uuid.UUID]bool, len(grants))
		for _, id := range grants {
			granted[id] = true
		}
		view.Pools = make([]store.StoragePoolDetail, 0)
		for _, p := range nodePools {
			if granted[p.ID] {
				view.Pools = append(view.Pools, p)
			}
		}
	} else {
		view.Pools = nodePools
	}
	return view, nil
}

// SetProjectPools 整体替换 Project 获准池清单。池须属于 Project 所在节点；
// 空清单清空配置（回到默认允许本节点全部已登记池）。
func (s *Service) SetProjectPools(ctx context.Context, projectID uuid.UUID, poolIDs []uuid.UUID) error {
	proj, err := s.st.ProjectByID(ctx, projectID)
	if err != nil {
		return mapStoreErr(err)
	}
	for _, pid := range poolIDs {
		pool, err := s.st.StoragePoolByID(ctx, pid)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return resErr(jobs.ErrNotFound, "pool_not_found", "存储池不存在: %s", pid)
			}
			return err
		}
		if pool.NodeID != proj.NodeID {
			return resErr(jobs.ErrPrecondition, "pool_node_mismatch", "存储池 %s 不属于 Project 所在节点", pid)
		}
	}
	if err := s.st.SetProjectPoolGrants(ctx, projectID, poolIDs); err != nil {
		return mapStoreErr(err)
	}
	return nil
}
