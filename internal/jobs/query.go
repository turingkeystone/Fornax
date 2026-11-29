package jobs

import (
	"context"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/authz"
	"github.com/turingkeystone/fornax/internal/store"
)

// 任务查询与授权可见性（设计 §2.4：调用方取得稳定任务标识后查询进度与结果）。
// 可见性与 F04 一致：platform_admin 全量；其余用户可见本人提交的任务，
// 以及目标为其可见资源（实例 view / 归属 Project view；卷归属 Project view）的任务。

// ListJobsForUser 按授权可见性列出任务。过滤条件中的 ActorID 等与可见性取交集。
func (s *Service) ListJobsForUser(ctx context.Context, userID uuid.UUID, f store.JobFilter) ([]*store.Job, error) {
	admin, err := s.st.HasPlatformAdmin(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !admin {
		f.VisibleFor = &userID
	}
	return s.st.ListJobs(ctx, f)
}

// GetJobForUser 读取任务并校验可见性；不可见按无授权拒绝（不泄漏存在性之外的信息）。
func (s *Service) GetJobForUser(ctx context.Context, userID, jobID uuid.UUID) (*store.Job, error) {
	job, err := s.st.GetJob(ctx, jobID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	admin, err := s.st.HasPlatformAdmin(ctx, userID)
	if err != nil {
		return nil, err
	}
	if admin {
		return job, nil
	}
	if job.ActorID != nil && *job.ActorID == userID {
		return job, nil
	}
	if job.TargetID != nil {
		switch job.TargetKind {
		case "instance":
			err = s.authorize(ctx, userID, authz.ActionInstanceView, authz.InstanceTarget(*job.TargetID))
		case "volume":
			err = s.authorize(ctx, userID, authz.ActionVolumeView, authz.VolumeTarget(*job.TargetID))
		case "project":
			err = s.authorize(ctx, userID, authz.ActionProjectView, authz.ProjectTarget(*job.TargetID))
		default:
			err = errf(ErrForbidden, "no_grant", "无此任务查看权限")
		}
		if err == nil {
			// 已删除实例/卷的任务对他人不可见（复查 R3：与列表 SQL 排除
			// 语义对齐，规格 §5；授权引擎存在性与生命周期分离，Project view
			// 回退放行已删除目标，此处补生命周期复核）。本人任务上面已放行。
			switch job.TargetKind {
			case "instance":
				inst, e := s.st.InstanceByID(ctx, *job.TargetID)
				if e != nil {
					return nil, mapStoreError(e)
				}
				if inst.LifecycleState == "deleted" {
					return nil, errf(ErrForbidden, "no_grant", "无此任务查看权限")
				}
			case "volume":
				vol, e := s.st.VolumeByID(ctx, *job.TargetID)
				if e != nil {
					return nil, mapStoreError(e)
				}
				if vol.State == "deleted" {
					return nil, errf(ErrForbidden, "no_grant", "无此任务查看权限")
				}
			}
			return job, nil
		}
		return nil, err
	}
	return nil, errf(ErrForbidden, "no_grant", "无此任务查看权限")
}

// JobDetail 为任务详情（含资源锁与回执，供进度/结果/错误查询）。
type JobDetail struct {
	Job      *store.Job
	Locks    []store.JobLock
	Receipts []store.Receipt
}

// GetJobDetailForUser 读取任务详情并校验可见性。
func (s *Service) GetJobDetailForUser(ctx context.Context, userID, jobID uuid.UUID) (*JobDetail, error) {
	job, err := s.GetJobForUser(ctx, userID, jobID)
	if err != nil {
		return nil, err
	}
	locks, err := s.st.ListJobLocks(ctx, jobID)
	if err != nil {
		return nil, err
	}
	receipts, err := s.st.ListJobReceipts(ctx, jobID)
	if err != nil {
		return nil, err
	}
	return &JobDetail{Job: job, Locks: locks, Receipts: receipts}, nil
}
