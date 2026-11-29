// Package sshgen 实现 Controller SSH 期望配置生成与就绪门控（F15，
// 设计 §7.2/§9.2/§7.4/§3.4）：按节点从授权/公钥/实例/账户映射生成完整
// SSH 期望快照（确定性输出、版本单调），经 F08 SSHApply 下发；实例 SSH
// 就绪判定；删除/重建分发前的破坏性前置撤权门控；用户公钥自助管理。
//
// 快照结构复用 internal/adapter（F14 解析应用同一契约，单一事实来源）；
// 下发经 ApplyPusher 接口（*nodehub.Hub 实现），离线节点只记录待应用版本，
// 重连对账编排（F09 ssh_apply 阶段）应用当前期望快照。
package sshgen

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/store"
)

// ApplyPusher 为 SSHApply 下发能力（*nodehub.Hub 实现）：
// 无管理连接返回 nodehub.ErrNoConnection；无快照登记返回 store.ErrNotFound。
type ApplyPusher interface {
	SendSSHApply(ctx context.Context, nodeID uuid.UUID) error
}

// ErrNoConnection 表示节点当前无管理连接（nopPusher 哨兵；真实 Pusher
// 返回 nodehub.ErrNoConnection，push 对任何下发失败一律按待应用记录）。
var ErrNoConnection = errors.New("sshgen: 节点无管理连接")

// Config 为服务配置。
type Config struct {
	Store  *store.Store
	Pusher ApplyPusher
	// TeardownTimeout 为破坏性前置撤权等待应用确认的时限（缺省 25s，
	// 须小于 Worker DispatchTimeout，门控在分发上下文内执行）。
	TeardownTimeout time.Duration
	// TeardownPollInterval 为应用确认轮询间隔（缺省 200ms）。
	TeardownPollInterval time.Duration
	Logger               *slog.Logger
}

func (c *Config) applyDefaults() {
	if c.TeardownTimeout <= 0 {
		c.TeardownTimeout = 25 * time.Second
	}
	if c.TeardownPollInterval <= 0 {
		c.TeardownPollInterval = 200 * time.Millisecond
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Service 为 SSH 期望配置服务。
type Service struct {
	st     *store.Store
	pusher ApplyPusher
	cfg    Config
	log    *slog.Logger
	// teardownMu 串行化同节点的破坏性前置撤权（设计 §4.3 SSH 按节点串行）。
	teardownMu *nodeMutex
	// regenMu 串行化同节点快照的读-算-写（复查 M1）：并发触发点下过期
	// 构建不得覆盖新期望（已撤权访问复活）。与 teardownMu 分离避免门控
	// 持锁期间自锁；门控等待期内的版本推进仍由收敛循环处理。
	regenMu *nodeMutex
}

// sshRefreshTimeout 为提交后刷新（公钥增删/撤销触发）的独立超时上界
// （复查 M2：与请求生命周期解耦后须有界，不得无界拖住调用方）。
const sshRefreshTimeout = 30 * time.Second

// New 构建服务；Store 不能为空，Pusher 缺省为 nop（只生成不下发，测试用）。
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("sshgen: store 不能为空")
	}
	cfg.applyDefaults()
	pusher := cfg.Pusher
	if pusher == nil {
		pusher = nopPusher{}
	}
	return &Service{st: cfg.Store, pusher: pusher, cfg: cfg, log: cfg.Logger,
		teardownMu: newNodeMutex(), regenMu: newNodeMutex()}, nil
}

type nopPusher struct{}

func (nopPusher) SendSSHApply(context.Context, uuid.UUID) error { return ErrNoConnection }

// Regenerate 重新生成节点期望快照并落库（版本单调；内容不变不递增），
// 节点在线时经 SSHApply 下发。离线/无连接只记录待应用版本（重连对账应用）。
// 返回落库的期望版本。下发失败不回滚快照（期望已持久化，fail-closed）。
func (s *Service) Regenerate(ctx context.Context, nodeID uuid.UUID) (int64, error) {
	return s.regenerate(ctx, nodeID, uuid.Nil)
}

func (s *Service) regenerate(ctx context.Context, nodeID, excludeInstance uuid.UUID) (int64, error) {
	// 每节点串行读-算-写（复查 M1）：目录联读与保存之间不得插入其他
	// 触发点的保存，否则过期构建以新版本覆盖新期望（撤权复活）。
	unlock, err := s.regenMu.lock(ctx, nodeID)
	if err != nil {
		return 0, err
	}
	defer unlock()
	snap, err := s.build(ctx, nodeID, excludeInstance)
	if err != nil {
		return 0, err
	}
	raw, err := marshalSnapshot(snap)
	if err != nil {
		return 0, err
	}
	version, changed, err := s.st.SaveSSHDesiredSnapshot(ctx, nodeID, raw)
	if err != nil {
		return 0, err
	}
	if changed {
		s.log.InfoContext(ctx, "SSH 期望快照更新", "node_id", nodeID, "version", version,
			"users", len(snap.Users), "targets", len(snap.Targets))
	}
	s.push(ctx, nodeID)
	return version, nil
}

// push 尽力下发当前期望快照；无连接/失败仅记录（期望已落库，
// 重连对账编排应用当前授权，设计 §3.4）。
func (s *Service) push(ctx context.Context, nodeID uuid.UUID) {
	if err := s.pusher.SendSSHApply(ctx, nodeID); err != nil {
		if errors.Is(err, ErrNoConnection) || errors.Is(err, store.ErrNotFound) {
			s.log.InfoContext(ctx, "SSH 快照待应用（节点无连接或无登记）", "node_id", nodeID)
			return
		}
		s.log.WarnContext(ctx, "SSH 快照下发失败（期望已落库，待重连应用）", "node_id", nodeID, "error", err)
	}
}

// RefreshUserNodes 刷新用户持有 ssh 授权的全部节点快照
// （用户公钥增删/撤销触发点）。单节点失败不中断其余节点。
// 提交后刷新与请求生命周期解耦（复查 M2）：公钥已落库，客户端断开
// （请求 ctx 取消）不得使刷新半途而废（撤权悬空）；独立超时上界。
func (s *Service) RefreshUserNodes(ctx context.Context, userID uuid.UUID) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sshRefreshTimeout)
	defer cancel()
	nodes, err := s.st.NodesWithUserSSHGrants(ctx, userID)
	if err != nil {
		return err
	}
	var firstErr error
	for _, nodeID := range nodes {
		if _, err := s.Regenerate(ctx, nodeID); err != nil {
			s.log.ErrorContext(ctx, "刷新节点 SSH 快照失败", "node_id", nodeID, "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// OnJobConfirmed 为 jobs.Service 的 SSH 通知钩子（实例种类任务受理/确认后
// 触发快照刷新：创建就绪/删除/重建/启停/账户映射变化）。尽力执行，错误仅记录。
func (s *Service) OnJobConfirmed(ctx context.Context, nodeID uuid.UUID) {
	if nodeID == uuid.Nil {
		return
	}
	if _, err := s.Regenerate(ctx, nodeID); err != nil {
		s.log.ErrorContext(ctx, "任务触发 SSH 快照刷新失败", "node_id", nodeID, "error", err)
	}
}

// --- 每节点互斥（破坏性撤权串行化）---

type nodeMutex struct {
	mu chan struct{}
	m  map[uuid.UUID]chan struct{}
}

func newNodeMutex() *nodeMutex {
	return &nodeMutex{mu: make(chan struct{}, 1), m: make(map[uuid.UUID]chan struct{})}
}

func (n *nodeMutex) lock(ctx context.Context, id uuid.UUID) (func(), error) {
	n.mu <- struct{}{}
	ch, ok := n.m[id]
	if !ok {
		ch = make(chan struct{}, 1)
		n.m[id] = ch
	}
	<-n.mu
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
