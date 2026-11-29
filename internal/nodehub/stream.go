package nodehub

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	nodev1 "github.com/turingkeystone/fornax/internal/gen/node/v1"
	"github.com/turingkeystone/fornax/internal/pki"
	"github.com/turingkeystone/fornax/internal/store"
)

// streamService 实现 nodev1.NodeManagementServer（Stream 双向管理流 +
// ReportMetrics unary 指标上报）。
type streamService struct {
	nodev1.UnimplementedNodeManagementServer
	hub *Hub
}

// peerNode 从 gRPC peer 取客户端证书并执行门控核验（建立及维持管理连接
// 核验证书链、用途、有效期、节点登记和撤销状态，设计 §3.2）。
// ServeHTTP 挂载下 TLS 信息由 r.TLS 注入 peer（credentials.TLSInfo）。
func (h *Hub) peerNode(ctx context.Context) (store.Node, *x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return store.Node{}, nil, status.Error(codes.Unauthenticated, "缺少 peer 信息")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.PeerCertificates) == 0 {
		return store.Node{}, nil, status.Error(codes.Unauthenticated, "管理通道要求客户端证书")
	}
	leaf := ti.State.PeerCertificates[0]
	node, err := h.gate.CheckConnection(ctx, leaf, time.Now())
	if err != nil {
		return store.Node{}, nil, gateStatusError(err)
	}
	return node, leaf, nil
}

// gateStatusError 把门控核验错误映射为 gRPC 状态码（与 F07 HTTP 映射对应）。
func gateStatusError(err error) error {
	switch {
	case errors.Is(err, pki.ErrNodeDisabled):
		return status.Error(codes.PermissionDenied, "节点已禁用")
	case errors.Is(err, pki.ErrCertRevoked):
		return status.Error(codes.Unauthenticated, "证书已撤销")
	case errors.Is(err, pki.ErrCertNotRegistered), errors.Is(err, pki.ErrCertInactive):
		return status.Error(codes.Unauthenticated, "证书未登记或非 active")
	case errors.Is(err, pki.ErrIdentityMismatch):
		return status.Error(codes.Unauthenticated, "证书身份编码不符")
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return status.Error(codes.Unauthenticated, "证书过期或未生效")
	}
	return status.Error(codes.Unauthenticated, "证书核验失败")
}

// Stream 为双向管理流入口。生命周期：门控核验 → Hello（代次分配）→
// HelloAck → 心跳/回执/资源事件/SSH 状态/对账报告循环 → 流结束清理。
func (s *streamService) Stream(stream nodev1.NodeManagement_StreamServer) error {
	h := s.hub
	ctx := stream.Context()
	// 处理器退出时中止请求体读取：ServeHTTP 传输的 Body 读取协程随即退出，
	// 请求得以结束并把 gRPC 状态交付客户端（服务端关断/Hello 超时场景；
	// 客户端主动断连时请求上下文已取消，中止为空操作）。
	if abort, ok := abortFromContext(ctx); ok {
		defer abort()
	}
	// 写截止重置回调（复查 R5）：慢读对端流控钉住写时 abort 不足以解除，
	// 经此重置流（RST_STREAM）交付关断；未注入时为 nil（兼容自有监听传输）。
	killWrite, _ := writeKillFromContext(ctx)
	node, leaf, err := h.peerNode(ctx)
	if err != nil {
		return err
	}
	// F09 状态机：门控核验通过后、Hello 前落库 connecting（仅 offline→connecting）。
	// Hello 前失败/超时经下方 defer 回退 offline（仅当前仍为 connecting 时生效）。
	if err := h.st.NodeConnecting(ctx, node.ID); err != nil {
		h.log.ErrorContext(ctx, "登记节点连接中失败", "node_id", node.ID, "error", err)
		return status.Error(codes.Internal, "登记连接中失败")
	}
	registered := false
	defer func() {
		if registered {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := h.st.NodeConnectingRevert(cleanupCtx, node.ID); err != nil {
			h.log.Error("回退节点连接中失败", "node_id", node.ID, "error", err)
		}
	}()
	hello, err := recvHello(stream, h.cfg.HelloTimeout)
	if err != nil {
		return err
	}
	helloNodeID, err := uuid.Parse(hello.GetNodeId())
	if err != nil || helloNodeID == uuid.Nil || helloNodeID != node.ID {
		return status.Error(codes.PermissionDenied, "Hello 节点标识与证书身份不符")
	}
	if len(hello.Capabilities) > 0 && !json.Valid(hello.Capabilities) {
		return status.Error(codes.InvalidArgument, "capabilities 须为合法 JSON")
	}

	// pending_receipts 合法性校验先于代次分配（复查 R3）：NodeConnected 置
	// online 后校验失败会残留 online 且无断连落库（connecting 回退仅匹配
	// connecting）；前置校验失败经上方 defer 回退 offline，不空耗代次。
	pendingResends := make(map[receiptKey]struct{}, len(hello.GetPendingReceipts()))
	for _, pr := range hello.GetPendingReceipts() {
		jobID, err := uuid.Parse(pr.GetJobId())
		if err != nil || jobID == uuid.Nil || pr.GetGeneration() <= 0 {
			return status.Error(codes.InvalidArgument, "未确认回执摘要非法")
		}
		pendingResends[receiptKey{jobID: jobID, generation: pr.GetGeneration()}] = struct{}{}
	}
	generation, err := h.st.NodeConnected(ctx, node.ID, hello.Capabilities)
	if err != nil {
		h.log.ErrorContext(ctx, "登记节点连接失败", "node_id", node.ID, "error", err)
		return status.Error(codes.Internal, "登记连接失败")
	}
	connCtx, connCancel := context.WithCancel(ctx)
	conn := &nodeConn{
		hub:            h,
		nodeID:         node.ID,
		generation:     generation,
		leaf:           leaf,
		stream:         stream,
		ctx:            connCtx,
		cancel:         connCancel,
		lastHeartbeat:  time.Now(),
		pendingResends: pendingResends,
		killWrite:      killWrite,
	}
	h.register(conn)
	registered = true
	defer func() {
		h.unregister(conn)
		connCancel()
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := h.st.NodeDisconnected(cleanupCtx, node.ID, generation); err != nil {
			h.log.Error("登记节点断连失败", "node_id", node.ID, "error", err)
		}
		h.emit(StateEvent{Kind: StateDisconnected, NodeID: node.ID, Generation: generation})
		// 复查 R5：处理器退出时仍有在途写（慢读对端流控钉住写闭包）则重置流，
		// 使 ServeHTTP 协程得以退出、关断交付客户端（abort 仅解除 Body 读取）。
		if conn.pendingWrites.Load() > 0 && conn.killWrite != nil {
			conn.killWrite()
		}
	}()

	if err := conn.sendCtx(conn.ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_HelloAck{
		HelloAck: &nodev1.HelloAck{
			Generation:    generation,
			NeedReconcile: true,
			ServerTime:    timestamppb.Now(),
		},
	}}); err != nil {
		return status.Errorf(codes.Unavailable, "发送 HelloAck 失败: %v", err)
	}
	h.log.InfoContext(ctx, "管理流建立", "node_id", node.ID, "generation", generation,
		"agent_version", hello.GetAgentVersion(), "pending_receipts", len(conn.pendingResends))

	// F09 对账编排启动事件（携带 Hello 声明的未确认回执摘要）。SSH 期望快照
	// 下发由 F09 编排按序执行（回执恢复→核验→授权应用），本处不再即时推送。
	pending := make([]ReceiptRef, 0, len(conn.pendingResends))
	for key := range conn.pendingResends {
		pending = append(pending, ReceiptRef{JobID: key.jobID, Generation: key.generation})
	}
	h.emit(StateEvent{Kind: StateConnected, NodeID: node.ID, Generation: generation, PendingReceipts: pending})

	// 心跳超时监视（45s 判定；超时事件供 F09 状态机，随后关断本流）。
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		h.watchHeartbeat(conn)
	}()

	// 接收循环：gRPC 流 Recv 只响应请求上下文，服务端关断（conn.ctx 取消）
	// 经独立接收协程 + select 落实；处理器退出时 defer abort 中止请求体读取，
	// 接收协程随即退出（无泄漏）。
	type recvResult struct {
		msg *nodev1.AgentMessage
		err error
	}
	recvCh := make(chan recvResult, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			select {
			case recvCh <- recvResult{msg: msg, err: err}:
			case <-conn.ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-conn.ctx.Done():
			return status.FromContextError(conn.ctx.Err()).Err()
		case r := <-recvCh:
			if r.err != nil {
				return r.err
			}
			if err := h.handleAgentMessage(conn, r.msg); err != nil {
				return err
			}
		}
	}
}

// recvHello 在时限内等待连接首消息 Hello。
func recvHello(stream nodev1.NodeManagement_StreamServer, timeout time.Duration) (*nodev1.Hello, error) {
	type result struct {
		msg *nodev1.AgentMessage
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := stream.Recv()
		ch <- result{msg, err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		hello := r.msg.GetHello()
		if hello == nil {
			return nil, status.Error(codes.InvalidArgument, "连接首消息须为 Hello")
		}
		return hello, nil
	case <-timer.C:
		return nil, status.Error(codes.DeadlineExceeded, "等待 Hello 超时")
	case <-stream.Context().Done():
		return nil, status.FromContextError(stream.Context().Err()).Err()
	}
}

// watchHeartbeat 周期判定应用心跳超时；超时广播事件并关断本流。
func (h *Hub) watchHeartbeat(conn *nodeConn) {
	ticker := time.NewTicker(h.cfg.HeartbeatCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-conn.ctx.Done():
			return
		case now := <-ticker.C:
			if conn.heartbeatExpired(now) {
				h.log.Warn("应用心跳超时，关断管理流", "node_id", conn.nodeID,
					"generation", conn.generation, "timeout", h.cfg.HeartbeatTimeout)
				h.emit(StateEvent{Kind: StateHeartbeatTimeout, NodeID: conn.nodeID, Generation: conn.generation})
				conn.cancel()
				return
			}
		}
	}
}

// handleAgentMessage 分发处理 Agent→Controller 业务消息。
func (h *Hub) handleAgentMessage(conn *nodeConn, msg *nodev1.AgentMessage) error {
	switch body := msg.GetBody().(type) {
	case *nodev1.AgentMessage_Heartbeat:
		return h.handleHeartbeat(conn, body.Heartbeat)
	case *nodev1.AgentMessage_Receipt:
		return h.handleReceipt(conn, body.Receipt)
	case *nodev1.AgentMessage_ResourceEvent:
		return h.handleResourceEvent(conn, body.ResourceEvent)
	case *nodev1.AgentMessage_SshStatus:
		return h.handleSSHStatus(conn, body.SshStatus)
	case *nodev1.AgentMessage_ReconcileReport:
		return h.handleReconcileReport(conn, body.ReconcileReport)
	default:
		return status.Error(codes.InvalidArgument, "未知或缺失的管理消息")
	}
}

// syncStatusString 把 Protobuf 同步状态映射为 nodes.sync_status 取值。
func syncStatusString(s nodev1.SyncStatus) string {
	switch s {
	case nodev1.SyncStatus_SYNC_STATUS_SYNCING:
		return "syncing"
	case nodev1.SyncStatus_SYNC_STATUS_SYNCED:
		return "synced"
	case nodev1.SyncStatus_SYNC_STATUS_FAILED:
		return "failed"
	default:
		return "unknown"
	}
}

// handleHeartbeat 记录应用心跳：复核门控（维持连接核验，覆盖握手后
// 撤销/禁用/过期）、更新健康摘要/同步状态/最近观测时间。
func (h *Hub) handleHeartbeat(conn *nodeConn, hb *nodev1.Heartbeat) error {
	if _, _, err := h.peerNode(conn.ctx); err != nil {
		return err
	}
	summary, err := protojson.Marshal(hb)
	if err != nil {
		return status.Errorf(codes.Internal, "序列化心跳: %v", err)
	}
	ok, err := h.st.NodeHeartbeat(conn.ctx, conn.nodeID, conn.generation, summary, syncStatusString(hb.GetSyncStatus()))
	if err != nil {
		h.log.ErrorContext(conn.ctx, "记录心跳失败", "node_id", conn.nodeID, "error", err)
		return status.Error(codes.Internal, "记录心跳失败")
	}
	if !ok {
		h.log.Warn("心跳代次与库内不符（忽略）", "node_id", conn.nodeID, "generation", conn.generation)
	}
	conn.touchHeartbeat(time.Now())
	// F09 消费组件健康/同步进度（心跳落库后）。
	h.emit(StateEvent{Kind: StateHeartbeat, NodeID: conn.nodeID, Generation: conn.generation, Heartbeat: hb})
	return nil
}

// rejectReceipt 发送拒绝确认（节点可丢弃该回执）并记录。
func (h *Hub) rejectReceipt(conn *nodeConn, jobID uuid.UUID, generation int64, reason string) error {
	h.log.Warn("拒绝任务回执", "node_id", conn.nodeID, "job_id", jobID,
		"generation", generation, "reason", reason)
	return conn.sendCtx(conn.ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
		ReceiptAck: &nodev1.ReceiptAck{
			JobId:        jobID.String(),
			Generation:   generation,
			Rejected:     true,
			RejectReason: reason,
		},
	}})
}

// ackReceipt 发送持久化确认（节点保留回执至收到本确认，设计 §3.4）。
func (h *Hub) ackReceipt(conn *nodeConn, r *store.Receipt) error {
	return conn.sendCtx(conn.ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
		ReceiptAck: &nodev1.ReceiptAck{
			JobId:       r.JobID.String(),
			Generation:  r.ConnectionGeneration,
			ReceiptId:   r.ID.String(),
			PersistedAt: timestamppb.New(r.PersistedAt),
		},
	}})
}

// handleReceipt 处理任务回执：代次核验 → 归属核验 → 落库 → 持久化确认。
//
// 代次规则：回执代次等于当前连接代次直接接受；重连重发的未确认回执须已在
// Hello 摘要声明（保留原执行代次，接受一次后移除）；其余视为过期回执拒绝。
// 最终回执（succeeded/failed）经 F05 服务层确认（Config.Confirmer）落库、
// 把任务置最终态、推进资源并释放资源锁；进度/取消回执仅 RecordReceipt 留证。
// 重复最终回执幂等重确认；分发前瞬态（claimed/queued）的最终回执短暂重试
// 等待分发状态落库（复查 R4），重试耗尽留证关断流由节点重连重发。
func (h *Hub) handleReceipt(conn *nodeConn, r *nodev1.TaskReceipt) (err error) {
	jobID, err := uuid.Parse(r.GetJobId())
	if err != nil || jobID == uuid.Nil {
		return status.Error(codes.InvalidArgument, "回执 job_id 非法")
	}
	if r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_UNSPECIFIED {
		return status.Error(codes.InvalidArgument, "回执状态缺失")
	}
	key := receiptKey{jobID: jobID, generation: r.GetGeneration()}
	// F09 回执恢复进度：接受/拒绝处理完毕后通知（含声明重发的一次性消费）。
	// 落库失败（Internal，流即将关断）不计为已处理，避免编排误推进。
	defer func() {
		if status.Code(err) == codes.Internal {
			return
		}
		h.emit(StateEvent{Kind: StateReceiptProcessed, NodeID: conn.nodeID, Generation: conn.generation,
			Receipt: &ReceiptRef{JobID: jobID, Generation: r.GetGeneration()}})
	}()
	if r.GetGeneration() != conn.generation {
		if _, declared := conn.pendingResends[key]; !declared {
			return h.rejectReceipt(conn, jobID, r.GetGeneration(), "stale_generation")
		}
		delete(conn.pendingResends, key)
	}

	job, err := h.st.GetJob(conn.ctx, jobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return h.rejectReceipt(conn, jobID, r.GetGeneration(), "job_not_found")
		}
		h.log.ErrorContext(conn.ctx, "查询任务失败", "job_id", jobID, "error", err)
		return status.Error(codes.Internal, "查询任务失败")
	}
	if job.NodeID == nil || *job.NodeID != conn.nodeID {
		return h.rejectReceipt(conn, jobID, r.GetGeneration(), "node_mismatch")
	}

	payload, err := protojson.Marshal(r)
	if err != nil {
		return status.Errorf(codes.Internal, "序列化回执: %v", err)
	}
	rp := store.ReceiptParams{
		JobID:                jobID,
		NodeID:               conn.nodeID,
		ConnectionGeneration: r.GetGeneration(),
		Payload:              payload,
		ReceivedAt:           time.Now(),
	}

	var receipt *store.Receipt
	switch r.GetStatus() {
	case nodev1.ReceiptStatus_RECEIPT_STATUS_SUCCEEDED, nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED:
		final := store.JobSucceeded
		if r.GetStatus() == nodev1.ReceiptStatus_RECEIPT_STATUS_FAILED {
			final = store.JobFailed
		}
		// 经 F05 服务层确认（复查 B2）：同事务推进生命周期/GPU/卷/Host Key/
		// SSH 地址并触发审计与 SSH 快照刷新；不得直连 store（apply=nil）。
		confirmParams := store.ConfirmReceiptParams{
			ReceiptParams: rp,
			FinalStatus:   final,
			Result:        r.GetResult(),
			Error:         r.GetError(),
		}
		receipt, err = h.confirmer(conn.ctx, confirmParams)
		if errors.Is(err, store.ErrInvalidTransition) {
			// 复查 R4：ErrInvalidTransition 未必是最终态——claimed/queued 属
			// 分发前瞬态（F05 Worker 于 Send 成功后才置 dispatched），直接重确认
			// 会无回执行确认致最终结果丢失。复核状态：瞬态短暂重试等待分发状态
			// 落库；其余按最终态重复回执幂等重确认。
			j, jerr := h.st.GetJob(conn.ctx, jobID)
			switch {
			case jerr != nil:
				err = jerr
			case j.Status == store.JobClaimed || j.Status == store.JobQueued:
				receipt, err = h.retryConfirmDispatch(conn, confirmParams)
			default:
				// 最终态重复回执：保留 ErrInvalidTransition 走幂等重确认。
			}
		}
		if err != nil {
			if errors.Is(err, store.ErrInvalidTransition) {
				// 任务已最终态（重复/迟到回执）：幂等重确认，节点可丢弃。
				return h.reackReceipt(conn, jobID, r.GetGeneration())
			}
			if status.Code(err) == codes.Internal {
				return err
			}
			h.log.ErrorContext(conn.ctx, "确认回执失败", "job_id", jobID, "error", err)
			return status.Error(codes.Internal, "确认回执失败")
		}
	default:
		// RUNNING（进度）/CANCELLED（取消执行证据）：仅持久化，不改任务状态。
		receipt, err = h.st.RecordReceipt(conn.ctx, rp)
		if err != nil {
			h.log.ErrorContext(conn.ctx, "登记回执失败", "job_id", jobID, "error", err)
			return status.Error(codes.Internal, "登记回执失败")
		}
	}
	return h.ackReceipt(conn, receipt)
}

// 分发前瞬态回执重试参数（复查 R4）：等待 F05 Worker 于 Send 成功后置
// dispatched（通常一次库写入往返；跨进程分发另含一次 HTTP 往返）。
const (
	dispatchConfirmRetryInterval = 100 * time.Millisecond
	dispatchConfirmRetryWindow   = 2 * time.Second
)

// retryConfirmDispatch 对分发前瞬态（claimed/queued）任务的最终回执短暂重试
// 确认（复查 R4）。状态离开瞬态即返回 ErrInvalidTransition（调用方按最终态
// 重复回执幂等重确认）；重试窗口耗尽仍为瞬态：RecordReceipt 留证（不发确认）
// 并返回 Internal 关断流——节点保留回执重连重发，届时分发状态已落库或经
// 重试辨别转待核对，可正常确认，最终结果不丢失。
func (h *Hub) retryConfirmDispatch(conn *nodeConn, p store.ConfirmReceiptParams) (*store.Receipt, error) {
	ticker := time.NewTicker(dispatchConfirmRetryInterval)
	defer ticker.Stop()
	timer := time.NewTimer(dispatchConfirmRetryWindow)
	defer timer.Stop()
	for {
		select {
		case <-conn.ctx.Done():
			return nil, conn.ctx.Err()
		case <-timer.C:
			if _, err := h.st.RecordReceipt(conn.ctx, p.ReceiptParams); err != nil {
				h.log.ErrorContext(conn.ctx, "留证瞬态回执失败", "job_id", p.JobID, "error", err)
			}
			h.log.Warn("回执确认重试耗尽（任务仍处分发前瞬态），留证关断流",
				"node_id", conn.nodeID, "job_id", p.JobID)
			return nil, status.Error(codes.Internal, "回执确认重试耗尽（任务仍处分发前瞬态）")
		case <-ticker.C:
			receipt, err := h.confirmer(conn.ctx, p)
			if err == nil {
				return receipt, nil
			}
			if !errors.Is(err, store.ErrInvalidTransition) {
				return nil, err
			}
			j, jerr := h.st.GetJob(conn.ctx, p.JobID)
			if jerr != nil {
				return nil, jerr
			}
			if j.Status != store.JobClaimed && j.Status != store.JobQueued {
				return nil, store.ErrInvalidTransition
			}
		}
	}
}

// reackReceipt 对已最终态任务的重复回执重发持久化确认（取既有回执行）。
func (h *Hub) reackReceipt(conn *nodeConn, jobID uuid.UUID, generation int64) error {
	receipts, err := h.st.ListJobReceipts(conn.ctx, jobID)
	if err != nil {
		h.log.ErrorContext(conn.ctx, "查询执行记录失败", "job_id", jobID, "error", err)
		return status.Error(codes.Internal, "查询执行记录失败")
	}
	for i := range receipts {
		if receipts[i].ConnectionGeneration == generation {
			return h.ackReceipt(conn, &receipts[i])
		}
	}
	// 无匹配代次的回执行（如任务经其他路径终结）：仍确认持久化，节点可丢弃。
	return conn.sendCtx(conn.ctx, &nodev1.ControllerMessage{Body: &nodev1.ControllerMessage_ReceiptAck{
		ReceiptAck: &nodev1.ReceiptAck{JobId: jobID.String(), Generation: generation, PersistedAt: timestamppb.Now()},
	}})
}

// handleResourceEvent 落库资源变化/漂移报告：流水 + drift_records（open，
// 裁定由管理员经 F09 处置，设计 §4.2）。
func (h *Hub) handleResourceEvent(conn *nodeConn, ev *nodev1.ResourceEvent) error {
	payload, err := protojson.Marshal(ev)
	if err != nil {
		return status.Errorf(codes.Internal, "序列化资源事件: %v", err)
	}
	drifts := make([]store.DriftRecordParams, 0, len(ev.GetDrifts()))
	for _, d := range ev.GetDrifts() {
		resourceID, err := uuid.Parse(d.GetResourceId())
		if err != nil || resourceID == uuid.Nil {
			return status.Error(codes.InvalidArgument, "漂移 resource_id 须为平台 UUID")
		}
		drifts = append(drifts, store.DriftRecordParams{
			ResourceKind:    d.GetResourceKind(),
			ResourceID:      resourceID,
			DesiredSnapshot: d.GetDesiredSnapshot(),
			ActualSnapshot:  d.GetActualSnapshot(),
		})
	}
	if err := h.st.InsertResourceEvent(conn.ctx, store.ResourceEventParams{
		NodeID:     conn.nodeID,
		Generation: conn.generation,
		Kind:       "resource",
		Payload:    payload,
		ReceivedAt: time.Now(),
		Drifts:     drifts,
	}); err != nil {
		h.log.ErrorContext(conn.ctx, "落库资源事件失败", "node_id", conn.nodeID, "error", err)
		return status.Error(codes.Internal, "落库资源事件失败")
	}
	return nil
}

// handleSSHStatus 落库 SSH 应用状态（已应用版本/最后有效版本 + 报告流水）。
func (h *Hub) handleSSHStatus(conn *nodeConn, st *nodev1.SSHApplyStatus) error {
	if st.GetError() != "" {
		h.log.Warn("节点 SSH 配置应用失败", "node_id", conn.nodeID,
			"applied_version", st.GetAppliedVersion(), "error", st.GetError())
	}
	if err := h.st.UpdateSSHApplyStatus(conn.ctx, conn.nodeID, st.GetAppliedVersion(), st.GetLastValidVersion()); err != nil {
		h.log.ErrorContext(conn.ctx, "落库 SSH 应用状态失败", "node_id", conn.nodeID, "error", err)
		return status.Error(codes.Internal, "落库 SSH 应用状态失败")
	}
	payload, err := protojson.Marshal(st)
	if err != nil {
		return status.Errorf(codes.Internal, "序列化 SSH 状态: %v", err)
	}
	if err := h.st.InsertResourceEvent(conn.ctx, store.ResourceEventParams{
		NodeID:     conn.nodeID,
		Generation: conn.generation,
		Kind:       "ssh_status",
		Payload:    payload,
		ReceivedAt: time.Now(),
	}); err != nil {
		h.log.ErrorContext(conn.ctx, "落库 SSH 状态报告失败", "node_id", conn.nodeID, "error", err)
		return status.Error(codes.Internal, "落库 SSH 状态报告失败")
	}
	return nil
}

// handleReconcileReport 落库对账报告（流水 + 同步状态/最近观测时间）。
// 对账编排（库存核对/未决任务处置/授权应用）在 F09。
func (h *Hub) handleReconcileReport(conn *nodeConn, rr *nodev1.ReconcileReport) error {
	payload, err := protojson.Marshal(rr)
	if err != nil {
		return status.Errorf(codes.Internal, "序列化对账报告: %v", err)
	}
	if err := h.st.InsertResourceEvent(conn.ctx, store.ResourceEventParams{
		NodeID:     conn.nodeID,
		Generation: conn.generation,
		Kind:       "reconcile",
		Payload:    payload,
		ReceivedAt: time.Now(),
	}); err != nil {
		h.log.ErrorContext(conn.ctx, "落库对账报告失败", "node_id", conn.nodeID, "error", err)
		return status.Error(codes.Internal, "落库对账报告失败")
	}
	current, err := h.st.NodeReconciled(conn.ctx, conn.nodeID, conn.generation, syncStatusString(rr.GetSyncStatus()))
	if err != nil {
		h.log.ErrorContext(conn.ctx, "记录对账状态失败", "node_id", conn.nodeID, "error", err)
		return status.Error(codes.Internal, "记录对账状态失败")
	}
	// F13：当前代次且同步完成的权威库存报告 → 登记已发现存储池/物理 GPU
	//（保留 is_default_root/exclusive 管理员设置）。登记失败不阻断对账。
	if current && rr.GetSyncStatus() == nodev1.SyncStatus_SYNC_STATUS_SYNCED {
		if err := h.registerInventoryCatalog(conn.ctx, conn.nodeID, rr.GetInventorySummary()); err != nil {
			h.log.ErrorContext(conn.ctx, "登记库存目录失败", "node_id", conn.nodeID, "error", err)
		}
	}
	conn.touchHeartbeat(time.Now())
	// F09 消费对账报告（核验与未决任务核对）。
	h.emit(StateEvent{Kind: StateReconcileReport, NodeID: conn.nodeID, Generation: conn.generation, Report: rr})
	return nil
}

// registerInventoryCatalog 从对账报告库存摘要登记节点存储池/物理 GPU（F13，
// 设计 §5.2/§6.1）。摘要格式见 F11 规格 §5（F13 扩展池容量/使用与 GPU 段）。
// 空摘要跳过；解析失败返回错误（调用方记录不阻断）。
func (h *Hub) registerInventoryCatalog(ctx context.Context, nodeID uuid.UUID, summary []byte) error {
	if len(summary) == 0 {
		return nil
	}
	var inv struct {
		Architecture string `json:"architecture"`
		Pools        []struct {
			Name           string `json:"name"`
			Driver         string `json:"driver"`
			TotalBytes     uint64 `json:"total_bytes"`
			UsedBytes      uint64 `json:"used_bytes"`
			AvailableBytes uint64 `json:"available_bytes"`
		} `json:"pools"`
		GPUs []struct {
			DeviceID   string `json:"device_id"`
			PCIAddress string `json:"pci_address"`
			Driver     string `json:"driver"`
			Vendor     string `json:"vendor"`
			Product    string `json:"product"`
			Nvidia     bool   `json:"nvidia"`
		} `json:"gpus"`
	}
	if err := json.Unmarshal(summary, &inv); err != nil {
		return fmt.Errorf("解析库存摘要: %w", err)
	}
	pools := make([]store.DiscoveredPool, 0, len(inv.Pools))
	for _, p := range inv.Pools {
		pools = append(pools, store.DiscoveredPool{
			Name: p.Name, Driver: p.Driver,
			TotalBytes: p.TotalBytes, UsedBytes: p.UsedBytes, AvailableBytes: p.AvailableBytes,
		})
	}
	if err := h.st.UpsertDiscoveredPools(ctx, nodeID, pools); err != nil {
		return err
	}
	gpus := make([]store.DiscoveredGPU, 0, len(inv.GPUs))
	for _, g := range inv.GPUs {
		gpus = append(gpus, store.DiscoveredGPU{
			DeviceID: g.DeviceID, PCIAddress: g.PCIAddress, Driver: g.Driver,
			Vendor: g.Vendor, Product: g.Product, Nvidia: g.Nvidia,
		})
	}
	if err := h.st.UpsertDiscoveredGPUs(ctx, nodeID, gpus); err != nil {
		return err
	}
	// 节点主架构合并进 capabilities（镜像架构适配前置，设计 §5.2/§7.1）；空跳过。
	if inv.Architecture != "" {
		return h.st.SetNodeArchitecture(ctx, nodeID, inv.Architecture)
	}
	return nil
}
