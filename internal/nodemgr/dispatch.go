package nodemgr

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/jobs"
	"github.com/turingkeystone/fornax/internal/nodehub"
	"github.com/turingkeystone/fornax/internal/store"
)

// DispatchPath 为内部 dispatch 端点路径（非面板 API，仅内部网络/凭据可达，规格 §7.1）。
const DispatchPath = "/internal/v1/dispatch"

// DispatchServer 为 Controller 侧内部 dispatch 端点：Worker 短事务领取后经此交由
// nodehub 流下发；回执/确认仍由 nodehub 落库。鉴权用共享密钥（Bearer，常数时间比较）。
type DispatchServer struct {
	hub   *nodehub.Hub
	st    *store.Store
	token string
	log   *slog.Logger
}

// NewDispatchServer 构建内部 dispatch 端点；共享密钥不能为空（只经配置注入）。
func NewDispatchServer(hub *nodehub.Hub, st *store.Store, token string) (*DispatchServer, error) {
	if hub == nil || st == nil {
		return nil, fmt.Errorf("nodemgr: DispatchServer 需要 Hub 与 Store")
	}
	if token == "" {
		return nil, fmt.Errorf("nodemgr: 内部 dispatch 共享密钥不能为空")
	}
	return &DispatchServer{hub: hub, st: st, token: token, log: slog.Default()}, nil
}

type dispatchRequest struct {
	JobID    string `json:"job_id"`
	WorkerID string `json:"worker_id"`
}

type dispatchReceipt struct {
	ConnectionGeneration int64           `json:"connection_generation"`
	ReceivedAt           string          `json:"received_at"`
	Payload              json.RawMessage `json:"payload"`
}

func (d *DispatchServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 共享密钥鉴权（常数时间比较，缺失/不符 → 401）。
	const prefix = "Bearer "
	authzHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authzHeader, prefix) ||
		subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(authzHeader, prefix)), []byte(d.token)) != 1 {
		writeDispatchError(w, http.StatusUnauthorized, "unauthenticated", "内部端点要求共享密钥")
		return
	}
	var req dispatchRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeDispatchError(w, http.StatusBadRequest, "invalid_request", "请求体非法")
		return
	}
	jobID, err := uuid.Parse(req.JobID)
	if err != nil || jobID == uuid.Nil || req.WorkerID == "" {
		writeDispatchError(w, http.StatusBadRequest, "invalid_request", "job_id/worker_id 非法")
		return
	}
	// 读库核验任务归属（不信任请求体任务内容）：须为本 Worker 领取的 claimed 任务。
	job, err := d.st.GetJob(r.Context(), jobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeDispatchError(w, http.StatusConflict, "invalid_state", "任务不存在")
			return
		}
		d.log.ErrorContext(r.Context(), "读取任务失败", "job_id", jobID, "error", err)
		writeDispatchError(w, http.StatusInternalServerError, "pre_dispatch", "读取任务失败")
		return
	}
	if job.Status != store.JobClaimed || job.ClaimedBy == nil || *job.ClaimedBy != req.WorkerID {
		writeDispatchError(w, http.StatusConflict, "invalid_state", "任务非本 Worker 领取")
		return
	}
	receipt, err := d.hub.Send(r.Context(), job)
	switch {
	case err == nil:
		writeDispatchJSON(w, http.StatusOK, map[string]any{"receipt": dispatchReceipt{
			ConnectionGeneration: receipt.ConnectionGeneration,
			ReceivedAt:           receipt.ReceivedAt.UTC().Format(time.RFC3339),
			Payload:              receipt.Payload,
		}})
	case errors.Is(err, jobs.ErrNotSubmitted):
		// 复查 M13：携带并记录具体原因（富化失败来源 node_ssh_material/
		// linux_accounts/creation_job_id 等），跨进程链路不得丢失。
		d.log.WarnContext(r.Context(), "分发确定未提交", "job_id", jobID, "error", err)
		writeDispatchError(w, http.StatusConflict, "not_submitted", "确定未提交: "+err.Error())
	case errors.Is(err, jobs.ErrDispatchDeferred):
		writeDispatchError(w, http.StatusServiceUnavailable, "deferred", "分发能力暂缓")
	default:
		// 写入超时/连接中断：提交情况不明（Worker 转待核对保留锁）。
		writeDispatchError(w, http.StatusBadGateway, "dispatch_unknown", "分发结果不明")
	}
}

func writeDispatchError(w http.ResponseWriter, status int, code, message string) {
	writeDispatchJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": message}})
}

func writeDispatchJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// DispatchClient 为 Worker 侧跨进程分发器（实现 jobs.Dispatcher，cmd/worker 使用）：
// 把已领取任务经 Controller 内部 dispatch 端点交由 nodehub 流下发。
// BaseURL/Token/WorkerID 经配置注入；请求上下文受 Worker DispatchTimeout 约束。
type DispatchClient struct {
	BaseURL  string
	Token    string
	WorkerID string
	HTTP     *http.Client
}

// Send 实现 jobs.Dispatcher：成功返回接收回执；ErrNotSubmitted 确定未提交；
// ErrDispatchDeferred 退回队列；其他错误提交情况不明（待核对保留锁）。
func (c *DispatchClient) Send(ctx context.Context, job *store.Job) (*jobs.SendReceipt, error) {
	body, err := json.Marshal(dispatchRequest{JobID: job.ID.String(), WorkerID: c.WorkerID})
	if err != nil {
		return nil, fmt.Errorf("nodemgr: 序列化分发请求: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+DispatchPath, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("nodemgr: 构建分发请求: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		// 网络错误：提交情况不明（fail-closed，待核对保留锁）。
		return nil, fmt.Errorf("nodemgr: 分发请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var parsed struct {
		Receipt *dispatchReceipt `json:"receipt"`
		Error   *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("nodemgr: 解析分发响应失败: %w", err)
	}
	if resp.StatusCode == http.StatusOK && parsed.Receipt != nil {
		receivedAt, err := time.Parse(time.RFC3339, parsed.Receipt.ReceivedAt)
		if err != nil {
			return nil, fmt.Errorf("nodemgr: 分发回执时间非法: %w", err)
		}
		return &jobs.SendReceipt{
			ConnectionGeneration: parsed.Receipt.ConnectionGeneration,
			ReceivedAt:           receivedAt,
			Payload:              parsed.Receipt.Payload,
		}, nil
	}
	code := ""
	if parsed.Error != nil {
		code = parsed.Error.Code
	}
	switch code {
	case "not_submitted":
		// 复查 M13：解码端点携带的具体原因并包装进 ErrNotSubmitted 链
		//（Worker 取消原因落 jobs.error，运维可定位前置缺失来源）。
		msg := ""
		if parsed.Error != nil {
			msg = parsed.Error.Message
		}
		if msg == "" {
			return nil, jobs.ErrNotSubmitted
		}
		return nil, fmt.Errorf("%w: %s", jobs.ErrNotSubmitted, msg)
	case "pre_dispatch":
		return nil, jobs.ErrNotSubmitted
	case "invalid_state", "deferred":
		return nil, jobs.ErrDispatchDeferred
	default:
		return nil, fmt.Errorf("nodemgr: 分发结果不明（HTTP %d, code=%s）", resp.StatusCode, code)
	}
}
