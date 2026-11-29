package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	incus "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// Incus 客户端封装（设计 §4.1：Executor 经宿主机 Incus 管理 Unix Socket
// 执行操作、获取实际状态）。官方 Go Client github.com/lxc/incus/v7 v7.0.2，
// API 以官方源码核对（docs/specs/F11-executor-base.md §1.1）。
//
// 连接：incus.ConnectIncusUnixWithContext（Unix socket，种子 GET /1.0 受
// requestTimeout 约束；复查 M1）。官方 unixDial 忽略 ctx 无超时
// （client/util.go:167-174），经注入的 http.Client 在连接后替换同一
// transport 的 DialContext 为带超时拨号（util.go:196 覆写注入客户端的
// Transport，故连接后修改；REST 与事件流 websocket 共用该 DialContext，
// client/incus.go:487）。SkipGetEvents=true 使操作等待走 GetOperationWait
// （HTTP）路径；库存事件流经 Events() 显式建立。REST 调用经 WithContext
// 注入超时/取消（官方 rawQuery 以 r.ctx 发起请求）；官方 files 端点例外
// （GetInstanceFile/CreateInstanceFile 以 http.NewRequest 无 ctx 发起，
// client/incus_instances.go:1532/1624，DoHTTP 不注入 r.ctx），故 ReadFile/
// WriteFile 由封装层自建带 ctx 请求（复查 M2），超时/取消实际生效。

// contextCarrier 为官方客户端的 WithContext 能力（*ProtocolIncus 公开
// 方法，未列入 InstanceServer 接口；client/incus.go:544）。每次调用经
// 其注入 ctx（rawQuery 以 r.ctx 发起请求）。
type contextCarrier interface {
	WithContext(ctx context.Context) incus.InstanceServer
}

// IncusClient 为 Incus 官方客户端的超时/操作封装。REST/事件路径并发安全
// （每次调用返回独立 ctx 副本；事件副本隔离 getEvents/skipEvents 竞争）。
// 注意：官方 GetOperationWait 会无锁改写共享 transport 的
// ResponseHeaderTimeout 且永不恢复（client/incus_operations.go:93-98，
// WithContext/UseProject 均复制 http 指针共享同一 transport，复查 M2），
// 故操作等待与 Exec 提交均使用独立连接，主 transport 不被改写。
type IncusClient struct {
	server           incus.InstanceServer
	events           incus.InstanceServer // 事件流专用副本（见 ConnectIncus 注释）
	socketPath       string               // 独立等待/exec 连接用
	restTransport    *http.Transport      // 主 REST transport（注入客户端持有，测试断言用）
	requestTimeout   time.Duration
	operationTimeout time.Duration
}

// withContext 返回携带调用 ctx 的客户端副本。
func withContext(s incus.InstanceServer, ctx context.Context) incus.InstanceServer {
	return s.(contextCarrier).WithContext(ctx)
}

// ConnectIncus 连接宿主机 Incus 管理 Unix Socket。requestTimeout 为单次
// REST 调用缺省超时，operationTimeout 为操作等待缺省超时（调用方 ctx
// 自带 deadline 时优先）。
func ConnectIncus(socketPath string, requestTimeout, operationTimeout time.Duration) (*IncusClient, error) {
	if requestTimeout <= 0 {
		requestTimeout = 30 * time.Second
	}
	if operationTimeout <= 0 {
		operationTimeout = 5 * time.Minute
	}
	// 种子请求受 requestTimeout 约束（复查 M1：ConnectIncusUnix 以
	// background ctx 发种子 GetServer，半死守护进程可阻塞至响应头超时
	// 3600s）。根 ctx 仅作用于种子；后续调用均经 WithContext 覆盖。
	seedCtx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	httpClient := &http.Client{}
	srv, err := connectUnixRaw(seedCtx, socketPath, requestTimeout, httpClient)
	if err != nil {
		return nil, fmt.Errorf("executor: 连接 Incus Unix Socket: %w", err)
	}
	if _, ok := srv.(contextCarrier); !ok {
		srv.Disconnect()
		return nil, fmt.Errorf("executor: Incus 客户端不支持 WithContext（版本不符）")
	}
	tr, ok := httpClient.Transport.(*http.Transport)
	if !ok {
		srv.Disconnect()
		return nil, fmt.Errorf("executor: Incus 客户端 transport 类型不符（版本不符）")
	}
	// 事件流使用独立客户端副本：官方 getEvents 会写 skipEvents 字段而
	// WithContext 读该字段（v7.0.2 未加锁），同一实例上并发调用存在数据
	// 竞争；副本隔离后事件循环独占其副本，REST 调用只用根实例。
	return &IncusClient{
		server:           srv,
		events:           srv.UseProject(api.ProjectDefaultName),
		socketPath:       socketPath,
		restTransport:    tr,
		requestTimeout:   requestTimeout,
		operationTimeout: operationTimeout,
	}, nil
}

// connectUnixRaw 建立 Unix socket 连接并注入带超时拨号。官方
// unixHTTPClient 以 args.HTTPClient 为载体但覆写其 Transport
// （client/util.go:190-196），且默认 unixDial 忽略 ctx（util.go:167-174）：
// 连接成功后经注入客户端持有的同一 transport 替换 DialContext，使 REST
// 拨号与事件流 websocket 拨号（client/incus.go:485-491 取同一
// DialContext，gorilla HandshakeTimeout ctx 得以生效）均受超时约束。
// skipGetServer=true 时连接不发种子请求（无 I/O，等待/exec 独立连接用）。
func connectUnixRaw(ctx context.Context, socketPath string, dialTimeout time.Duration, httpClient *http.Client) (incus.InstanceServer, error) {
	srv, err := incus.ConnectIncusUnixWithContext(ctx, socketPath, &incus.ConnectionArgs{
		UserAgent:     "fornax-executor",
		SkipGetEvents: true,
		HTTPClient:    httpClient,
	})
	if err != nil {
		return nil, err
	}
	if tr, ok := httpClient.Transport.(*http.Transport); ok {
		tr.DialContext = unixDialContext(socketPath, dialTimeout)
	}
	return srv, nil
}

// unixDialContext 为受 ctx 与超时约束的 Unix socket 拨号（net.Dialer 对
// unix 网络以非阻塞 connect + 轮询实现 deadline，区别于官方 net.DialUnix
// 无超时阻塞）。
func unixDialContext(socketPath string, timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		raddr, err := net.ResolveUnixAddr("unix", socketPath)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "unix", raddr.String())
	}
}

// Close 释放连接与后台协程。
func (c *IncusClient) Close() { c.server.Disconnect() }

// callCtx 返回注入缺省超时的调用 ctx 与取消函数。
func (c *IncusClient) callCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, c.requestTimeout)
}

// ServerInfo 读取服务端信息（健康探测/版本）。
func (c *IncusClient) ServerInfo(ctx context.Context) (*api.Server, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	srv, _, err := withContext(c.server, ctx).GetServer()
	if err != nil {
		return nil, fmt.Errorf("executor: 读取 Incus 服务端信息: %w", err)
	}
	return srv, nil
}

// GetProject 读取 Project；不存在返回 api.StatusError(404)（IsNotFound 判定）。
func (c *IncusClient) GetProject(ctx context.Context, name string) (*api.Project, string, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	p, etag, err := withContext(c.server, ctx).GetProject(name)
	if err != nil {
		return nil, "", err
	}
	return p, etag, nil
}

// CreateProject 创建 Project（同步响应）。
func (c *IncusClient) CreateProject(ctx context.Context, post api.ProjectsPost) error {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server, ctx).CreateProject(post)
}

// UpdateProject 更新 Project（携带 ETag）。
func (c *IncusClient) UpdateProject(ctx context.Context, name string, put api.ProjectPut, etag string) error {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server, ctx).UpdateProject(name, put, etag)
}

// Instances 完整读取全部 Project 实例（recursion=1，含配置与设备）。
func (c *IncusClient) Instances(ctx context.Context) ([]api.Instance, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server, ctx).GetInstancesAllProjects(api.InstanceTypeAny)
}

// Instance 读取指定 Project 的单个实例（实际配置，归属/类型核验用）。
func (c *IncusClient) Instance(ctx context.Context, project, name string) (*api.Instance, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	inst, _, err := withContext(c.server.UseProject(project), ctx).GetInstance(name)
	if err != nil {
		return nil, err
	}
	return inst, nil
}

// InstanceState 读取实例实际状态（网络/磁盘/内存）。
func (c *IncusClient) InstanceState(ctx context.Context, project, name string) (*api.InstanceState, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	st, _, err := withContext(c.server.UseProject(project), ctx).GetInstanceState(name)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// Pools 读取存储池摘要。
func (c *IncusClient) Pools(ctx context.Context) ([]api.StoragePool, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server, ctx).GetStoragePools()
}

// Volumes 完整读取指定池全部 Project 的卷（含配置）。
func (c *IncusClient) Volumes(ctx context.Context, pool string) ([]api.StorageVolume, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server, ctx).GetStoragePoolVolumesAllProjects(pool)
}

// Networks 读取受管网络摘要。
func (c *IncusClient) Networks(ctx context.Context) ([]api.Network, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server, ctx).GetNetworks()
}

// --- F12 实例生命周期执行面（API 核对见 docs/specs/F12-instance-lifecycle.md §2）---

// CreateInstance 创建实例（POST /1.0/instances，async 操作；project 经
// UseProject 查询参数）。返回操作供调用方记录 operation_id 并等待终态。
func (c *IncusClient) CreateInstance(ctx context.Context, project string, post api.InstancesPost) (incus.Operation, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).CreateInstance(post)
}

// UpdateInstance 更新实例配置/设备（PUT，async；读-改-写全量提交，
// 持锁串行，etag 传空不做并发校验）。
func (c *IncusClient) UpdateInstance(ctx context.Context, project, name string, put api.InstancePut) (incus.Operation, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).UpdateInstance(name, put, "")
}

// DeleteInstance 删除实例及根盘（DELETE，async；disk 设备引用的独立
// custom 卷不随删——非依赖挂载，设计 §6.3）。
func (c *IncusClient) DeleteInstance(ctx context.Context, project, name string) (incus.Operation, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).DeleteInstance(name)
}

// RebuildInstance 以指定镜像原生重建根盘（POST .../rebuild，async；
// 要求 instances_rebuild 扩展；实例须停机，配置/设备保留）。
func (c *IncusClient) RebuildInstance(ctx context.Context, project, name string, post api.InstanceRebuildPost) (incus.Operation, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).RebuildInstance(name, post)
}

// UpdateInstanceState 启停/重启（PUT .../state，async）。
func (c *IncusClient) UpdateInstanceState(ctx context.Context, project, name string, put api.InstanceStatePut) (incus.Operation, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).UpdateInstanceState(name, put, "")
}

// ExecResult 为受控 exec 的结果（退出码 + 标准输出/错误）。
type ExecResult struct {
	ReturnCode int
	Stdout     string
	Stderr     string
}

// Exec 在实例内以 root 执行固定命令（官方非交互 websocket 执行路径，
// 与官方 CLI cmd/incus/exec.go 同口径：WaitForWS=true + Interactive=
// false，输出经 websocket 镜像至缓冲）。ctx 缺省注入 operationTimeout
// （安装包等长操作）；命令白名单核验由调用方 execFixed 承担。
//
// 不使用 RecordOutput+Stdout/Stderr 缓冲的 exec-output 日志取回路径：
// 上游 client v7.0.2 在该路径对同一日志文件双重 DELETE（client/
// incus_instances.go:1269/1279，stderr 分支 :1289 亦误删文件"1"），真实
// 服务端第二次删除 ENOENT → 404（cmd/incusd/instance_logs.go:700-703、
// internal/server/response/smart.go:13-14），每次受控 exec 必然失败
// （复查 B1）。websocket 路径不产生 exec-output 日志文件，亦无宿主残留。
//
// 操作等待仅一次（复查 M1）：官方操作终态 5s 后从内存映射与数据库清除
// （internal/server/operations/operations.go:272），ExecInstance 内部等待
// 后再二次等待同一操作会命中清除窗口 → 404 → 成功 exec 被误判明确失败。
// 本路径 ExecInstance 不内部等待（RecordOutput=false），封装经独立连接
// 等待一次，退出码取自等待返回的操作 metadata.return（非 op.Get() 本地
// 副本——skipListener 路径不更新本地副本）。
func (c *IncusClient) Exec(ctx context.Context, project, name string, command []string) (*ExecResult, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.operationTimeout)
		defer cancel()
	}
	var stdout, stderr bytes.Buffer
	dataDone := make(chan bool)
	// Exec 提交使用独立连接：websocket 拨号与镜像协程独占该连接，
	// Disconnect 在输出取回完成后释放（不影响主 REST/事件连接）。
	execSrv, err := connectUnixRaw(ctx, c.socketPath, c.requestTimeout, &http.Client{})
	if err != nil {
		return nil, fmt.Errorf("executor: 建立 exec 连接: %w", err)
	}
	defer execSrv.Disconnect()
	op, err := withContext(execSrv.UseProject(project), ctx).ExecInstance(name, api.InstanceExecPost{
		Command:     command,
		WaitForWS:   true,
		Interactive: false,
	}, &incus.InstanceExecArgs{
		Stdin:    bytes.NewReader(nil), // 无标准输入（立即 EOF）
		Stdout:   &stdout,
		Stderr:   &stderr,
		DataDone: dataDone,
	})
	if err != nil {
		return nil, err
	}
	opAPI, err := c.waitOperationAPI(ctx, op.Get().ID)
	if err != nil {
		return nil, err
	}
	// 等待输出镜像完成（官方 CLI 同序：操作终态后 <-DataDone 冲刷 I/O）。
	select {
	case <-dataDone:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	res := &ExecResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if v, ok := opAPI.Metadata["return"].(float64); ok {
		res.ReturnCode = int(v)
	}
	return res, nil
}

// filesURL 构造 files 端点 URL（官方 client 同口径：base http://unix.socket
// （client/connection.go:181），路径 /1.0/instances/<name>/files，path 与
// project 查询参数；project 经查询参数显式携带——RawQuery/自建请求不走
// UseProject 的 setQueryAttributes）。
func filesURL(project, name, path string) string {
	q := url.Values{"path": {path}, "project": {project}}
	return "http://unix.socket/1.0/instances/" + url.PathEscape(name) + "/files?" + q.Encode()
}

// maxFileSymlinkHops 为 ReadFile 符号链接跟随跳数上限（防链接环导致
// 无限重读；超限按明确条件错误处置）。
const maxFileSymlinkHops = 8

// ReadFile 经可信本地路径读取实例内文件（incus files，原始字节响应；
// 不经网络/容器内账户，设计 §9.1 Host 公钥读取）。
//
// 符号链接跟随：官方 files GET 对符号链接返回 X-Incus-type: symlink，
// body 为经 RealPath 解析后的**绝对目标路径字符串**而非文件内容
// （cmd/incusd/instance_file.go fileSFTPGet symlink 分支）。现代
// Debian/Ubuntu 的 /etc/os-release 即符号链接（→ /usr/lib/os-release），
// 不跟随会把目标路径字符串误当文件内容（发行版识别失败）。封装层以
// 目标路径为新路径循环重读，跳数上限防环；目录/空目标/未知类型均按
// ErrCondition 明确条件错误处置，不把非文件内容当文件返回。
//
// 封装层自建带 ctx 请求经官方 DoHTTP 发送（复查 M2）：官方
// GetInstanceFile 以 http.NewRequest（无 ctx）发起（client/
// incus_instances.go:1532），DoHTTP 不注入 r.ctx，WithContext 注入的
// 超时/取消对该端点失效；自建请求以 NewRequestWithContext 携带调用 ctx，
// 超时/取消实际生效（同一 ctx 约束整条跟随链）。错误口径与官方
// incusParseResponse 一致（非 200 → api.Response 错误 → api.StatusError，
// IsNotFound 判定保持）；传输错误原样透传，uncertainErr 经 errors.As
// 识别为结果不明（复查 M11 错误链口径）。
func (c *IncusClient) ReadFile(ctx context.Context, project, name, path string) ([]byte, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	for hops := 0; ; hops++ {
		if hops > maxFileSymlinkHops {
			return nil, fmt.Errorf("%w: 实例内文件符号链接跳数超限（疑似链接环）: %s", ErrCondition, path)
		}
		body, fileType, err := c.readFileOnce(ctx, project, name, path)
		if err != nil {
			return nil, err
		}
		switch fileType {
		case "", "file":
			return body, nil
		case "symlink":
			// body 即绝对目标路径（官方已经 RealPath 解析），以其为
			// 新路径重读；空目标按明确条件错误处置。
			target := strings.TrimSpace(string(body))
			if target == "" {
				return nil, fmt.Errorf("%w: 实例内符号链接目标为空: %s", ErrCondition, path)
			}
			path = target
		case "directory":
			// directory 类型响应为 entries 列表（非文件字节，官方同路径
			// 返回 api.Response JSON）；按错误处置，避免把目录 JSON 当
			// 文件内容。
			return nil, fmt.Errorf("%w: 实例内路径为目录（非文件）: %s", ErrCondition, path)
		default:
			// 未知类型保守拒绝（官方仅 file/symlink/directory 三态）。
			return nil, fmt.Errorf("%w: 实例内文件类型未知: %s（%s）", ErrCondition, path, fileType)
		}
	}
}

// readFileOnce 单次 files GET：返回响应 body 与 X-Incus-type 头
// （file/symlink/directory；symlink 的 body 为绝对目标路径字符串）。
func (c *IncusClient) readFileOnce(ctx context.Context, project, name, path string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, filesURL(project, name, path), nil)
	if err != nil {
		return nil, "", fmt.Errorf("executor: 构建文件读取请求: %w", err)
	}
	resp, err := c.server.DoHTTP(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var ar api.Response
		if json.NewDecoder(resp.Body).Decode(&ar) == nil && ar.Type == api.ErrorResponse {
			return nil, "", api.StatusErrorf(resp.StatusCode, "%v", ar.Error)
		}
		return nil, "", fmt.Errorf("executor: 读取实例文件: HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	return body, resp.Header.Get("X-Incus-type"), nil
}

// WriteFile 经可信本地路径覆盖写实例内文件（incus files，X-Incus-uid/
// gid/mode 头指定属主与权限；WriteMode=overwrite）。
//
// 经官方 RawQueryWithHeaders 提交（复查 M2）：rawQuery 以 r.ctx 发起
// 请求（client/incus.go:288/307/322），WithContext 注入的超时/取消实际
// 生效；io.Reader 载荷按原始字节发送（application/octet-stream），响应
// 经官方 incusParseResponse 解析（错误 → api.StatusError）。头口径与
// 官方 CreateInstanceFile 一致（X-Incus-uid/gid/mode/type/write）。
func (c *IncusClient) WriteFile(ctx context.Context, project, name, path string, content []byte, uid, gid int64, mode int) error {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	headers := http.Header{}
	headers.Set("X-Incus-uid", fmt.Sprintf("%d", uid))
	headers.Set("X-Incus-gid", fmt.Sprintf("%d", gid))
	headers.Set("X-Incus-mode", fmt.Sprintf("%04o", mode))
	headers.Set("X-Incus-type", "file")
	headers.Set("X-Incus-write", "overwrite")
	reqPath := "/1.0/instances/" + url.PathEscape(name) + "/files?" +
		url.Values{"path": {path}, "project": {project}}.Encode()
	_, _, err := withContext(c.server, ctx).RawQueryWithHeaders(http.MethodPost, reqPath, bytes.NewReader(content), "", headers)
	return err
}

// Image 读取 default project 缓存镜像（用户 Project features.images=
// false，镜像缓存在 default，F11 §2）；404 → 镜像不可用（IsNotFound）。
func (c *IncusClient) Image(ctx context.Context, fingerprint string) (*api.Image, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	img, _, err := withContext(c.server, ctx).GetImage(fingerprint)
	if err != nil {
		return nil, err
	}
	return img, nil
}

// Volume 读取指定 Project 的独立 custom 卷（存在性/内容类型/引用核验）。
func (c *IncusClient) Volume(ctx context.Context, pool, project, name string) (*api.StorageVolume, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	vol, _, err := withContext(c.server.UseProject(project), ctx).GetStoragePoolVolume(pool, "custom", name)
	if err != nil {
		return nil, err
	}
	return vol, nil
}

// --- F13 存储与资源执行面（API 核对见 docs/specs/F13-storage-resources.md §2）---

// Pool 读取单个存储池（GET /1.0/storage-pools/<pool>；存在性核验用）。
func (c *IncusClient) Pool(ctx context.Context, name string) (*api.StoragePool, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	p, _, err := withContext(c.server, ctx).GetStoragePool(name)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PoolResources 读取存储池容量/使用（GET /1.0/storage-pools/<pool>/resources，
// 要求 resources 扩展；api.ResourcesStoragePool.Space.Total/Used）。
func (c *IncusClient) PoolResources(ctx context.Context, pool string) (*api.ResourcesStoragePool, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	res, err := withContext(c.server, ctx).GetStoragePoolResources(pool)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ServerResources 读取宿主机资源（GET /1.0/resources，要求 resources 扩展；
// GPU 稳定标识/当前 PCI 映射/驱动经 GPU.Cards 解析）。
func (c *IncusClient) ServerResources(ctx context.Context) (*api.Resources, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	res, err := withContext(c.server, ctx).GetServerResources()
	if err != nil {
		return nil, err
	}
	return res, nil
}

// CreateVolume 创建独立 custom 卷（POST /1.0/storage-pools/<pool>/volumes/custom，
// **同步**响应，官方 client r.query；project 经 UseProject 查询参数）。
func (c *IncusClient) CreateVolume(ctx context.Context, pool, project string, post api.StorageVolumesPost) error {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).CreateStoragePoolVolume(pool, post)
}

// UpdateVolume 更新卷配置（PUT .../volumes/custom/<name>，**同步**响应；
// 读-改-写全量提交，持锁串行，etag 传空不做并发校验）。
func (c *IncusClient) UpdateVolume(ctx context.Context, pool, project, name string, put api.StorageVolumePut) error {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).UpdateStoragePoolVolume(pool, "custom", name, put, "")
}

// DeleteVolume 删除独立 custom 卷（DELETE .../volumes/custom/<name>，**同步**
// 响应；仅未被引用的卷可删，引用核验由调用方承担）。
func (c *IncusClient) DeleteVolume(ctx context.Context, pool, project, name string) error {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	return withContext(c.server.UseProject(project), ctx).DeleteStoragePoolVolume(pool, "custom", name)
}

// Operation 查询 Incus 操作结果（重启恢复核验用）。
func (c *IncusClient) Operation(ctx context.Context, uuid string) (*api.Operation, error) {
	ctx, cancel := c.callCtx(ctx)
	defer cancel()
	op, _, err := withContext(c.server, ctx).GetOperation(uuid)
	if err != nil {
		return nil, err
	}
	return op, nil
}

// WaitOperation 等待操作到达终态（缺省 operationTimeout；终态 Err 非空
// 返回错误）。经**独立连接**走 GetOperationWait（HTTP，SkipGetEvents
// 路径）：官方 GetOperationWait 无锁置零共享 transport 的
// ResponseHeaderTimeout 且永不恢复（client/incus_operations.go:93-98），
// 与并发 REST/事件读取构成数据竞争并永久关闭响应头超时安全网（复查 M2）；
// 每次等待使用独立连接（SkipGetServer，连接无 I/O），其 transport 不被
// 其他路径共享，并发等待互不干扰。未达终态（等待超时）返回非状态错误
// （调用方按结果不明处置）。
func (c *IncusClient) WaitOperation(ctx context.Context, op incus.Operation) error {
	_, err := c.waitOperationAPI(ctx, op.Get().ID)
	return err
}

// waitOperationAPI 等待操作终态并返回等待响应携带的 api.Operation（终态
// metadata 权威来源；skipListener 路径 op.Get() 本地副本不随等待更新）。
func (c *IncusClient) waitOperationAPI(ctx context.Context, id string) (*api.Operation, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.operationTimeout)
		defer cancel()
	}
	timeout := -1
	if deadline, ok := ctx.Deadline(); ok {
		timeout = int(time.Until(deadline).Seconds())
	}
	waitSrv, err := connectUnixRaw(ctx, c.socketPath, c.requestTimeout, &http.Client{})
	if err != nil {
		return nil, fmt.Errorf("executor: 建立操作等待连接: %w", err)
	}
	defer waitSrv.Disconnect()
	opAPI, _, err := withContext(waitSrv, ctx).GetOperationWait(id, timeout)
	if err != nil {
		return nil, err
	}
	if opAPI.Err != "" {
		return nil, errors.New(opAPI.Err)
	}
	if !opAPI.StatusCode.IsFinal() {
		return nil, fmt.Errorf("%w: %s（status_code=%d）", ErrOperationPending, opAPI.ID, opAPI.StatusCode)
	}
	return opAPI, nil
}

// Events 建立全 Project 生命周期/操作事件流（websocket）。官方客户端
// 不自动重连：listener 结束后通道关闭，重连由调用方负责（inventory 事件
// 循环落实断线即对账）。
func (c *IncusClient) Events() (*incus.EventListener, error) {
	return c.events.GetEventsAllProjectsByType([]string{"lifecycle", "operation"})
}

// IsNotFound 判定 Incus REST 404（api.StatusError 携带 HTTP 状态码）。
func IsNotFound(err error) bool { return api.StatusErrorCheck(err, http.StatusNotFound) }
