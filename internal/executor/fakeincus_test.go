package executor

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/lxc/incus/v7/shared/api"
)

// fakeIncus 为 Unix socket 上的 fake Incus REST 服务（httptest），按官方
// REST 规范实现本功能所用端点子集（URL/响应结构经 v7.0.2 官方源码核对，
// docs/specs/F11-executor-base.md §1.1、F12-instance-lifecycle.md §2）。
// 不依赖真实 Incus。F12 扩展：instances CRUD/state/rebuild/exec/files/
// exec-output/images/单卷。
type fakeIncus struct {
	mu            sync.Mutex
	projects      map[string]*api.Project
	instances     []api.Instance
	states        map[string]*api.InstanceState // key: project/name
	pools         []api.StoragePool
	poolResources map[string]*api.ResourcesStoragePool // key: pool
	volumes       map[string][]api.StorageVolume       // key: pool
	resources     *api.Resources                       // 宿主机资源（GPU）
	networks      []api.Network
	operations    map[string]*api.Operation
	images        map[string]*api.Image // default project 缓存镜像

	volumeCreateErr string // 非空 → 卷创建拒绝
	volumeUpdateErr string // 非空 → 卷更新拒绝
	volumeDeleteErr string // 非空 → 卷删除拒绝
	rejectShrink    bool   // true → 卷缩容（新容量<旧容量）拒绝（ZFS quota 语义）
	stateReadErr    bool   // true → 实例 state 读取 500（F18-fix 监控降级测试）

	// F13-fix 验证钩子：ZFS 缩容拒绝后实际 quota=none 残留模拟（上游
	// clear-then-set 无回滚，DB config 保持旧值）；卷读写传输错误注入
	//（结果不明路径）。写操作断连为一次性（触发后自动清除）。
	volumeQuotaNone    map[string]bool // key: pool/project/name → 实际 quota 已清为 none
	volumeGetResetN    int             // >0：第 N 次 GET 单卷断连（倒计时，传输错误注入）
	volumeOpReset      string          // "create"/"update"/"delete"：对应写操作断连（一次性）
	volumeOpResetAfter bool            // true：先执行写入再断连（已应用但结果不明）

	// F11-fix 验证钩子（仅测试注入，模拟竞争窗口/瞬时故障/事件 flapping）。
	instanceGetHook       func(project, name string) // GET 单实例时调用（锁外）
	createProjectConflict bool                       // true → POST projects 先按请求创建再回 409（模拟并发创建竞态）
	operationGetErrID     string                     // 非空 → 该操作 GET 回 500（瞬时故障）
	eventFlap             bool                       // true → 事件连接升级后立即关闭（flapping）
	eventDialCount        int                        // 事件端点连接次数

	files       map[string]map[string]fakeFile // key: project/name → path
	outputFiles map[string][]byte              // exec-output 日志 key: project/name/file
	execCalls   []execCall
	execFn      func(project, name string, cmd []string) (int, string, string) // nil → 缺省

	// F12-fix 验证钩子：WaitForWS exec 会话（官方 execWs 语义）、操作等待
	// 计数（M1 单次等待断言）、终态操作清除（官方 5s 清除语义模拟）、
	// files 端点停滞（M2 ctx 超时/取消验证）。
	execSessions       map[string]*fakeExecSession
	operationWaitCalls map[string]int
	clearOpsAfter      time.Duration
	filesStall         chan struct{}
	filesResetPath     string // 非空 → 该路径 GET files 直接断连（传输错误注入）
	instancePutReset   bool   // true → PUT 实例配置直接断连（M5 登记传输错误注入）

	createErr  string        // 非空 → 创建操作 Failure
	stateErr   string        // 非空 → state 操作 Failure
	rebuildErr string        // 非空 → rebuild 操作 Failure
	deleteErr  string        // 非空 → 删除操作 Failure
	blockWait  chan struct{} // 非 nil → 操作保持 Running，wait 阻塞（结果不明测试）
	seedSSH    bool          // 创建时播种 sshd/Host Key/os-release（缺省 true）

	rebuildCalls int

	lastDeleteOpID string // 最近一次实例删除操作 ID（M9 清理记录断言用）

	eventConns []*websocket.Conn

	instanceListCalls int // GET /1.0/instances 次数（对账断言用）

	srv        *httptest.Server
	socketPath string
}

// fakeFile 为实例内文件（incus files 端点，X-Incus-* 头元数据）。
// fileType 缺省 ""/"file" 为普通文件（content 即文件字节）；"symlink"
// 时 content 为绝对目标路径字符串（官方 fileSFTPGet symlink 分支：
// body 为 RealPath 解析后的目标路径，非文件内容）；"directory" 响应
// entries 列表 JSON（官方 SyncResponseHeaders）。
type fakeFile struct {
	content  []byte
	uid      int64
	gid      int64
	mode     int
	fileType string
}

// execCall 记录一次 exec 提交（白名单断言用）。
type execCall struct {
	Project string
	Name    string
	Command []string
}

func newFakeIncus(t *testing.T) *fakeIncus {
	t.Helper()
	f := &fakeIncus{
		projects:           map[string]*api.Project{},
		states:             map[string]*api.InstanceState{},
		poolResources:      map[string]*api.ResourcesStoragePool{},
		volumes:            map[string][]api.StorageVolume{},
		volumeQuotaNone:    map[string]bool{},
		operations:         map[string]*api.Operation{},
		images:             map[string]*api.Image{},
		files:              map[string]map[string]fakeFile{},
		outputFiles:        map[string][]byte{},
		execSessions:       map[string]*fakeExecSession{},
		operationWaitCalls: map[string]int{},
		seedSSH:            true,
	}
	f.projects["default"] = &api.Project{
		ProjectPut: api.ProjectPut{Config: map[string]string{}},
		Name:       "default",
	}
	f.socketPath = filepath.Join(t.TempDir(), "incus.sock")
	lis, err := net.Listen("unix", f.socketPath)
	if err != nil {
		t.Fatalf("监听 fake unix socket: %v", err)
	}
	mux := http.NewServeMux()
	f.routes(mux)
	f.srv = httptest.NewUnstartedServer(mux)
	f.srv.Listener = lis
	f.srv.Start()
	t.Cleanup(func() {
		f.closeEventConns()
		f.srv.Close()
	})
	return f
}

func (f *fakeIncus) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /1.0", func(w http.ResponseWriter, _ *http.Request) {
		writeSync(w, api.Server{
			APIVersion:    "1.0",
			APIStatus:     "stable",
			APIExtensions: []string{"projects", "storage", "storage_volumes_all_projects", "instance_all_projects", "network", "event_lifecycle", "operations", "instances_rebuild", "container_exec_recording", "resources", "resources_gpu", "resources_v2"},
			Auth:          "trusted",
			Public:        false,
			Environment: api.ServerEnvironment{
				ServerVersion: "7.0.2",
				ServerName:    "fake-node",
				Architectures: []string{"x86_64", "i686"},
			},
		})
	})
	mux.HandleFunc("GET /1.0/projects", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		out := make([]api.Project, 0, len(f.projects))
		for _, p := range f.projects {
			out = append(out, *p)
		}
		writeSync(w, out)
	})
	mux.HandleFunc("POST /1.0/projects", func(w http.ResponseWriter, r *http.Request) {
		var post api.ProjectsPost
		if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if _, exists := f.projects[post.Name]; exists {
			writeError(w, http.StatusConflict, "project already exists")
			return
		}
		f.projects[post.Name] = &api.Project{ProjectPut: post.ProjectPut, Name: post.Name}
		if f.createProjectConflict {
			// 模拟并发创建竞态：对象已按请求落库，但本请求收到 409。
			writeError(w, http.StatusConflict, "project already exists")
			return
		}
		writeSync(w, nil)
	})
	mux.HandleFunc("GET /1.0/projects/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, ok := f.projects[r.PathValue("name")]
		if !ok {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		w.Header().Set("ETag", "fake-etag")
		writeSync(w, p)
	})
	mux.HandleFunc("PUT /1.0/projects/{name}", func(w http.ResponseWriter, r *http.Request) {
		var put api.ProjectPut
		if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		p, ok := f.projects[r.PathValue("name")]
		if !ok {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		p.ProjectPut = put
		writeSync(w, nil)
	})
	mux.HandleFunc("GET /1.0/instances", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.instanceListCalls++
		all := r.URL.Query().Get("all-projects") == "true"
		project := r.URL.Query().Get("project")
		out := []api.Instance{}
		for _, inst := range f.instances {
			if all || project == "" || inst.Project == project {
				out = append(out, inst)
			}
		}
		writeSync(w, out)
	})
	mux.HandleFunc("GET /1.0/instances/{name}", func(w http.ResponseWriter, r *http.Request) {
		project := queryProject(r)
		f.mu.Lock()
		hook := f.instanceGetHook
		f.mu.Unlock()
		if hook != nil {
			hook(project, r.PathValue("name"))
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, inst := range f.instances {
			if inst.Name == r.PathValue("name") && inst.Project == project {
				writeSync(w, inst)
				return
			}
		}
		writeError(w, http.StatusNotFound, "instance not found")
	})
	mux.HandleFunc("GET /1.0/instances/{name}/state", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.stateReadErr {
			writeError(w, http.StatusInternalServerError, "state read failed (fake)")
			return
		}
		project, name := queryProject(r), r.PathValue("name")
		inst := f.findInstance(project, name)
		if inst == nil {
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		st := api.InstanceState{Status: inst.Status, StatusCode: inst.StatusCode}
		if seeded := f.states[project+"/"+name]; seeded != nil {
			st.Network = seeded.Network
			st.Memory = seeded.Memory
			st.CPU = seeded.CPU
			st.Disk = seeded.Disk
		}
		if st.Disk == nil && inst.StatusCode == api.Running {
			st.Disk = map[string]api.InstanceStateDisk{}
			for devName, d := range inst.Devices {
				if d["type"] == "disk" {
					st.Disk[devName] = api.InstanceStateDisk{Usage: 1024}
				}
			}
		}
		writeSync(w, st)
	})
	mux.HandleFunc("GET /1.0/storage-pools", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeSync(w, f.pools)
	})
	mux.HandleFunc("GET /1.0/storage-pools/{pool}/volumes", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		all := r.URL.Query().Get("all-projects") == "true"
		project := r.URL.Query().Get("project")
		out := []api.StorageVolume{}
		for _, vol := range f.volumes[r.PathValue("pool")] {
			if all || project == "" || vol.Project == project {
				out = append(out, vol)
			}
		}
		writeSync(w, out)
	})
	mux.HandleFunc("GET /1.0/networks", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeSync(w, f.networks)
	})
	mux.HandleFunc("GET /1.0/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.operationGetErrID != "" && r.PathValue("id") == f.operationGetErrID {
			writeError(w, http.StatusInternalServerError, "operation read failed (fake)")
			return
		}
		op, ok := f.operations[r.PathValue("id")]
		if !ok {
			writeError(w, http.StatusNotFound, "operation not found")
			return
		}
		writeSync(w, op)
	})
	mux.HandleFunc("GET /1.0/operations/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		f.mu.Lock()
		f.operationWaitCalls[id]++
		_, ok := f.operations[id]
		block := f.blockWait
		f.mu.Unlock()
		if !ok {
			writeError(w, http.StatusNotFound, "operation not found")
			return
		}
		if block != nil {
			// 结果不明测试：操作保持未终态，wait 阻塞至请求取消/超时。
			timeout := time.After(30 * time.Second)
			if v := r.URL.Query().Get("timeout"); v != "" && v != "-1" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					timeout = time.After(time.Duration(n) * time.Second)
				}
			}
			select {
			case <-block:
			case <-r.Context().Done():
				return
			case <-timeout:
			}
			snap, found := f.opSnapshot(id)
			if !found {
				writeError(w, http.StatusNotFound, "operation not found")
				return
			}
			writeSync(w, &snap)
			return
		}
		// 官方 wait 语义：阻塞至操作终态或请求超时（超时返回当前状态）。
		// WaitForWS exec 操作异步完成，须轮询等待而非立即返回。
		waitTimeout := 30 * time.Second
		if v := r.URL.Query().Get("timeout"); v != "" && v != "-1" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				waitTimeout = time.Duration(n) * time.Second
			}
		}
		deadline := time.Now().Add(waitTimeout)
		snap, found := f.opSnapshot(id)
		if !found {
			writeError(w, http.StatusNotFound, "operation not found")
			return
		}
		for !snap.StatusCode.IsFinal() {
			if r.Context().Err() != nil {
				return
			}
			if !time.Now().Before(deadline) {
				break
			}
			time.Sleep(2 * time.Millisecond)
			snap, found = f.opSnapshot(id)
			if !found {
				writeError(w, http.StatusNotFound, "operation not found")
				return
			}
		}
		writeSync(w, &snap)
	})
	mux.HandleFunc("GET /1.0/operations/{id}/websocket", f.handleExecWebsocket)
	mux.HandleFunc("GET /1.0/events", f.handleEvents)
	f.lifecycleRoutes(mux)
	f.resourceRoutes(mux)
}

// resourceRoutes 为 F13 存储与资源端点（官方 REST 规范核对见 F13 规格 §2）：
// 单池/池容量/宿主机资源（GPU）读取，custom 卷 CRUD（同步响应）。
func (f *fakeIncus) resourceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /1.0/storage-pools/{pool}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, p := range f.pools {
			if p.Name == r.PathValue("pool") {
				writeSync(w, p)
				return
			}
		}
		writeError(w, http.StatusNotFound, "storage pool not found")
	})
	mux.HandleFunc("GET /1.0/storage-pools/{pool}/resources", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		res := f.poolResources[r.PathValue("pool")]
		if res == nil {
			res = &api.ResourcesStoragePool{}
		}
		writeSync(w, res)
	})
	mux.HandleFunc("GET /1.0/resources", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		res := f.resources
		if res == nil {
			res = &api.Resources{}
		}
		writeSync(w, res)
	})
	mux.HandleFunc("POST /1.0/storage-pools/{pool}/volumes/{type}", func(w http.ResponseWriter, r *http.Request) {
		var post api.StorageVolumesPost
		if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		pool, project := r.PathValue("pool"), queryProject(r)
		if f.findPool(pool) == nil {
			writeError(w, http.StatusNotFound, "storage pool not found")
			return
		}
		if f.findVolume(pool, project, post.Name) != nil {
			writeError(w, http.StatusConflict, "volume already exists")
			return
		}
		if f.volumeCreateErr != "" {
			writeError(w, http.StatusBadRequest, f.volumeCreateErr)
			return
		}
		if f.volumeOpReset == "create" && !f.volumeOpResetAfter {
			f.volumeOpReset = ""
			resetConn(w)
			return
		}
		f.volumes[pool] = append(f.volumes[pool], api.StorageVolume{
			StorageVolumePut: post.StorageVolumePut, Name: post.Name,
			Type: post.Type, ContentType: post.ContentType, Project: project,
		})
		if f.volumeOpReset == "create" && f.volumeOpResetAfter {
			f.volumeOpReset = ""
			resetConn(w)
			return
		}
		writeSync(w, nil)
	})
	mux.HandleFunc("PUT /1.0/storage-pools/{pool}/volumes/custom/{name}", func(w http.ResponseWriter, r *http.Request) {
		var put api.StorageVolumePut
		if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		pool, project, name := r.PathValue("pool"), queryProject(r), r.PathValue("name")
		vol := f.findVolume(pool, project, name)
		if vol == nil {
			writeError(w, http.StatusNotFound, "volume not found")
			return
		}
		if f.volumeOpReset == "update" && !f.volumeOpResetAfter {
			f.volumeOpReset = ""
			resetConn(w)
			return
		}
		if f.volumeUpdateErr != "" {
			writeError(w, http.StatusBadRequest, f.volumeUpdateErr)
			return
		}
		// ZFS quota 缩容语义模拟：新容量低于当前占用拒绝（后端实际结果）。
		if f.rejectShrink {
			oldSize, _ := strconv.ParseInt(vol.Config["size"], 10, 64)
			newSize, _ := strconv.ParseInt(put.Config["size"], 10, 64)
			if newSize > 0 && newSize < oldSize {
				// 上游 clear-then-set 无回滚（driver_zfs_volumes.go:2201-2225）：
				// 拒绝时实际 quota 已清为 none，DB config 保持旧值（平台不可见）。
				f.volumeQuotaNone[pool+"/"+project+"/"+name] = true
				writeError(w, http.StatusBadRequest, "quota cannot be set lower than current usage")
				return
			}
		}
		vol.StorageVolumePut = put
		delete(f.volumeQuotaNone, pool+"/"+project+"/"+name) // 写入成功 → quota 重新生效
		if f.volumeOpReset == "update" && f.volumeOpResetAfter {
			f.volumeOpReset = ""
			resetConn(w)
			return
		}
		writeSync(w, nil)
	})
	mux.HandleFunc("DELETE /1.0/storage-pools/{pool}/volumes/custom/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		pool, project, name := r.PathValue("pool"), queryProject(r), r.PathValue("name")
		if f.findVolume(pool, project, name) == nil {
			writeError(w, http.StatusNotFound, "volume not found")
			return
		}
		if f.volumeDeleteErr != "" {
			writeError(w, http.StatusBadRequest, f.volumeDeleteErr)
			return
		}
		if f.volumeOpReset == "delete" && !f.volumeOpResetAfter {
			f.volumeOpReset = ""
			resetConn(w)
			return
		}
		vols := f.volumes[pool]
		for i := range vols {
			if vols[i].Name == name && vols[i].Project == project {
				f.volumes[pool] = append(vols[:i], vols[i+1:]...)
				break
			}
		}
		if f.volumeOpReset == "delete" && f.volumeOpResetAfter {
			f.volumeOpReset = ""
			resetConn(w)
			return
		}
		writeSync(w, nil)
	})
}

// resetConn 断开请求连接（传输错误注入：客户端收 url.Error，结果不明）。
func resetConn(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}

// quotaNone 返回卷实际 quota 是否已被清为 none（ZFS 缩容拒绝残留模拟，
// DB config 仍显示旧 size；调用方持锁）。
func (f *fakeIncus) quotaNone(pool, project, name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.volumeQuotaNone[pool+"/"+project+"/"+name]
}

// findPool 按名查找存储池（调用方持锁）。
func (f *fakeIncus) findPool(name string) *api.StoragePool {
	for i := range f.pools {
		if f.pools[i].Name == name {
			return &f.pools[i]
		}
	}
	return nil
}

// findVolume 按 pool/project/name 查找卷（调用方持锁）。
func (f *fakeIncus) findVolume(pool, project, name string) *api.StorageVolume {
	for i := range f.volumes[pool] {
		if f.volumes[pool][i].Name == name && f.volumes[pool][i].Project == project {
			return &f.volumes[pool][i]
		}
	}
	return nil
}

// lifecycleRoutes 为 F12 实例生命周期端点（官方 REST 规范核对见 F12 规格 §2）。
func (f *fakeIncus) lifecycleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /1.0/instances", func(w http.ResponseWriter, r *http.Request) {
		var post api.InstancesPost
		if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		project := queryProject(r)
		if f.findInstance(project, post.Name) != nil {
			writeError(w, http.StatusConflict, "instance already exists")
			return
		}
		if f.createErr != "" {
			f.writeAsync(w, f.newOp(api.Failure, f.createErr, nil))
			return
		}
		typ := string(post.Type)
		if typ == "" {
			typ = "container"
		}
		inst := api.Instance{
			InstancePut: post.InstancePut, Name: post.Name, Project: project,
			Type: typ, Status: "Stopped", StatusCode: api.Stopped,
		}
		f.instances = append(f.instances, inst)
		if f.seedSSH {
			f.seedInstanceFiles(project, post.Name)
		}
		if f.blockWait != nil {
			f.writeAsync(w, f.newOp(api.Running, "", nil))
			return
		}
		f.writeAsync(w, f.newOp(api.Success, "", nil))
	})
	mux.HandleFunc("PUT /1.0/instances/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		reset := f.instancePutReset
		f.mu.Unlock()
		if reset {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		var put api.InstancePut
		if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		inst := f.findInstance(queryProject(r), r.PathValue("name"))
		if inst == nil {
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		inst.InstancePut = put
		f.writeAsync(w, f.newOp(api.Success, "", nil))
	})
	mux.HandleFunc("DELETE /1.0/instances/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		project, name := queryProject(r), r.PathValue("name")
		if f.findInstance(project, name) == nil {
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		if f.deleteErr != "" {
			f.writeAsync(w, f.newOp(api.Failure, f.deleteErr, nil))
			return
		}
		for i := range f.instances {
			if f.instances[i].Project == project && f.instances[i].Name == name {
				f.instances = append(f.instances[:i], f.instances[i+1:]...)
				break
			}
		}
		delete(f.states, project+"/"+name)
		delete(f.files, project+"/"+name)
		op := f.newOp(api.Success, "", nil)
		f.lastDeleteOpID = op.ID
		f.writeAsync(w, op)
	})
	mux.HandleFunc("PUT /1.0/instances/{name}/state", func(w http.ResponseWriter, r *http.Request) {
		var put api.InstanceStatePut
		if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		inst := f.findInstance(queryProject(r), r.PathValue("name"))
		if inst == nil {
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		if f.stateErr != "" {
			f.writeAsync(w, f.newOp(api.Failure, f.stateErr, nil))
			return
		}
		switch put.Action {
		case "start":
			if inst.StatusCode != api.Stopped {
				f.writeAsync(w, f.newOp(api.Failure, "instance is already running", nil))
				return
			}
			inst.Status, inst.StatusCode = "Running", api.Running
		case "stop":
			if inst.StatusCode != api.Running {
				f.writeAsync(w, f.newOp(api.Failure, "instance is not running", nil))
				return
			}
			inst.Status, inst.StatusCode = "Stopped", api.Stopped
		case "restart":
			if inst.StatusCode != api.Running {
				f.writeAsync(w, f.newOp(api.Failure, "instance is not running", nil))
				return
			}
		default:
			f.writeAsync(w, f.newOp(api.Failure, "unknown action", nil))
			return
		}
		if f.blockWait != nil {
			f.writeAsync(w, f.newOp(api.Running, "", nil))
			return
		}
		f.writeAsync(w, f.newOp(api.Success, "", nil))
	})
	mux.HandleFunc("POST /1.0/instances/{name}/rebuild", func(w http.ResponseWriter, r *http.Request) {
		var post api.InstanceRebuildPost
		if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		inst := f.findInstance(queryProject(r), r.PathValue("name"))
		if inst == nil {
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		if inst.StatusCode != api.Stopped {
			f.writeAsync(w, f.newOp(api.Failure, "instance must be stopped before rebuild", nil))
			return
		}
		if f.rebuildErr != "" {
			f.writeAsync(w, f.newOp(api.Failure, f.rebuildErr, nil))
			return
		}
		f.rebuildCalls++
		// rebuild 替换根盘内容，保留配置/设备/标识；保持停止。
		f.writeAsync(w, f.newOp(api.Success, "", map[string]any{"fingerprint": post.Source.Fingerprint}))
	})
	mux.HandleFunc("POST /1.0/instances/{name}/exec", func(w http.ResponseWriter, r *http.Request) {
		var post api.InstanceExecPost
		if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		project, name := queryProject(r), r.PathValue("name")
		if f.findInstance(project, name) == nil {
			f.mu.Unlock()
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		f.execCalls = append(f.execCalls, execCall{Project: project, Name: name, Command: post.Command})
		if post.WaitForWS {
			// 官方非交互 websocket 执行路径（execWs）：fds 秘密随操作
			// metadata 下发，必需连接（0/1/2）齐备后执行命令，输出经
			// websocket 镜像，终态 metadata 含 return（退出码）。
			id := uuid.NewString()
			sess := &fakeExecSession{
				project: project, name: name, command: post.Command,
				fds: map[string]string{
					"control": uuid.NewString(), "0": uuid.NewString(),
					"1": uuid.NewString(), "2": uuid.NewString(),
				},
				conns:     map[string]*websocket.Conn{},
				connected: make(chan struct{}),
			}
			f.execSessions[id] = sess
			op := f.newOp(api.Running, "", map[string]any{
				"fds": sess.fds, "command": post.Command, "interactive": post.Interactive,
			})
			op.ID = id
			op.Class = "websocket"
			f.writeAsync(w, op)
			f.mu.Unlock()
			go f.runExecSession(id, sess)
			return
		}
		fn := f.execFn
		f.mu.Unlock()
		if fn == nil {
			fn = f.defaultExec
		}
		// exec 行为函数自行管理锁（可模拟文件/账户状态）。
		rc, stdout, stderr := fn(project, name, post.Command)
		f.mu.Lock()
		defer f.mu.Unlock()
		id := uuid.NewString()
		out1, out2 := id+".stdout", id+".stderr"
		f.outputFiles[project+"/"+name+"/"+out1] = []byte(stdout)
		f.outputFiles[project+"/"+name+"/"+out2] = []byte(stderr)
		base := "/1.0/instances/" + name + "/logs/exec-output/"
		f.writeAsync(w, f.newOp(api.Success, "", map[string]any{
			"return": rc,
			"output": map[string]any{"1": base + out1, "2": base + out2},
		}))
	})
	mux.HandleFunc("GET /1.0/instances/{name}/logs/exec-output/{file}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		key := queryProject(r) + "/" + r.PathValue("name") + "/" + r.PathValue("file")
		content, ok := f.outputFiles[key]
		if !ok {
			writeError(w, http.StatusNotFound, "output file not found")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(content)
	})
	mux.HandleFunc("DELETE /1.0/instances/{name}/logs/exec-output/{file}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		key := queryProject(r) + "/" + r.PathValue("name") + "/" + r.PathValue("file")
		// 官方语义：文件不存在 → root.Remove ENOENT → SmartError 404
		// （cmd/incusd/instance_logs.go、internal/server/response/smart.go）。
		if _, ok := f.outputFiles[key]; !ok {
			writeError(w, http.StatusNotFound, "output file not found")
			return
		}
		delete(f.outputFiles, key)
		writeSync(w, nil)
	})
	mux.HandleFunc("GET /1.0/instances/{name}/files", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		stall := f.filesStall
		resetPath := f.filesResetPath
		f.mu.Unlock()
		if resetPath != "" && r.URL.Query().Get("path") == resetPath {
			// 传输错误注入： hijack 后直接断连（客户端收 url.Error）。
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		if stall != nil {
			select {
			case <-stall:
			case <-r.Context().Done():
				return
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		files := f.files[queryProject(r)+"/"+r.PathValue("name")]
		file, ok := files[r.URL.Query().Get("path")]
		if !ok {
			writeError(w, http.StatusNotFound, "file not found")
			return
		}
		fileType := file.fileType
		if fileType == "" {
			fileType = "file"
		}
		w.Header().Set("X-Incus-uid", strconv.FormatInt(file.uid, 10))
		w.Header().Set("X-Incus-gid", strconv.FormatInt(file.gid, 10))
		w.Header().Set("X-Incus-mode", fmt.Sprintf("%04o", file.mode))
		w.Header().Set("X-Incus-type", fileType)
		if fileType == "directory" {
			// 官方目录响应为 entries 列表 JSON（非文件字节）。
			writeSync(w, []string{"entry-a", "entry-b"})
			return
		}
		// file：原始字节；symlink：body 为绝对目标路径字符串。
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(file.content)
	})
	mux.HandleFunc("POST /1.0/instances/{name}/files", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		stall := f.filesStall
		f.mu.Unlock()
		if stall != nil {
			select {
			case <-stall:
			case <-r.Context().Done():
				return
			}
		}
		content, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		project, name := queryProject(r), r.PathValue("name")
		if f.findInstance(project, name) == nil {
			writeError(w, http.StatusNotFound, "instance not found")
			return
		}
		if f.files[project+"/"+name] == nil {
			f.files[project+"/"+name] = map[string]fakeFile{}
		}
		uid, _ := strconv.ParseInt(r.Header.Get("X-Incus-uid"), 10, 64)
		gid, _ := strconv.ParseInt(r.Header.Get("X-Incus-gid"), 10, 64)
		mode, _ := strconv.ParseInt(r.Header.Get("X-Incus-mode"), 8, 32)
		f.files[project+"/"+name][r.URL.Query().Get("path")] = fakeFile{content: content, uid: uid, gid: gid, mode: int(mode)}
		writeSync(w, nil)
	})
	mux.HandleFunc("GET /1.0/images/{fingerprint}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		img, ok := f.images[r.PathValue("fingerprint")]
		if !ok {
			writeError(w, http.StatusNotFound, "image not found")
			return
		}
		writeSync(w, img)
	})
	mux.HandleFunc("GET /1.0/storage-pools/{pool}/volumes/custom/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		reset := false
		if f.volumeGetResetN > 0 {
			f.volumeGetResetN--
			reset = f.volumeGetResetN == 0
		}
		f.mu.Unlock()
		if reset {
			resetConn(w)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		project := queryProject(r)
		for _, vol := range f.volumes[r.PathValue("pool")] {
			if vol.Name == r.PathValue("name") && vol.Project == project {
				writeSync(w, vol)
				return
			}
		}
		writeError(w, http.StatusNotFound, "volume not found")
	})
}

// findInstance 按 project/name 查找实例（调用方持锁）。
func (f *fakeIncus) findInstance(project, name string) *api.Instance {
	for i := range f.instances {
		if f.instances[i].Project == project && f.instances[i].Name == name {
			return &f.instances[i]
		}
	}
	return nil
}

// newOp 构造操作记录（调用方持锁）。
func (f *fakeIncus) newOp(status api.StatusCode, errMsg string, metadata map[string]any) *api.Operation {
	return &api.Operation{
		ID: uuid.NewString(), Class: "task", Status: status.String(), StatusCode: status,
		CreatedAt: time.Now(), UpdatedAt: time.Now(), Err: errMsg, Metadata: metadata,
	}
}

// writeAsync 登记操作并返回 async 响应（调用方持锁）。
func (f *fakeIncus) writeAsync(w http.ResponseWriter, op *api.Operation) {
	f.operations[op.ID] = op
	f.scheduleOpClear(op)
	raw, _ := json.Marshal(op)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.Response{
		Type:       api.AsyncResponse,
		Status:     "Operation created",
		StatusCode: http.StatusAccepted,
		Operation:  "/1.0/operations/" + op.ID,
		Metadata:   raw,
	})
}

// seedInstanceFiles 播种镜像默认文件（sshd 存在、Host Key、os-release、
// sshd_config），模拟含 OpenSSH Server 的受信任镜像。
func (f *fakeIncus) seedInstanceFiles(project, name string) {
	key := project + "/" + name
	f.files[key] = map[string]fakeFile{
		"/usr/sbin/sshd":                    {content: []byte("bin"), mode: 0o755},
		"/etc/ssh/sshd_config":              {content: []byte("# default sshd_config\n"), mode: 0o644},
		"/etc/os-release":                   {content: []byte("ID=ubuntu\nID_LIKE=debian\n"), mode: 0o644},
		"/etc/ssh/ssh_host_ed25519_key.pub": {content: []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHostKeyEd25519 root@fake\n"), mode: 0o644},
		"/etc/ssh/ssh_host_rsa_key.pub":     {content: []byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCFakeHostKeyRSA root@fake\n"), mode: 0o644},
	}
}

// defaultExec 缺省 exec 行为：getent 未找到（rc 2）、sshd 按 marker 文件
// 判定、安装命令置 marker、其余固定命令成功。
func (f *fakeIncus) defaultExec(project, name string, cmd []string) (int, string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := project + "/" + name
	switch cmd[0] {
	case "getent":
		return 2, "", ""
	case "test":
		if len(cmd) == 3 && cmd[1] == "-x" && cmd[2] == "/usr/sbin/sshd" {
			if _, ok := f.files[key]["/usr/sbin/sshd"]; ok {
				return 0, "", ""
			}
			return 1, "", ""
		}
		return 0, "", ""
	case "apt-get", "dnf", "apk", "pacman", "zypper":
		if f.files[key] == nil {
			f.files[key] = map[string]fakeFile{}
		}
		f.files[key]["/usr/sbin/sshd"] = fakeFile{content: []byte("bin"), mode: 0o755}
		return 0, "", ""
	default:
		return 0, "", ""
	}
}

// execCallLog 返回 exec 调用记录快照。
func (f *fakeIncus) execCallLog() []execCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]execCall(nil), f.execCalls...)
}

// waitCallCount 返回指定操作的 wait 请求次数（M1 单次等待断言用）。
func (f *fakeIncus) waitCallCount(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.operationWaitCalls[id]
}

// totalWaitCalls 返回全部操作的 wait 请求总次数。
func (f *fakeIncus) totalWaitCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.operationWaitCalls {
		n += c
	}
	return n
}

// fakeExecSession 为 WaitForWS exec 会话（官方 execWs 语义核对见
// cmd/incusd/instance_exec.go：非交互必需连接为 0/1/2，control 可选）。
type fakeExecSession struct {
	project, name string
	command       []string
	fds           map[string]string
	conns         map[string]*websocket.Conn
	connected     chan struct{}
	once          sync.Once
	done          bool // 命令已完成（迟到的 control 连接升级后立即关闭）
}

// handleExecWebsocket 升级 exec 数据/控制连接；必需连接齐备触发命令执行。
func (f *fakeIncus) handleExecWebsocket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	secret := r.URL.Query().Get("secret")
	f.mu.Lock()
	sess := f.execSessions[id]
	if sess == nil {
		f.mu.Unlock()
		writeError(w, http.StatusNotFound, "operation not found")
		return
	}
	fd := ""
	for k, v := range sess.fds {
		if v == secret {
			fd = k
			break
		}
	}
	if fd == "" {
		f.mu.Unlock()
		writeError(w, http.StatusForbidden, "bad secret")
		return
	}
	if sess.conns[fd] != nil {
		f.mu.Unlock()
		writeError(w, http.StatusBadRequest, "websocket already connected")
		return
	}
	f.mu.Unlock()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	f.mu.Lock()
	if sess.done {
		f.mu.Unlock()
		_ = conn.Close()
		return
	}
	sess.conns[fd] = conn
	ready := sess.conns["0"] != nil && sess.conns["1"] != nil && sess.conns["2"] != nil
	f.mu.Unlock()
	if ready {
		sess.once.Do(func() { close(sess.connected) })
	}
	// 读循环：排空客户端消息（stdin/control ping），连接关闭时退出。
	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
}

// runExecSession 必需连接齐备后执行命令：输出经 websocket 镜像 → 关闭
// 连接 → 操作终态 Success（metadata.return=退出码）。
func (f *fakeIncus) runExecSession(id string, sess *fakeExecSession) {
	select {
	case <-sess.connected:
	case <-time.After(10 * time.Second):
		f.mu.Lock()
		if op := f.operations[id]; op != nil {
			op.Status, op.StatusCode = "Failure", api.Failure
			op.Err = "Timed out waiting for websockets to connect"
		}
		f.mu.Unlock()
		return
	}
	f.mu.Lock()
	fn := f.execFn
	f.mu.Unlock()
	if fn == nil {
		fn = f.defaultExec
	}
	rc, stdout, stderr := fn(sess.project, sess.name, sess.command)
	f.mu.Lock()
	sess.done = true
	conns := make(map[string]*websocket.Conn, len(sess.conns))
	for k, c := range sess.conns {
		conns[k] = c
	}
	f.mu.Unlock()
	if c := conns["1"]; c != nil {
		_ = c.WriteMessage(websocket.BinaryMessage, []byte(stdout))
	}
	if c := conns["2"]; c != nil {
		_ = c.WriteMessage(websocket.BinaryMessage, []byte(stderr))
	}
	for _, c := range conns {
		_ = c.Close()
	}
	f.mu.Lock()
	if op := f.operations[id]; op != nil {
		op.Status, op.StatusCode = "Success", api.Success
		op.Metadata["return"] = rc
		op.UpdatedAt = time.Now()
		f.scheduleOpClear(op)
	}
	// 会话保留至 fake 生命周期结束：官方操作记录终态后仍存续（5s 清除
	// 窗口），迟到的 control 连接经 done 标记升级后立即关闭。
	f.mu.Unlock()
}

// opSnapshot 锁内复制操作（含 metadata map），供锁外 JSON 序列化（避免
// 与异步 exec 会话的终态写构成数据竞争）。
func (f *fakeIncus) opSnapshot(id string) (api.Operation, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op, ok := f.operations[id]
	if !ok {
		return api.Operation{}, false
	}
	snap := *op
	if op.Metadata != nil {
		snap.Metadata = make(map[string]any, len(op.Metadata))
		for k, v := range op.Metadata {
			snap.Metadata[k] = v
		}
	}
	return snap, true
}

// scheduleOpClear 模拟官方操作终态后延时清除（internal/server/operations/
// operations.go：终态 5s 后从内存映射与数据库删除）。clearOpsAfter>0 启用。
func (f *fakeIncus) scheduleOpClear(op *api.Operation) {
	if f.clearOpsAfter <= 0 || !op.StatusCode.IsFinal() {
		return
	}
	id := op.ID
	time.AfterFunc(f.clearOpsAfter, func() {
		f.mu.Lock()
		delete(f.operations, id)
		f.mu.Unlock()
	})
}

// fileContent 读取 fake 实例内文件（断言用）；不存在返回 nil。
func (f *fakeIncus) fileContent(project, name, path string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[project+"/"+name][path]
	if !ok {
		return nil
	}
	return append([]byte(nil), file.content...)
}

// fileMeta 读取 fake 实例内文件属主/权限（断言用）。
func (f *fakeIncus) fileMeta(project, name, path string) (uid, gid int64, mode int, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[project+"/"+name][path]
	return file.uid, file.gid, file.mode, ok
}

func queryProject(r *http.Request) string {
	if p := r.URL.Query().Get("project"); p != "" {
		return p
	}
	return api.ProjectDefaultName
}

func writeSync(w http.ResponseWriter, metadata any) {
	raw, err := json.Marshal(metadata)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.Response{
		Type:       api.SyncResponse,
		Status:     "Success",
		StatusCode: http.StatusOK,
		Metadata:   raw,
	})
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(api.Response{
		Type:  api.ErrorResponse,
		Code:  code,
		Error: msg,
	})
}

var upgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

func (f *fakeIncus) handleEvents(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.eventDialCount++
	flap := f.eventFlap
	f.mu.Unlock()
	if flap {
		// flapping：升级成功即关闭（客户端通道随即关闭）。
		conn.Close()
		return
	}
	f.mu.Lock()
	f.eventConns = append(f.eventConns, conn)
	f.mu.Unlock()
	// 读循环：客户端断开时退出并移除。
	go func() {
		defer func() {
			f.mu.Lock()
			for i, c := range f.eventConns {
				if c == conn {
					f.eventConns = append(f.eventConns[:i], f.eventConns[i+1:]...)
					break
				}
			}
			f.mu.Unlock()
			conn.Close()
		}()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
}

// pushEvent 向全部活跃事件连接推送一条事件。
func (f *fakeIncus) pushEvent(ev api.Event) {
	f.mu.Lock()
	conns := append([]*websocket.Conn(nil), f.eventConns...)
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = c.WriteJSON(ev)
	}
}

// closeEventConns  abrupt 关闭全部事件连接（模拟事件流断线）。
func (f *fakeIncus) closeEventConns() {
	f.mu.Lock()
	conns := append([]*websocket.Conn(nil), f.eventConns...)
	f.eventConns = nil
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.UnderlyingConn().Close()
	}
}

func (f *fakeIncus) eventConnCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.eventConns)
}

func (f *fakeIncus) listCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.instanceListCalls
}

// lifecycleEvent 构造实例 lifecycle 事件（官方 api.Event 结构）。
func lifecycleEvent(action, project, name string) api.Event {
	meta, _ := json.Marshal(api.EventLifecycle{
		Action:  action,
		Source:  "/1.0/instances/" + name,
		Name:    name,
		Project: project,
	})
	return api.Event{Type: "lifecycle", Timestamp: time.Now(), Metadata: meta, Project: project}
}

// addInstance 登记 fake 实例（含状态）。
func (f *fakeIncus) addInstance(inst api.Instance, state *api.InstanceState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances = append(f.instances, inst)
	if state != nil {
		f.states[inst.Project+"/"+inst.Name] = state
	}
}

// updateInstanceConfig 修改 fake 实例实际配置（模拟外部管理变化）。
func (f *fakeIncus) updateInstanceConfig(project, name string, cfg map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.instances {
		if f.instances[i].Project == project && f.instances[i].Name == name {
			f.instances[i].Config = cfg
			return
		}
	}
}
