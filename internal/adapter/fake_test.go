package adapter

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/google/uuid"
)

// fakeWarpgate 为 httptest 实现的 Warpgate 管理 API 替身（所用端点子集，
// 不依赖真实 Warpgate）。维护内存状态并记录有序调用日志，支持注入失败
// （failFn）与"更新谎报"（noopUpdate：PUT 返回 200 但不落状态，触发核验失败）。
// 认证核验 X-Warpgate-Token 头（不符 401）。
type fakeWarpgate struct {
	mu    sync.Mutex
	token string
	srv   *httptest.Server

	users       map[string]WGUser
	roles       map[string]WGRole
	targets     map[string]WGTarget
	keys        map[string]map[string]WGPublicKey // user id → key id → key
	userRoles   map[string]map[string]bool        // user id → role id
	targetRoles map[string]map[string]bool        // target id → role id
	knownHosts  map[string]WGKnownHost
	sessions    map[string]*fakeSession

	calls          []fakeCall
	closedSessions []string

	// 注入项。
	failFn     func(method, path string) int // 返回 >0 强制该 HTTP 状态
	noopUpdate bool                          // PUT 返回 200 但不修改状态
	noopDelete bool                          // DELETE 返回 204 但不删除（撤下谎报，复查 M3）
}

type fakeCall struct {
	Method string
	Path   string
}

type fakeSession struct {
	ID       string
	Username string
	TargetID string
	Ended    bool
}

func newFakeWarpgate(token string) *fakeWarpgate {
	f := &fakeWarpgate{
		token:       token,
		users:       map[string]WGUser{},
		roles:       map[string]WGRole{},
		targets:     map[string]WGTarget{},
		keys:        map[string]map[string]WGPublicKey{},
		userRoles:   map[string]map[string]bool{},
		targetRoles: map[string]map[string]bool{},
		knownHosts:  map[string]WGKnownHost{},
		sessions:    map[string]*fakeSession{},
	}
	f.srv = httptest.NewServer(f)
	return f
}

func (f *fakeWarpgate) close()       { f.srv.Close() }
func (f *fakeWarpgate) addr() string { return f.srv.URL }

// seedSession 预置一个指向目标的活动会话。
func (f *fakeWarpgate) seedSession(username, targetID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uuid.NewString()
	f.sessions[id] = &fakeSession{ID: id, Username: username, TargetID: targetID}
	return id
}

// callsSnapshot 返回有序调用日志副本。
func (f *fakeWarpgate) callsSnapshot() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

func (f *fakeWarpgate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Warpgate-Token") != f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, adminAPIPath)
	method := r.Method
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{Method: method, Path: path})
	failFn := f.failFn
	f.mu.Unlock()
	if failFn != nil {
		if s := failFn(method, path); s > 0 {
			http.Error(w, "injected failure", s)
			return
		}
	}
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.route(w, method, path, body)
}

func (f *fakeWarpgate) route(w http.ResponseWriter, method, path string, body []byte) {
	seg := strings.Split(strings.Trim(path, "/"), "/")
	// 会话关闭：POST /sessions/{id}/close
	if len(seg) == 3 && seg[0] == "sessions" && seg[2] == "close" && method == http.MethodPost {
		s, ok := f.sessions[seg[1]]
		if !ok || s.Ended {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.Ended = true
		f.closedSessions = append(f.closedSessions, s.ID)
		w.WriteHeader(http.StatusCreated)
		return
	}
	// 会话列表：GET /sessions
	if len(seg) == 1 && seg[0] == "sessions" && method == http.MethodGet {
		var items []WGSession
		for _, s := range f.sessions {
			if s.Ended {
				continue
			}
			items = append(items, WGSession{
				ID: s.ID, Username: s.Username,
				TargetSessions: []WGTargetSession{{ID: uuid.NewString(), TargetID: s.TargetID}},
			})
		}
		writeJSON(w, http.StatusOK, wgSessionsPage{Items: items, Offset: 0, Total: uint64(len(items))})
		return
	}
	// 已知主机：/ssh/known-hosts[/{id}]
	if len(seg) >= 2 && seg[0] == "ssh" && seg[1] == "known-hosts" {
		f.routeKnownHosts(w, method, seg, body)
		return
	}
	// 角色：/roles、/role/{id}
	if seg[0] == "roles" && method == http.MethodGet {
		writeJSON(w, http.StatusOK, values(f.roles))
		return
	}
	if seg[0] == "roles" && method == http.MethodPost {
		var req roleDataRequest
		_ = json.Unmarshal(body, &req)
		for _, existing := range f.roles {
			if existing.Name == req.Name {
				http.Error(w, "Name already exists", http.StatusConflict)
				return
			}
		}
		id := uuid.NewString()
		role := WGRole{ID: id, Name: req.Name, Description: req.Description}
		f.roles[id] = role
		writeJSON(w, http.StatusCreated, role)
		return
	}
	if seg[0] == "role" && len(seg) == 2 {
		f.routeRoleDetail(w, method, seg[1], body)
		return
	}
	// 用户：/users[/{id}[/credentials/public-keys[/{kid}]|/roles[/{rid}]]]
	if seg[0] == "users" {
		f.routeUsers(w, method, seg, body)
		return
	}
	// 目标：/targets[/{id}[/roles[/{rid}]]]
	if seg[0] == "targets" {
		f.routeTargets(w, method, seg, body)
		return
	}
	http.Error(w, "not found", http.StatusNotFound)
}

func (f *fakeWarpgate) routeRoleDetail(w http.ResponseWriter, method, id string, body []byte) {
	role, ok := f.roles[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, role)
	case http.MethodPut:
		var req roleDataRequest
		_ = json.Unmarshal(body, &req)
		if !f.noopUpdate {
			role.Name = req.Name
			role.Description = req.Description
			role.IsDefault = req.IsDefault
			f.roles[id] = role
		}
		writeJSON(w, http.StatusOK, role)
	case http.MethodDelete:
		if !f.noopDelete {
			delete(f.roles, id)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeWarpgate) routeKnownHosts(w http.ResponseWriter, method string, seg []string, body []byte) {
	if len(seg) == 2 && method == http.MethodGet {
		writeJSON(w, http.StatusOK, values(f.knownHosts))
		return
	}
	if len(seg) == 2 && method == http.MethodPost {
		var req addKnownHostRequest
		_ = json.Unmarshal(body, &req)
		id := uuid.NewString()
		kh := WGKnownHost{ID: id, Host: req.Host, Port: req.Port, KeyType: req.KeyType, KeyBase64: req.KeyBase64}
		f.knownHosts[id] = kh
		writeJSON(w, http.StatusOK, kh)
		return
	}
	if len(seg) == 3 && method == http.MethodDelete {
		if _, ok := f.knownHosts[seg[2]]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !f.noopDelete {
			delete(f.knownHosts, seg[2])
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (f *fakeWarpgate) routeUsers(w http.ResponseWriter, method string, seg []string, body []byte) {
	if len(seg) == 1 {
		switch method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, values(f.users))
		case http.MethodPost:
			var req createUserRequest
			_ = json.Unmarshal(body, &req)
			// 用户名唯一（大小写不敏感；warpgate-core User::Entity::username_eq_ci，
			// F20 缓存 setup.rs 核对）。重名拒绝，与角色/目标重名语义一致。
			for _, existing := range f.users {
				if strings.EqualFold(existing.Username, req.Username) {
					http.Error(w, "Username already exists", http.StatusConflict)
					return
				}
			}
			id := uuid.NewString()
			u := WGUser{ID: id, Username: req.Username, Description: req.Description}
			f.users[id] = u
			f.keys[id] = map[string]WGPublicKey{}
			f.userRoles[id] = map[string]bool{}
			writeJSON(w, http.StatusCreated, u)
		}
		return
	}
	id := seg[1]
	u, ok := f.users[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// /users/{id}/credentials/public-keys[/{kid}]
	if len(seg) >= 4 && seg[2] == "credentials" && seg[3] == "public-keys" {
		f.routePublicKeys(w, method, id, seg, body)
		return
	}
	// /users/{id}/roles[/{rid}]
	if len(seg) >= 3 && seg[2] == "roles" {
		f.routeUserRoles(w, method, id, seg)
		return
	}
	if len(seg) == 2 {
		switch method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, u)
		case http.MethodPut:
			var req userDataRequest
			_ = json.Unmarshal(body, &req)
			if !f.noopUpdate {
				u.Username = req.Username
				u.Description = req.Description
				f.users[id] = u
			}
			writeJSON(w, http.StatusOK, u)
		case http.MethodDelete:
			if !f.noopDelete {
				delete(f.users, id)
				delete(f.keys, id)
				delete(f.userRoles, id)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (f *fakeWarpgate) routePublicKeys(w http.ResponseWriter, method, uid string, seg []string, body []byte) {
	keys := f.keys[uid]
	if keys == nil {
		keys = map[string]WGPublicKey{}
		f.keys[uid] = keys
	}
	if len(seg) == 4 {
		switch method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, values(keys))
		case http.MethodPost:
			var req newPublicKeyRequest
			_ = json.Unmarshal(body, &req)
			id := uuid.NewString()
			k := WGPublicKey{ID: id, Label: req.Label, OpenSSHPublicKey: req.OpenSSHPublicKey}
			keys[id] = k
			writeJSON(w, http.StatusCreated, k)
		}
		return
	}
	if len(seg) == 5 {
		kid := seg[4]
		k, ok := keys[kid]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch method {
		case http.MethodPut:
			var req newPublicKeyRequest
			_ = json.Unmarshal(body, &req)
			if !f.noopUpdate {
				k.Label = req.Label
				k.OpenSSHPublicKey = req.OpenSSHPublicKey
				keys[kid] = k
			}
			writeJSON(w, http.StatusOK, k)
		case http.MethodDelete:
			if !f.noopDelete {
				delete(keys, kid)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (f *fakeWarpgate) routeUserRoles(w http.ResponseWriter, method, uid string, seg []string) {
	roles := f.userRoles[uid]
	if roles == nil {
		roles = map[string]bool{}
		f.userRoles[uid] = roles
	}
	if len(seg) == 3 && method == http.MethodGet {
		var out []WGUserRole
		for rid := range roles {
			name := ""
			if r, ok := f.roles[rid]; ok {
				name = r.Name
			}
			out = append(out, WGUserRole{ID: rid, Name: name, IsActive: true})
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if len(seg) == 4 {
		rid := seg[3]
		switch method {
		case http.MethodPost:
			if roles[rid] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			roles[rid] = true
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			if !roles[rid] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(roles, rid)
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (f *fakeWarpgate) routeTargets(w http.ResponseWriter, method string, seg []string, body []byte) {
	if len(seg) == 1 {
		switch method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, values(f.targets))
		case http.MethodPost:
			var req targetDataRequest
			_ = json.Unmarshal(body, &req)
			for _, existing := range f.targets {
				if existing.Name == req.Name {
					http.Error(w, "Name already exists", http.StatusConflict)
					return
				}
			}
			id := uuid.NewString()
			t := WGTarget{
				ID: id, Name: req.Name, Description: req.Description, Options: req.Options,
				TicketRequestsDisabled: req.TicketRequestsDisabled,
				TicketRequireApproval:  req.TicketRequireApproval,
				RequireApproval:        req.RequireApproval,
			}
			f.targets[id] = t
			f.targetRoles[id] = map[string]bool{}
			writeJSON(w, http.StatusCreated, f.targetWithRoles(id))
		}
		return
	}
	id := seg[1]
	t, ok := f.targets[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// /targets/{id}/roles[/{rid}]
	if len(seg) >= 3 && seg[2] == "roles" {
		f.routeTargetRoles(w, method, id, seg)
		return
	}
	if len(seg) == 2 {
		switch method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, f.targetWithRoles(id))
		case http.MethodPut:
			var req targetDataRequest
			_ = json.Unmarshal(body, &req)
			if !f.noopUpdate {
				t.Name = req.Name
				t.Description = req.Description
				t.Options = req.Options
				t.TicketRequestsDisabled = req.TicketRequestsDisabled
				t.TicketRequireApproval = req.TicketRequireApproval
				t.RequireApproval = req.RequireApproval
				f.targets[id] = t
			}
			writeJSON(w, http.StatusOK, f.targetWithRoles(id))
		case http.MethodDelete:
			if !f.noopDelete {
				// Warpgate 同事务清理 host:port 已知主机 + 目标角色（core targets.rs）。
				for kid, kh := range f.knownHosts {
					if kh.Host == t.Options.Host && kh.Port == t.Options.Port {
						delete(f.knownHosts, kid)
					}
				}
				delete(f.targets, id)
				delete(f.targetRoles, id)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (f *fakeWarpgate) routeTargetRoles(w http.ResponseWriter, method, tid string, seg []string) {
	roles := f.targetRoles[tid]
	if roles == nil {
		roles = map[string]bool{}
		f.targetRoles[tid] = roles
	}
	if len(seg) == 3 && method == http.MethodGet {
		var out []WGRole
		for rid := range roles {
			if r, ok := f.roles[rid]; ok {
				out = append(out, r)
			}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if len(seg) == 4 {
		rid := seg[3]
		switch method {
		case http.MethodPost:
			if roles[rid] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			roles[rid] = true
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			if !roles[rid] {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(roles, rid)
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func (f *fakeWarpgate) targetWithRoles(id string) WGTarget {
	t := f.targets[id]
	var allow []string
	for rid := range f.targetRoles[id] {
		allow = append(allow, rid)
	}
	t.AllowRoles = allow
	return t
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func values[V any](m map[string]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
