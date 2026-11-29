package adapter

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// 快照差异应用（设计 §9.2）：读取 Warpgate 实际配置 → 计算撤销集/新增集/
// 更新集 → 先撤销无效授权，再应用新增及更新 → 逐项核验 → 登记版本 + 最后
// 有效快照。只管理平台对象（对象映射登记的范围），不触碰 Warpgate 既有
// 非平台对象（如管理员账户/默认角色）。重应用幂等（每次对实际状态收敛）；
// 已生效撤权不回滚；中断记录实际结果（apply_journal），版本不登记。

// ApplyResult 为一次快照应用结果（gRPC ApplySnapshotResponse 来源）。
// 无论成功失败均携带当前已应用/最后有效版本（失败保持既有值，不回退）。
type ApplyResult struct {
	AppliedVersion   int64
	LastValidVersion int64
	Error            string
	Verified         bool
}

// actualState 为 Warpgate 实际配置快照（按 Warpgate 对象 ID 索引）。
type actualState struct {
	users       map[string]WGUser
	roles       map[string]WGRole
	targets     map[string]WGTarget
	knownHosts  []WGKnownHost
	userKeys    map[string][]WGPublicKey // wg user id → 公钥
	userRoles   map[string][]string      // wg user id → 角色 ID
	targetRoles map[string][]string      // wg target id → 角色 ID
}

// readActual 读取 Warpgate 实际配置（用户/角色/目标/已知主机 + 逐用户公钥与
// 角色、逐目标角色）。
func readActual(ctx context.Context, c *Client) (*actualState, error) {
	st := &actualState{
		users:       map[string]WGUser{},
		roles:       map[string]WGRole{},
		targets:     map[string]WGTarget{},
		userKeys:    map[string][]WGPublicKey{},
		userRoles:   map[string][]string{},
		targetRoles: map[string][]string{},
	}
	users, err := c.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取用户: %w", err)
	}
	for _, u := range users {
		st.users[u.ID] = u
		keys, err := c.ListPublicKeys(ctx, u.ID)
		if err != nil {
			return nil, fmt.Errorf("读取用户 %s 公钥: %w", u.Username, err)
		}
		st.userKeys[u.ID] = keys
		roles, err := c.ListUserRoles(ctx, u.ID)
		if err != nil {
			return nil, fmt.Errorf("读取用户 %s 角色: %w", u.Username, err)
		}
		for _, r := range roles {
			st.userRoles[u.ID] = append(st.userRoles[u.ID], r.ID)
		}
	}
	roles, err := c.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取角色: %w", err)
	}
	for _, r := range roles {
		st.roles[r.ID] = r
	}
	targets, err := c.ListTargets(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取目标: %w", err)
	}
	for _, t := range targets {
		st.targets[t.ID] = t
		roles, err := c.ListTargetRoles(ctx, t.ID)
		if err != nil {
			return nil, fmt.Errorf("读取目标 %s 角色: %w", t.Name, err)
		}
		for _, r := range roles {
			st.targetRoles[t.ID] = append(st.targetRoles[t.ID], r.ID)
		}
	}
	kh, err := c.ListKnownHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取已知主机: %w", err)
	}
	st.knownHosts = kh
	return st, nil
}

// applyRun 为一次应用运行的上下文（映射在运行内加载并随应用更新）。
type applyRun struct {
	c       *Client
	store   *Store
	log     *slog.Logger
	version int64
	snap    *Snapshot
	step    int

	userMap   map[string]string
	keyMap    map[string]string
	roleMap   map[string]string
	targetMap map[string]string
	userRev   map[string]string
	keyRev    map[string]string
	roleRev   map[string]string
	targetRev map[string]string

	actual *actualState

	// adoptEnabled 为自然键采纳开关（复查 M2，ApplySnapshot 按登记历史置位）。
	adoptEnabled bool
	// revoked 为本次运行已撤销的对象清单（复查 M3）：核验逐项确认其不存在。
	revoked []revokedObject
}

// revokedObject 为一次撤销的对象标识（种类 + Warpgate ID）。
type revokedObject struct {
	kind string
	wid  string
}

// markRevoked 登记本次撤销的对象（核验"已撤下"必查项，复查 M3）。
func (r *applyRun) markRevoked(kind, wid string) {
	r.revoked = append(r.revoked, revokedObject{kind: kind, wid: wid})
}

// builtinAdminName 为 Warpgate 内置管理员账户名，bootstrap 同时创建同名
// 常规角色（v0.30.4 commands/setup.rs BUILTIN_ADMIN_USERNAME，F20 源码缓存
// 核对；人工 admin 用户经 create-user --role warpgate:admin，见
// docs/deployment/node.md §7）。自然键采纳排除该名称与默认角色，防止误纳
// 非平台对象（复查 M2）。
const builtinAdminName = "admin"

// ApplySnapshot 应用 SSH 期望快照（串行，设计 §4.3）。核验通过才登记版本。
func (a *Adapter) ApplySnapshot(ctx context.Context, version int64, raw []byte) ApplyResult {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()

	// 超期流水清理（复查 M9：保留策略，best-effort 不阻断应用）。
	if _, err := a.store.cleanupJournal(time.Now()); err != nil {
		a.log.Warn("adapter: 清理超期应用流水", "error", err)
	}

	// 版本状态读失败 fail-closed（复查 M1）：不得以零值绕过回退守卫。
	st, err := a.store.ApplyState()
	if err != nil {
		return a.failApply(ApplyResult{}, fmt.Errorf("adapter: 读取版本状态失败（拒绝应用）: %w", err))
	}
	res := ApplyResult{AppliedVersion: st.AppliedVersion, LastValidVersion: st.LastValidVersion}

	snap, err := ParseSnapshot(raw)
	if err != nil {
		return a.failApply(res, err)
	}
	if version < st.AppliedVersion {
		return a.failApply(res, fmt.Errorf("adapter: 快照版本 %d 低于已应用版本 %d（拒绝回退）", version, st.AppliedVersion))
	}
	run, err := a.newRun(ctx, version, snap)
	if err != nil {
		return a.failApply(res, err)
	}
	// 自然键采纳仅当本地库已有登记历史（复查 M2）：全新/丢失库只创建，
	// 同名碰撞 fail-closed，防止误纳 Warpgate 既有非平台对象。
	run.adoptEnabled = st.AppliedVersion > 0 ||
		len(run.userRev) > 0 || len(run.keyRev) > 0 || len(run.roleRev) > 0 || len(run.targetRev) > 0
	if err := run.execute(ctx); err != nil {
		return a.failApply(res, err)
	}
	if err := a.store.SaveApplied(version, raw, time.Now()); err != nil {
		return a.failApply(res, err)
	}
	run.journal("", "", "register", true, fmt.Sprintf("版本 %d 核验通过并登记", version))
	res.AppliedVersion = version
	res.LastValidVersion = version
	res.Verified = true
	return res
}

// failApply 记录失败（不推进版本，保留既有最后有效授权）。
func (a *Adapter) failApply(res ApplyResult, err error) ApplyResult {
	_ = a.store.SaveFailure(err.Error())
	a.log.Warn("SSH 快照应用失败", "error", err.Error())
	res.Error = err.Error()
	return res
}

// newRun 加载对象映射并读取 Warpgate 实际配置。
func (a *Adapter) newRun(ctx context.Context, version int64, snap *Snapshot) (*applyRun, error) {
	r := &applyRun{c: a.client, store: a.store, log: a.log, version: version, snap: snap}
	var err error
	if r.userMap, err = a.store.Mappings(KindUser); err != nil {
		return nil, err
	}
	if r.keyMap, err = a.store.Mappings(KindPublicKey); err != nil {
		return nil, err
	}
	if r.roleMap, err = a.store.Mappings(KindRole); err != nil {
		return nil, err
	}
	if r.targetMap, err = a.store.Mappings(KindTarget); err != nil {
		return nil, err
	}
	if r.userRev, err = a.store.ReverseMappings(KindUser); err != nil {
		return nil, err
	}
	if r.keyRev, err = a.store.ReverseMappings(KindPublicKey); err != nil {
		return nil, err
	}
	if r.roleRev, err = a.store.ReverseMappings(KindRole); err != nil {
		return nil, err
	}
	if r.targetRev, err = a.store.ReverseMappings(KindTarget); err != nil {
		return nil, err
	}
	if r.actual, err = readActual(ctx, a.client); err != nil {
		return nil, fmt.Errorf("adapter: 读取 Warpgate 实际配置: %w", err)
	}
	return r, nil
}

// execute 运行三阶段：先撤 → 后增 → 核验。
func (r *applyRun) execute(ctx context.Context) error {
	r.resolveExisting()
	if err := r.revoke(ctx); err != nil {
		return err
	}
	if err := r.applyDesired(ctx); err != nil {
		return err
	}
	return r.verify(ctx)
}

// journal 追加一步应用记录（每步落库，中断记录实际结果）。
func (r *applyRun) journal(kind, pid, action string, ok bool, detail string) {
	r.step++
	_ = r.store.Journal(JournalEntry{
		Version: r.version, Step: fmt.Sprintf("%03d", r.step),
		ObjectKind: kind, PlatformID: pid, Action: action, OK: ok, Detail: detail, At: time.Now(),
	})
}

// setMapping 更新内存映射 + 反向映射 + 持久化。
func (r *applyRun) setMapping(kind, pid, wid string) {
	var m, rev map[string]string
	switch kind {
	case KindUser:
		m, rev = r.userMap, r.userRev
	case KindPublicKey:
		m, rev = r.keyMap, r.keyRev
	case KindRole:
		m, rev = r.roleMap, r.roleRev
	case KindTarget:
		m, rev = r.targetMap, r.targetRev
	}
	if old := m[pid]; old != "" && old != wid {
		delete(rev, old)
	}
	m[pid] = wid
	rev[wid] = pid
	_ = r.store.SaveMapping(kind, pid, wid)
}

// delMapping 删除内存映射 + 反向映射 + 持久化。
func (r *applyRun) delMapping(kind, pid string) {
	var m, rev map[string]string
	switch kind {
	case KindUser:
		m, rev = r.userMap, r.userRev
	case KindPublicKey:
		m, rev = r.keyMap, r.keyRev
	case KindRole:
		m, rev = r.roleMap, r.roleRev
	case KindTarget:
		m, rev = r.targetMap, r.targetRev
	}
	if wid := m[pid]; wid != "" {
		delete(rev, wid)
	}
	delete(m, pid)
	_ = r.store.DeleteMapping(kind, pid)
}

// resolveExisting 解析期望对象的 Warpgate ID：映射有效则沿用；映射失效/缺失
// 且本地库已有登记历史（adoptEnabled）时按自然键（角色/目标名、用户名、公钥
// 材料）采纳实际对象（须未归属其他平台标识；排除默认角色与内置管理员名称，
// 复查 M2）；均无则留待新增。采纳/失效清理即时落库，使后续差异基于实际状态。
func (r *applyRun) resolveExisting() {
	for _, role := range r.snap.Roles {
		if wid := r.roleMap[role.ID]; wid != "" {
			if _, ok := r.actual.roles[wid]; ok {
				continue
			}
			r.delMapping(KindRole, role.ID)
		}
		if !r.adoptEnabled {
			continue
		}
		for id, ar := range r.actual.roles {
			if ar.Name != role.Name || ar.IsDefault || ar.Name == builtinAdminName {
				continue
			}
			if r.roleRev[id] == "" || r.roleRev[id] == role.ID {
				r.setMapping(KindRole, role.ID, id)
				break
			}
		}
	}
	for _, u := range r.snap.Users {
		if wid := r.userMap[u.ID]; wid != "" {
			if _, ok := r.actual.users[wid]; ok {
				continue
			}
			r.delMapping(KindUser, u.ID)
		}
		if !r.adoptEnabled {
			continue
		}
		for id, au := range r.actual.users {
			if au.Username != u.Username || au.Username == builtinAdminName {
				continue
			}
			if r.userRev[id] == "" || r.userRev[id] == u.ID {
				r.setMapping(KindUser, u.ID, id)
				break
			}
		}
	}
	for _, t := range r.snap.Targets {
		if wid := r.targetMap[t.ID]; wid != "" {
			if _, ok := r.actual.targets[wid]; ok {
				continue
			}
			r.delMapping(KindTarget, t.ID)
		}
		if !r.adoptEnabled {
			continue
		}
		for id, at := range r.actual.targets {
			if at.Name == t.Name && (r.targetRev[id] == "" || r.targetRev[id] == t.ID) {
				r.setMapping(KindTarget, t.ID, id)
				break
			}
		}
	}
	for _, u := range r.snap.Users {
		uid := r.userMap[u.ID]
		if uid == "" {
			continue
		}
		for _, k := range u.PublicKeys {
			if kid := r.keyMap[k.ID]; kid != "" {
				if keyExists(r.actual.userKeys[uid], kid) {
					continue
				}
				if r.keyOwnerWG(kid) != "" {
					// 换属主（复查 M6）：凭据仍在旧属主下，保留映射交由
					// revoke 先撤销旧凭据，applyKeys 再在新属主下重建；
					// 不得在此提前删除映射致旧凭据成无映射孤儿。
					continue
				}
				r.delMapping(KindPublicKey, k.ID)
			}
			for _, ak := range r.actual.userKeys[uid] {
				if normalizeKey(ak.OpenSSHPublicKey) == normalizeKey(k.OpenSSHPublicKey) &&
					(r.keyRev[ak.ID] == "" || r.keyRev[ak.ID] == k.ID) {
					r.setMapping(KindPublicKey, k.ID, ak.ID)
					break
				}
			}
		}
	}
}

func keyExists(keys []WGPublicKey, id string) bool {
	for _, k := range keys {
		if k.ID == id {
			return true
		}
	}
	return false
}

// --- 阶段一：撤销无效授权（先撤）---

func (r *applyRun) revoke(ctx context.Context) error {
	desiredUsers := idSet(len(r.snap.Users))
	for _, u := range r.snap.Users {
		desiredUsers[u.ID] = true
	}
	desiredTargets := idSet(len(r.snap.Targets))
	for _, t := range r.snap.Targets {
		desiredTargets[t.ID] = true
	}
	desiredRoles := idSet(len(r.snap.Roles))
	for _, role := range r.snap.Roles {
		desiredRoles[role.ID] = true
	}

	// 1. 撤销用户角色授权（保留用户：当前 − 期望；删除用户由 Warpgate 级联）。
	for pid, wid := range r.userMap {
		if !desiredUsers[pid] {
			continue
		}
		if _, ok := r.actual.users[wid]; !ok {
			continue
		}
		want := r.desiredWGRoles(r.snapUser(pid).Roles)
		for _, cur := range r.actual.userRoles[wid] {
			if !want[cur] {
				if err := r.c.DeleteUserRole(ctx, wid, cur); err != nil && !IsNotFound(err) {
					r.journal(KindUser, pid, "revoke", false, err.Error())
					return fmt.Errorf("撤销用户角色: %w", err)
				}
				r.journal(KindUser, pid, "revoke", true, "撤销角色 "+cur)
			}
		}
	}
	// 2. 撤销目标角色授权（保留目标：当前 − 期望）。
	for pid, wid := range r.targetMap {
		if !desiredTargets[pid] {
			continue
		}
		if _, ok := r.actual.targets[wid]; !ok {
			continue
		}
		want := r.desiredWGRoles(r.snapTarget(pid).Roles)
		for _, cur := range r.actual.targetRoles[wid] {
			if !want[cur] {
				if err := r.c.DeleteTargetRole(ctx, wid, cur); err != nil && !IsNotFound(err) {
					r.journal(KindTarget, pid, "revoke", false, err.Error())
					return fmt.Errorf("撤销目标角色: %w", err)
				}
				r.journal(KindTarget, pid, "revoke", true, "撤销角色 "+cur)
			}
		}
	}
	// 3. 撤下不再期望的目标（终止会话 + 移除 Host Key 信任 + 删除目标）。
	for pid, wid := range r.targetMap {
		if desiredTargets[pid] {
			continue
		}
		if _, ok := r.actual.targets[wid]; !ok {
			r.delMapping(KindTarget, pid)
			continue
		}
		if err := r.teardownTarget(ctx, pid, wid); err != nil {
			return err
		}
	}
	// 4. 删除不再期望的公钥（含被删用户的全部公钥）。属主用户经实际状态定位
	//（公钥可能已移出快照，不能仅凭快照找属主）。
	for pid, kid := range r.keyMap {
		owner := r.keyOwner(pid)
		if owner != "" && desiredUsers[owner] && r.snapKeyDesired(owner, pid) {
			// 保留公钥（复查 M6）：实际属主与快照属主不一致（换属主）时先
			// 撤销旧属主下凭据；applyKeys 在新属主下重建并更新映射，避免旧
			// 凭据成无映射孤儿永不撤销。
			newUID := r.userMap[owner]
			if oldUID := r.keyOwnerWG(kid); oldUID != "" && oldUID != newUID {
				if err := r.c.DeletePublicKey(ctx, oldUID, kid); err != nil && !IsNotFound(err) {
					r.journal(KindPublicKey, pid, "revoke", false, err.Error())
					return fmt.Errorf("撤销旧属主公钥: %w", err)
				}
				r.markRevoked(KindPublicKey, kid)
				r.journal(KindPublicKey, pid, "revoke", true, "属主变更撤销旧凭据")
			}
			continue
		}
		if uid := r.keyOwnerWG(kid); uid != "" {
			if err := r.c.DeletePublicKey(ctx, uid, kid); err != nil && !IsNotFound(err) {
				r.journal(KindPublicKey, pid, "revoke", false, err.Error())
				return fmt.Errorf("删除公钥: %w", err)
			}
			r.markRevoked(KindPublicKey, kid)
		}
		r.delMapping(KindPublicKey, pid)
		r.journal(KindPublicKey, pid, "revoke", true, "删除公钥")
	}
	// 5. 删除不再期望的用户（Warpgate 级联撤销其角色/会话）。
	for pid, wid := range r.userMap {
		if desiredUsers[pid] {
			continue
		}
		if _, ok := r.actual.users[wid]; ok {
			if err := r.c.DeleteUser(ctx, wid); err != nil && !IsNotFound(err) {
				r.journal(KindUser, pid, "revoke", false, err.Error())
				return fmt.Errorf("删除用户: %w", err)
			}
			r.markRevoked(KindUser, wid)
		}
		r.delMapping(KindUser, pid)
		r.journal(KindUser, pid, "revoke", true, "删除用户")
	}
	// 6. 删除不再期望的角色（授权已先撤销）。
	for pid, wid := range r.roleMap {
		if desiredRoles[pid] {
			continue
		}
		if _, ok := r.actual.roles[wid]; ok {
			if err := r.c.DeleteRole(ctx, wid); err != nil && !IsNotFound(err) {
				r.journal(KindRole, pid, "revoke", false, err.Error())
				return fmt.Errorf("删除角色: %w", err)
			}
			r.markRevoked(KindRole, wid)
		}
		r.delMapping(KindRole, pid)
		r.journal(KindRole, pid, "revoke", true, "删除角色")
	}
	return nil
}

// --- 阶段二：应用新增及更新（后增）---

func (r *applyRun) applyDesired(ctx context.Context) error {
	// 1. 角色（先于授权）。
	for _, role := range r.snap.Roles {
		wid := r.roleMap[role.ID]
		if wid == "" {
			created, err := r.c.CreateRole(ctx, role.Name, role.Description)
			if err != nil {
				r.journal(KindRole, role.ID, "add", false, err.Error())
				return fmt.Errorf("创建角色 %s: %w", role.Name, err)
			}
			r.setMapping(KindRole, role.ID, created.ID)
			r.journal(KindRole, role.ID, "add", true, "创建角色 "+created.ID)
			continue
		}
		ar := r.actual.roles[wid]
		if ar.Name != role.Name || ar.Description != role.Description {
			// 保留既有 is_default（复查 M2：不得将默认角色置为非默认）。
			if _, err := r.c.UpdateRole(ctx, wid, role.Name, role.Description, ar.IsDefault); err != nil {
				r.journal(KindRole, role.ID, "update", false, err.Error())
				return fmt.Errorf("更新角色 %s: %w", role.Name, err)
			}
			r.journal(KindRole, role.ID, "update", true, "更新角色")
		}
	}
	// 2. 用户。
	for _, u := range r.snap.Users {
		wid := r.userMap[u.ID]
		if wid == "" {
			created, err := r.c.CreateUser(ctx, u.Username, u.Description)
			if err != nil {
				r.journal(KindUser, u.ID, "add", false, err.Error())
				return fmt.Errorf("创建用户 %s: %w", u.Username, err)
			}
			r.setMapping(KindUser, u.ID, created.ID)
			r.journal(KindUser, u.ID, "add", true, "创建用户 "+created.ID)
			wid = created.ID
		} else if au := r.actual.users[wid]; au.Username != u.Username || au.Description != u.Description {
			if _, err := r.c.UpdateUser(ctx, wid, u.Username, u.Description); err != nil {
				r.journal(KindUser, u.ID, "update", false, err.Error())
				return fmt.Errorf("更新用户 %s: %w", u.Username, err)
			}
			r.journal(KindUser, u.ID, "update", true, "更新用户")
		}
		// 3. 用户公钥。
		if err := r.applyKeys(ctx, u, wid); err != nil {
			return err
		}
	}
	// 4. 目标 + Host Key 信任。
	for _, t := range r.snap.Targets {
		if err := r.applyTarget(ctx, t); err != nil {
			return err
		}
	}
	// 5. 用户角色授权（期望 − 当前）。
	for _, u := range r.snap.Users {
		wid := r.userMap[u.ID]
		cur := idSet(len(r.actual.userRoles[wid]))
		for _, id := range r.actual.userRoles[wid] {
			cur[id] = true
		}
		for _, rid := range u.Roles {
			wrole := r.roleMap[rid]
			if wrole == "" || cur[wrole] {
				continue
			}
			if err := r.c.AddUserRole(ctx, wid, wrole); err != nil && !IsConflict(err) {
				r.journal(KindUser, u.ID, "add", false, err.Error())
				return fmt.Errorf("分配用户角色: %w", err)
			}
			r.journal(KindUser, u.ID, "add", true, "分配角色 "+wrole)
		}
	}
	// 6. 目标角色授权（期望 − 当前）。
	for _, t := range r.snap.Targets {
		wid := r.targetMap[t.ID]
		cur := idSet(len(r.actual.targetRoles[wid]))
		for _, id := range r.actual.targetRoles[wid] {
			cur[id] = true
		}
		for _, rid := range t.Roles {
			wrole := r.roleMap[rid]
			if wrole == "" || cur[wrole] {
				continue
			}
			if err := r.c.AddTargetRole(ctx, wid, wrole); err != nil && !IsConflict(err) {
				r.journal(KindTarget, t.ID, "add", false, err.Error())
				return fmt.Errorf("分配目标角色: %w", err)
			}
			r.journal(KindTarget, t.ID, "add", true, "分配角色 "+wrole)
		}
	}
	return nil
}

// applyKeys 应用某用户公钥（新增/更新；撤销已在阶段一处理）。
func (r *applyRun) applyKeys(ctx context.Context, u User, uid string) error {
	for _, k := range u.PublicKeys {
		kid := r.keyMap[k.ID]
		if kid == "" {
			created, err := r.c.CreatePublicKey(ctx, uid, k.Label, k.OpenSSHPublicKey)
			if err != nil {
				r.journal(KindPublicKey, k.ID, "add", false, err.Error())
				return fmt.Errorf("创建公钥: %w", err)
			}
			r.setMapping(KindPublicKey, k.ID, created.ID)
			r.journal(KindPublicKey, k.ID, "add", true, "创建公钥 "+created.ID)
			continue
		}
		var ak *WGPublicKey
		for i := range r.actual.userKeys[uid] {
			if r.actual.userKeys[uid][i].ID == kid {
				ak = &r.actual.userKeys[uid][i]
				break
			}
		}
		if ak == nil {
			// 映射失效（外部删除）：重新创建。
			created, err := r.c.CreatePublicKey(ctx, uid, k.Label, k.OpenSSHPublicKey)
			if err != nil {
				r.journal(KindPublicKey, k.ID, "add", false, err.Error())
				return fmt.Errorf("重建公钥: %w", err)
			}
			r.setMapping(KindPublicKey, k.ID, created.ID)
			r.journal(KindPublicKey, k.ID, "add", true, "重建公钥 "+created.ID)
			continue
		}
		if ak.Label != k.Label || normalizeKey(ak.OpenSSHPublicKey) != normalizeKey(k.OpenSSHPublicKey) {
			if _, err := r.c.UpdatePublicKey(ctx, uid, kid, k.Label, k.OpenSSHPublicKey); err != nil {
				r.journal(KindPublicKey, k.ID, "update", false, err.Error())
				return fmt.Errorf("更新公钥: %w", err)
			}
			r.journal(KindPublicKey, k.ID, "update", true, "更新公钥")
		}
	}
	return nil
}

// applyTarget 应用目标（新增/更新）并确保 Host Key 信任。
func (r *applyRun) applyTarget(ctx context.Context, t Target) error {
	req := targetDataRequest{
		Name:        t.Name,
		Description: t.Description,
		Options: WGTargetOptions{
			Kind: "Ssh", Host: t.Host, Port: t.Port, Username: t.Username,
			AllowInsecureAlgos: false,
			Auth:               WGSSHAuth{Kind: "PublicKey"},
		},
		TicketRequestsDisabled: true,
		TicketRequireApproval:  false,
		RequireApproval:        false,
	}
	wid := r.targetMap[t.ID]
	if wid == "" {
		created, err := r.c.CreateTarget(ctx, req)
		if err != nil {
			r.journal(KindTarget, t.ID, "add", false, err.Error())
			return fmt.Errorf("创建目标 %s: %w", t.Name, err)
		}
		r.setMapping(KindTarget, t.ID, created.ID)
		r.journal(KindTarget, t.ID, "add", true, "创建目标 "+created.ID)
		wid = created.ID
	} else if at := r.actual.targets[wid]; targetDiffers(at, t) {
		// 地址变更（含异地址采纳，复查 M5）：先清理旧 host:port 信任条目，
		// 防旧地址被复用时残留旧密钥信任与条目累积，再更新目标。
		if at.Options.Host != t.Host || at.Options.Port != t.Port {
			if err := r.removeKnownHosts(ctx, t.ID, at.Options.Host, at.Options.Port); err != nil {
				return err
			}
		}
		if _, err := r.c.UpdateTarget(ctx, wid, req); err != nil {
			r.journal(KindTarget, t.ID, "update", false, err.Error())
			return fmt.Errorf("更新目标 %s: %w", t.Name, err)
		}
		r.journal(KindTarget, t.ID, "update", true, "更新目标")
	}
	return r.ensureKnownHost(ctx, t)
}

// removeKnownHosts 清理指定 host:port 的全部 Host Key 信任条目（目标地址
// 变更时旧地址清理，复查 M5；404 幂等视为已生效），同步更新内存实际状态。
func (r *applyRun) removeKnownHosts(ctx context.Context, pid, host string, port int) error {
	var kept []WGKnownHost
	for _, kh := range r.actual.knownHosts {
		if kh.Host != host || kh.Port != port {
			kept = append(kept, kh)
			continue
		}
		if err := r.c.DeleteKnownHost(ctx, kh.ID); err != nil && !IsNotFound(err) {
			r.journal(KindTarget, pid, "update", false, err.Error())
			return fmt.Errorf("清理旧地址 Host Key: %w", err)
		}
		r.journal(KindTarget, pid, "update", true, "清理旧地址 Host Key "+kh.ID)
	}
	r.actual.knownHosts = kept
	return nil
}

// ensureKnownHost 确保目标 host:port 的 Host Key 信任与期望一致（缺失则登记，
// 不一致则轮换：先删旧再登记新）。已知主机按 host+port 全局匹配。
func (r *applyRun) ensureKnownHost(ctx context.Context, t Target) error {
	var matched []WGKnownHost
	for _, kh := range r.actual.knownHosts {
		if kh.Host == t.Host && kh.Port == t.Port {
			matched = append(matched, kh)
		}
	}
	exact := false
	for _, kh := range matched {
		if kh.KeyType == t.HostKey.KeyType && kh.KeyBase64 == t.HostKey.KeyBase64 {
			exact = true
		}
	}
	if exact {
		// 清除同 host:port 的冗余/旧密钥（保留期望密钥）。
		for _, kh := range matched {
			if kh.KeyType != t.HostKey.KeyType || kh.KeyBase64 != t.HostKey.KeyBase64 {
				if err := r.c.DeleteKnownHost(ctx, kh.ID); err != nil && !IsNotFound(err) {
					return fmt.Errorf("清理旧 Host Key: %w", err)
				}
				r.journal(KindTarget, t.ID, "update", true, "轮换 Host Key（删旧）")
			}
		}
		return nil
	}
	// 无匹配期望密钥：删除旧条目并登记新密钥。
	for _, kh := range matched {
		if err := r.c.DeleteKnownHost(ctx, kh.ID); err != nil && !IsNotFound(err) {
			return fmt.Errorf("清理旧 Host Key: %w", err)
		}
	}
	if _, err := r.c.AddKnownHost(ctx, t.Host, t.Port, t.HostKey.KeyType, t.HostKey.KeyBase64); err != nil {
		r.journal(KindTarget, t.ID, "add", false, err.Error())
		return fmt.Errorf("登记 Host Key: %w", err)
	}
	r.journal(KindTarget, t.ID, "add", true, "登记 Host Key")
	// 更新内存实际状态（同 host:port 后续目标比对用）。
	r.actual.knownHosts = append(r.actual.knownHosts, WGKnownHost{
		Host: t.Host, Port: t.Port, KeyType: t.HostKey.KeyType, KeyBase64: t.HostKey.KeyBase64,
	})
	return nil
}

// teardownTarget 撤下目标：终止相关活动会话 → 移除 Host Key 信任 → 删除目标。
// Warpgate 删除目标时亦同事务清理 host:port 已知主机并关闭 ticket 准入会话
// （core targets.rs delete）；此处显式终止非 ticket 会话并移除 Host Key，确保
// 撤下完整（设计 §7.4/§9.2）。404 视为已生效（幂等）。
func (r *applyRun) teardownTarget(ctx context.Context, pid, wid string) error {
	t := r.actual.targets[wid]
	// 1. 终止指向该目标的活动会话。
	sessions, err := r.c.ListActiveSessions(ctx)
	if err != nil {
		r.journal(KindTarget, pid, "revoke", false, err.Error())
		return fmt.Errorf("读取活动会话: %w", err)
	}
	for _, s := range sessions {
		for _, ts := range s.TargetSessions {
			if ts.TargetID == wid {
				if err := r.c.CloseSession(ctx, s.ID); err != nil && !IsNotFound(err) {
					r.journal(KindTarget, pid, "revoke", false, err.Error())
					return fmt.Errorf("终止会话 %s: %w", s.ID, err)
				}
				r.journal(KindTarget, pid, "revoke", true, "终止会话 "+s.ID)
				break
			}
		}
	}
	// 2. 移除该目标 host:port 的 Host Key 信任。
	kh, err := r.c.ListKnownHosts(ctx)
	if err != nil {
		r.journal(KindTarget, pid, "revoke", false, err.Error())
		return fmt.Errorf("读取已知主机: %w", err)
	}
	for _, h := range kh {
		if h.Host == t.Options.Host && h.Port == t.Options.Port {
			if err := r.c.DeleteKnownHost(ctx, h.ID); err != nil && !IsNotFound(err) {
				r.journal(KindTarget, pid, "revoke", false, err.Error())
				return fmt.Errorf("移除 Host Key: %w", err)
			}
			r.journal(KindTarget, pid, "revoke", true, "移除 Host Key "+h.ID)
		}
	}
	// 3. 删除目标。
	if err := r.c.DeleteTarget(ctx, wid); err != nil && !IsNotFound(err) {
		r.journal(KindTarget, pid, "revoke", false, err.Error())
		return fmt.Errorf("删除目标: %w", err)
	}
	r.delMapping(KindTarget, pid)
	r.markRevoked(KindTarget, wid)
	r.journal(KindTarget, pid, "revoke", true, "删除目标 "+wid)
	return nil
}

// --- 辅助 ---

func idSet(n int) map[string]bool { return make(map[string]bool, n) }

func (r *applyRun) snapUser(pid string) User {
	for _, u := range r.snap.Users {
		if u.ID == pid {
			return u
		}
	}
	return User{}
}

func (r *applyRun) snapTarget(pid string) Target {
	for _, t := range r.snap.Targets {
		if t.ID == pid {
			return t
		}
	}
	return Target{}
}

// desiredWGRoles 将平台角色 ID 集合翻译为 Warpgate 角色 ID 集合（经映射）。
func (r *applyRun) desiredWGRoles(platformRoles []string) map[string]bool {
	out := idSet(len(platformRoles))
	for _, rid := range platformRoles {
		if wid := r.roleMap[rid]; wid != "" {
			out[wid] = true
		}
	}
	return out
}

// keyOwner 返回公钥平台标识所属用户平台标识（遍历快照）。
func (r *applyRun) keyOwner(keyPID string) string {
	for _, u := range r.snap.Users {
		for _, k := range u.PublicKeys {
			if k.ID == keyPID {
				return u.ID
			}
		}
	}
	return ""
}

// keyOwnerWG 在实际状态中定位持有某 Warpgate 公钥的用户 ID（撤销时找属主）。
func (r *applyRun) keyOwnerWG(kid string) string {
	for uid, keys := range r.actual.userKeys {
		if keyExists(keys, kid) {
			return uid
		}
	}
	return ""
}

// snapKeyDesired 判定用户下某公钥是否仍期望。
func (r *applyRun) snapKeyDesired(userPID, keyPID string) bool {
	u := r.snapUser(userPID)
	for _, k := range u.PublicKeys {
		if k.ID == keyPID {
			return true
		}
	}
	return false
}

// targetDiffers 判定实际目标与期望是否不一致（名称/描述/地址/账户/认证）。
// 安全配置固定值纳入比对（复查 M7，规格 §2/§5）：auth 须 PublicKey 且
// key_id 空（默认节点 Client Key）、allow_insecure_algos=false、
// ticket_requests_disabled=true、ticket_require_approval=false、
// require_approval=false；外部改动或更新谎报均触发更新/核验失败。
func targetDiffers(at WGTarget, t Target) bool {
	return at.Name != t.Name || at.Description != t.Description ||
		at.Options.Host != t.Host || at.Options.Port != t.Port ||
		at.Options.Username != t.Username ||
		at.Options.Auth.Kind != "PublicKey" || at.Options.Auth.KeyID != "" ||
		at.Options.AllowInsecureAlgos ||
		!at.TicketRequestsDisabled || at.TicketRequireApproval || at.RequireApproval
}
