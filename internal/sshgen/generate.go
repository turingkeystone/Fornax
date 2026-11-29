package sshgen

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/turingkeystone/fornax/internal/adapter"
	"github.com/turingkeystone/fornax/internal/store"
)

// 快照生成（设计 §9.2：Controller 为每节点生成完整 SSH 期望快照）。
// 输入：实例 ssh 授权（grants）× 用户有效公钥（user_ssh_keys）× 实例
// 目标候选（running/stopped + SSH 地址 + Host Key + 账户映射）。
// 确定性：全部集合按平台 ID 排序；Host Key 按固定算法优先级选取；
// 角色为按实例合成的确定性 UUIDv5（同一实例同一角色 ID）。
// 输出经 adapter.Validate fail-closed 校验后落库（版本单调，F14 同一契约）。

// lxcSSHPort 为 LXC 内 OpenSSH 服务端口（设计 §7.1 受管 sshd 默认端口）。
const lxcSSHPort = 22

// roleNamespace 为合成角色 UUIDv5 的固定命名空间（本仓库专用，勿变更）。
var roleNamespace = uuid.MustParse("8e1d4a7c-3b5f-4e9a-9c21-6f0a2b4c8d1e")

// targetRoleID 合成实例访问角色的稳定平台标识（UUIDv5，确定性）。
func targetRoleID(instanceID uuid.UUID) uuid.UUID {
	return uuid.NewSHA1(roleNamespace, []byte("ssh-target:"+instanceID.String()))
}

// hostKeyPriority 为 Host Key 算法选取优先级（越小越优先；ed25519 首选）。
var hostKeyPriority = map[string]int{
	"ssh-ed25519":         0,
	"ecdsa-sha2-nistp256": 1,
	"ecdsa-sha2-nistp384": 2,
	"ecdsa-sha2-nistp521": 3,
	"ssh-rsa":             4,
}

// build 生成节点完整期望快照。excludeInstance 非 Nil 时撤下该目标
// （破坏性前置撤权：删除/重建分发前，设计 §7.4/§9.2）。
func (s *Service) build(ctx context.Context, nodeID, excludeInstance uuid.UUID) (*adapter.Snapshot, error) {
	rows, err := s.st.SSHTargetRows(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	grants, err := s.st.SSHGrantsByNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	grantees := make(map[uuid.UUID][]uuid.UUID)
	for _, g := range grants {
		grantees[g.InstanceID] = append(grantees[g.InstanceID], g.UserID)
	}

	snap := &adapter.Snapshot{
		Version: 0, // 落库时由 store 写回实际版本（内容比较忽略 version）
		Users:   []adapter.User{},
		Roles:   []adapter.Role{},
		Targets: []adapter.Target{},
	}
	userRoles := make(map[uuid.UUID][]string)
	usedNames := make(map[string]bool)

	for _, row := range rows {
		if row.InstanceID == excludeInstance {
			continue
		}
		// 账户映射缺失 → 目标不可登录，fail-closed 跳过（就绪判定报 account_missing）。
		if row.AccountUsername == "" {
			continue
		}
		keys, err := s.st.ActiveInstanceHostKeys(ctx, row.InstanceID)
		if err != nil {
			return nil, err
		}
		hostKey, ok := selectHostKey(keys)
		if !ok {
			continue // Host Key 未登记 → 目标不进快照（就绪判定报 host_key_missing）
		}
		name := targetName(row.Name, row.InstanceID, usedNames)
		usedNames[name] = true

		var roleIDs []string
		users := grantees[row.InstanceID]
		slices.SortFunc(users, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
		users = slices.Compact(users)
		if len(users) > 0 {
			rid := targetRoleID(row.InstanceID).String()
			snap.Roles = append(snap.Roles, adapter.Role{
				ID:          rid,
				Name:        "ssh-" + row.InstanceID.String(),
				Description: "SSH access to instance " + row.Name,
			})
			roleIDs = []string{rid}
			for _, uid := range users {
				userRoles[uid] = append(userRoles[uid], rid)
			}
		}
		snap.Targets = append(snap.Targets, adapter.Target{
			ID:       row.InstanceID.String(),
			Name:     name,
			Host:     row.SSHAddress,
			Port:     lxcSSHPort,
			Username: row.AccountUsername,
			HostKey:  hostKey,
			Roles:    roleIDs,
		})
	}

	// 用户与公钥：仅纳入在 included 目标上持有 ssh 授权的用户。
	userIDs := make([]uuid.UUID, 0, len(userRoles))
	for uid := range userRoles {
		userIDs = append(userIDs, uid)
	}
	slices.SortFunc(userIDs, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	users, err := s.st.UsersByIDs(ctx, userIDs)
	if err != nil {
		return nil, err
	}
	pubKeys, err := s.st.ActiveUserSSHKeys(ctx, userIDs)
	if err != nil {
		return nil, err
	}
	keysByUser := make(map[uuid.UUID][]adapter.PublicKey)
	for _, k := range pubKeys {
		keysByUser[k.UserID] = append(keysByUser[k.UserID], adapter.PublicKey{
			ID:               k.ID.String(),
			Label:            k.Comment,
			OpenSSHPublicKey: k.PublicKey,
		})
	}
	for _, u := range users {
		roles := userRoles[u.ID]
		slices.Sort(roles)
		pk := keysByUser[u.ID]
		if pk == nil {
			pk = []adapter.PublicKey{}
		}
		snap.Users = append(snap.Users, adapter.User{
			ID:         u.ID.String(),
			Username:   u.Username,
			PublicKeys: pk,
			Roles:      roles,
		})
	}

	// 确定性排序（用户/公钥/角色/目标均按平台 ID；角色引用列表已排序）。
	slices.SortFunc(snap.Users, func(a, b adapter.User) int { return strings.Compare(a.ID, b.ID) })
	for i := range snap.Users {
		slices.SortFunc(snap.Users[i].PublicKeys, func(a, b adapter.PublicKey) int { return strings.Compare(a.ID, b.ID) })
	}
	slices.SortFunc(snap.Roles, func(a, b adapter.Role) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(snap.Targets, func(a, b adapter.Target) int { return strings.Compare(a.ID, b.ID) })

	if err := snap.Validate(); err != nil {
		return nil, fmt.Errorf("sshgen: 生成快照非法: %w", err)
	}
	return snap, nil
}

// targetName 生成节点内唯一的目标名：优先实例名；与已用名冲突时追加
// 实例 ID 前 8 位；消歧名仍被占用（构造名碰撞，复查 M3）时追加完整 ID，
// 再碰撞递增后缀直至唯一（确定性：目标按 ID 序处理，同输入同输出）。
func targetName(instName string, instID uuid.UUID, used map[string]bool) string {
	if !used[instName] {
		return instName
	}
	short := instName + "-" + instID.String()[:8]
	if !used[short] {
		return short
	}
	name := instName + "-" + instID.String()
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s-%s-%d", instName, instID.String(), i)
	}
	return name
}

// selectHostKey 按固定优先级选取实例 Host Key 并拆分为 OpenSSH 类型 + base64。
// 无可用密钥返回 false；非法密钥行跳过（fail-closed 不纳入快照）。
func selectHostKey(keys []store.InstanceHostKey) (adapter.HostKey, bool) {
	best := -1
	var out adapter.HostKey
	for _, k := range keys {
		prio, ok := hostKeyPriority[k.Algorithm]
		if !ok {
			continue
		}
		fields := strings.Fields(k.PublicKey)
		if len(fields) < 2 || fields[0] != k.Algorithm {
			continue
		}
		if _, err := base64.StdEncoding.DecodeString(fields[1]); err != nil {
			continue
		}
		if best == -1 || prio < best {
			best = prio
			out = adapter.HostKey{KeyType: fields[0], KeyBase64: fields[1]}
		}
	}
	return out, best != -1
}

// marshalSnapshot 序列化快照（确定性结构 → 确定性 JSON）。
func marshalSnapshot(snap *adapter.Snapshot) ([]byte, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("sshgen: 序列化快照: %w", err)
	}
	return raw, nil
}
