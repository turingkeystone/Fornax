package adapter

import (
	"context"
	"fmt"
	"strings"
)

// 逐项核验（设计 §9.2：实际核验通过后才登记已应用版本）。重新读取 Warpgate
// 实际配置，与期望快照逐项比对（用户/公钥/目标/角色/授权关系/Host Key），
// 并确认不再期望的平台对象已撤下。任一不符 → 核验失败，不登记版本。

// verify 重新读取实际配置并逐项核验期望已生效。
func (r *applyRun) verify(ctx context.Context) error {
	actual, err := readActual(ctx, r.c)
	if err != nil {
		return fmt.Errorf("adapter: 核验读取实际配置: %w", err)
	}
	var bad []string

	// 角色。
	for _, role := range r.snap.Roles {
		wid := r.roleMap[role.ID]
		ar, ok := actual.roles[wid]
		if !ok {
			bad = append(bad, "角色未生效: "+role.Name)
			continue
		}
		if ar.Name != role.Name {
			bad = append(bad, "角色名称不符: "+role.Name)
		}
	}
	// 用户 + 公钥 + 用户角色授权。
	for _, u := range r.snap.Users {
		wid := r.userMap[u.ID]
		au, ok := actual.users[wid]
		if !ok {
			bad = append(bad, "用户未生效: "+u.Username)
			continue
		}
		if au.Username != u.Username {
			bad = append(bad, "用户名称不符: "+u.Username)
		}
		for _, k := range u.PublicKeys {
			kid := r.keyMap[k.ID]
			found := false
			for _, ak := range actual.userKeys[wid] {
				if ak.ID == kid && normalizeKey(ak.OpenSSHPublicKey) == normalizeKey(k.OpenSSHPublicKey) {
					found = true
					break
				}
			}
			if !found {
				bad = append(bad, "用户 "+u.Username+" 公钥未生效: "+k.ID)
			}
		}
		if !setEqual(r.desiredWGRoles(u.Roles), actual.userRoles[wid]) {
			bad = append(bad, "用户 "+u.Username+" 角色授权不符")
		}
	}
	// 目标 + Host Key + 目标角色授权。
	for _, t := range r.snap.Targets {
		wid := r.targetMap[t.ID]
		at, ok := actual.targets[wid]
		if !ok {
			bad = append(bad, "目标未生效: "+t.Name)
			continue
		}
		if targetDiffers(at, t) {
			bad = append(bad, "目标配置不符: "+t.Name)
		}
		khFound := false
		for _, kh := range actual.knownHosts {
			if kh.Host == t.Host && kh.Port == t.Port &&
				kh.KeyType == t.HostKey.KeyType && kh.KeyBase64 == t.HostKey.KeyBase64 {
				khFound = true
				break
			}
		}
		if !khFound {
			bad = append(bad, "目标 "+t.Name+" Host Key 信任未生效")
		}
		if !setEqual(r.desiredWGRoles(t.Roles), actual.targetRoles[wid]) {
			bad = append(bad, "目标 "+t.Name+" 角色授权不符")
		}
	}
	// 不再期望的平台对象应已撤下（复查 M3）：revoke 已将撤销对象移出映射，
	// 按本次运行登记的撤销清单（种类 + Warpgate ID）逐项核对重新读取的实际
	// 状态，DELETE 谎报（204 但对象仍在）/核验前外部重建均可见。
	for _, rv := range r.revoked {
		switch rv.kind {
		case KindUser:
			if _, ok := actual.users[rv.wid]; ok {
				bad = append(bad, "用户未撤下: "+rv.wid)
			}
		case KindRole:
			if _, ok := actual.roles[rv.wid]; ok {
				bad = append(bad, "角色未撤下: "+rv.wid)
			}
		case KindTarget:
			if _, ok := actual.targets[rv.wid]; ok {
				bad = append(bad, "目标未撤下: "+rv.wid)
			}
		case KindPublicKey:
			if r.keyOwnerWG2(actual, rv.wid) != "" {
				bad = append(bad, "公钥未撤下: "+rv.wid)
			}
		}
	}

	if len(bad) > 0 {
		return fmt.Errorf("adapter: 核验失败（不登记版本）: %s", strings.Join(bad, "; "))
	}
	return nil
}

// keyOwnerWG2 在给定实际状态中定位持有某公钥的用户 ID。
func (r *applyRun) keyOwnerWG2(actual *actualState, kid string) string {
	for uid, keys := range actual.userKeys {
		if keyExists(keys, kid) {
			return uid
		}
	}
	return ""
}

// setEqual 判定期望 Warpgate 角色 ID 集合与实际列表相等（忽略顺序/重复）。
func setEqual(want map[string]bool, got []string) bool {
	gotSet := idSet(len(got))
	for _, id := range got {
		gotSet[id] = true
	}
	if len(want) != len(gotSet) {
		return false
	}
	for id := range want {
		if !gotSet[id] {
			return false
		}
	}
	return true
}
