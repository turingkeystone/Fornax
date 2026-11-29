package adapter

import (
	"encoding/json"
	"fmt"
	"strings"
)

// SSH 期望快照结构（设计 §9.2：用户、公钥、实例目标、登录账户、Host Key、
// 角色与授权关系）。F08 SSHApply.snapshot(bytes) 承载本结构 JSON；Controller
// 生成（F15），Adapter 解析应用（F14）。授权关系内嵌：User.Roles 为用户获授
// 角色 ID，Target.Roles 为目标允许角色 ID（平台角色标识，经对象映射翻译为
// Warpgate 角色 ID）。节点 SSH Client Key 私钥由 Warpgate 持有（部署期 F20
// 导入/生成），目标认证用 PublicKey 默认密钥，快照不携带私钥。

// Snapshot 为每节点完整 SSH 期望快照。
type Snapshot struct {
	// Version 为期望配置版本（与 SSHApply.version 一致，自包含冗余便于核验）。
	Version int64    `json:"version"`
	Users   []User   `json:"users"`
	Roles   []Role   `json:"roles"`
	Targets []Target `json:"targets"`
}

// User 为平台用户期望（映射 Warpgate 用户 + 公钥 + 角色授权）。
type User struct {
	// ID 为平台用户稳定内部标识（对象映射键）。
	ID          string      `json:"id"`
	Username    string      `json:"username"`
	Description string      `json:"description,omitempty"`
	PublicKeys  []PublicKey `json:"public_keys"`
	// Roles 为获授平台角色 ID 列表（授权关系）。
	Roles []string `json:"roles"`
}

// PublicKey 为用户公钥期望（映射 Warpgate 公钥凭据）。
type PublicKey struct {
	// ID 为平台公钥稳定标识（对象映射键）。
	ID               string `json:"id"`
	Label            string `json:"label"`
	OpenSSHPublicKey string `json:"openssh_public_key"`
}

// Role 为平台访问角色期望（映射 Warpgate 角色）。
type Role struct {
	// ID 为平台角色稳定标识（对象映射键）。
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Target 为实例 SSH 目标期望（映射 Warpgate SSH 目标 + Host Key 信任 + 角色）。
type Target struct {
	// ID 为平台实例稳定标识（对象映射键）。
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Host/Port 为 LXC 节点内部地址（设计 §8）。
	Host string `json:"host"`
	Port int    `json:"port"`
	// Username 为容器内登录 Linux 账户（设计 §7.1/§9.1）。
	Username string `json:"username"`
	// HostKey 为 LXC Host 公钥（Executor 可信读取，登记 Warpgate 验证目标）。
	HostKey HostKey `json:"host_key"`
	// Roles 为允许访问的平台角色 ID 列表（授权关系）。
	Roles []string `json:"roles"`
}

// HostKey 为 LXC Host 公钥（OpenSSH 格式拆分：key_type + base64 主体）。
type HostKey struct {
	KeyType   string `json:"key_type"`
	KeyBase64 string `json:"key_base64"`
}

// ParseSnapshot 解析快照 JSON（非法 → 错误，fail-closed）。
func ParseSnapshot(raw []byte) (*Snapshot, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("adapter: SSH 快照为空")
	}
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("adapter: SSH 快照 JSON 非法: %w", err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Validate 校验快照完整性与标识唯一性（fail-closed：缺失必需字段/重复标识/
// 引用未定义角色拒绝）。
func (s *Snapshot) Validate() error {
	roleIDs := make(map[string]bool, len(s.Roles))
	for i := range s.Roles {
		r := &s.Roles[i]
		if r.ID == "" || r.Name == "" {
			return fmt.Errorf("adapter: 角色[%d] 缺少 id/name", i)
		}
		if roleIDs[r.ID] {
			return fmt.Errorf("adapter: 角色 id 重复: %s", r.ID)
		}
		roleIDs[r.ID] = true
	}
	userIDs := make(map[string]bool, len(s.Users))
	// 公钥平台 ID 为快照级全局唯一（复查 M4：跨用户重复会致映射互踩与
	// Warpgate 侧重复创建凭据，须 fail-closed 拒绝）。
	keyIDs := make(map[string]bool)
	for i := range s.Users {
		u := &s.Users[i]
		if u.ID == "" || u.Username == "" {
			return fmt.Errorf("adapter: 用户[%d] 缺少 id/username", i)
		}
		if userIDs[u.ID] {
			return fmt.Errorf("adapter: 用户 id 重复: %s", u.ID)
		}
		userIDs[u.ID] = true
		for j := range u.PublicKeys {
			k := &u.PublicKeys[j]
			if k.ID == "" || k.OpenSSHPublicKey == "" {
				return fmt.Errorf("adapter: 用户 %s 公钥[%d] 缺少 id/openssh_public_key", u.ID, j)
			}
			if keyIDs[k.ID] {
				return fmt.Errorf("adapter: 公钥 id 重复（快照级全局唯一）: %s", k.ID)
			}
			keyIDs[k.ID] = true
		}
		for _, rid := range u.Roles {
			if !roleIDs[rid] {
				return fmt.Errorf("adapter: 用户 %s 引用未定义角色: %s", u.ID, rid)
			}
		}
	}
	targetIDs := make(map[string]bool, len(s.Targets))
	targetNames := make(map[string]bool, len(s.Targets))
	targetAddrs := make(map[string]bool, len(s.Targets))
	for i := range s.Targets {
		t := &s.Targets[i]
		if t.ID == "" || t.Name == "" {
			return fmt.Errorf("adapter: 目标[%d] 缺少 id/name", i)
		}
		if t.Host == "" || t.Username == "" {
			return fmt.Errorf("adapter: 目标 %s 缺少 host/username", t.ID)
		}
		if t.Port <= 0 || t.Port > 65535 {
			return fmt.Errorf("adapter: 目标 %s 端口非法: %d", t.ID, t.Port)
		}
		if t.HostKey.KeyType == "" || t.HostKey.KeyBase64 == "" {
			return fmt.Errorf("adapter: 目标 %s 缺少 host_key", t.ID)
		}
		if targetIDs[t.ID] {
			return fmt.Errorf("adapter: 目标 id 重复: %s", t.ID)
		}
		targetIDs[t.ID] = true
		if targetNames[t.Name] {
			return fmt.Errorf("adapter: 目标名称重复: %s", t.Name)
		}
		targetNames[t.Name] = true
		// host:port 唯一（KnownHost 按 host+port 全局匹配，共享会相互影响信任）。
		addr := fmt.Sprintf("%s:%d", t.Host, t.Port)
		if targetAddrs[addr] {
			return fmt.Errorf("adapter: 目标 host:port 重复: %s", addr)
		}
		targetAddrs[addr] = true
		for _, rid := range t.Roles {
			if !roleIDs[rid] {
				return fmt.Errorf("adapter: 目标 %s 引用未定义角色: %s", t.ID, rid)
			}
		}
	}
	return nil
}

// normalizeKey 规整 OpenSSH 公钥文本（去首尾空白，便于比对）。
func normalizeKey(k string) string { return strings.TrimSpace(k) }
