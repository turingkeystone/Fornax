package adapter

import (
	"context"
	"testing"
)

// 快照校验 fail-closed（缺失字段/重复标识/未定义角色引用/非法端口/host:port 重复）。
func TestSnapshotValidate(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Snapshot)
	}{
		{"空用户标识", func(s *Snapshot) { s.Users[0].ID = "" }},
		{"空用户名", func(s *Snapshot) { s.Users[0].Username = "" }},
		{"重复用户标识", func(s *Snapshot) { s.Users[1].ID = s.Users[0].ID }},
		{"重复角色标识", func(s *Snapshot) { s.Roles[1].ID = s.Roles[0].ID }},
		{"未定义角色引用", func(s *Snapshot) { s.Users[0].Roles = []string{"nope"} }},
		{"空公钥材料", func(s *Snapshot) { s.Users[0].PublicKeys[0].OpenSSHPublicKey = "" }},
		{"非法端口", func(s *Snapshot) { s.Targets[0].Port = 0 }},
		{"空 host_key", func(s *Snapshot) { s.Targets[0].HostKey.KeyBase64 = "" }},
		{"重复目标名", func(s *Snapshot) {
			s.Targets = append(s.Targets, Target{ID: "t2", Name: "inst-1", Host: "10.0.0.8", Port: 22, Username: "x", HostKey: HostKey{KeyType: "ssh-ed25519", KeyBase64: "Z"}})
		}},
		{"重复 host:port", func(s *Snapshot) {
			s.Targets = append(s.Targets, Target{ID: "t2", Name: "inst-2", Host: "10.0.0.2", Port: 22, Username: "x", HostKey: HostKey{KeyType: "ssh-ed25519", KeyBase64: "Z"}})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSnapshot()
			tc.mut(&s)
			if err := s.Validate(); err == nil {
				t.Fatalf("%s 应校验失败", tc.name)
			}
		})
	}
	// 合法快照通过。
	s := baseSnapshot()
	if err := s.Validate(); err != nil {
		t.Fatalf("合法快照应通过: %v", err)
	}
}

// 非法快照应用 fail-closed（不登记版本）。
func TestApplyInvalidSnapshot(t *testing.T) {
	f := newFakeWarpgate(testToken)
	defer f.close()
	a := newTestAdapter(t, f, nil)
	ctx := context.Background()
	if res := a.ApplySnapshot(ctx, 1, []byte("{not-json")); res.Error == "" || res.Verified {
		t.Fatalf("非法 JSON 应拒绝: %+v", res)
	}
	if res := a.ApplySnapshot(ctx, 1, []byte(`{"version":1,"users":[{"id":"","username":"x"}]}`)); res.Error == "" {
		t.Fatalf("校验失败应拒绝: %+v", res)
	}
	st, _ := a.store.ApplyState()
	if st.AppliedVersion != 0 {
		t.Fatalf("非法快照不应登记版本: %+v", st)
	}
}
