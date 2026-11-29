package adapter

import (
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := openStore(t.TempDir() + "/adapter.db")
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// 对象映射 upsert/读取/反向/删除。
func TestStoreMappings(t *testing.T) {
	s := newTestStore(t)
	if err := s.SaveMapping(KindUser, "u1", "wg-1"); err != nil {
		t.Fatalf("SaveMapping: %v", err)
	}
	if err := s.SaveMapping(KindUser, "u1", "wg-2"); err != nil { // 覆盖
		t.Fatalf("SaveMapping 覆盖: %v", err)
	}
	m, _ := s.Mappings(KindUser)
	if m["u1"] != "wg-2" {
		t.Fatalf("映射应覆盖为 wg-2: %v", m)
	}
	rev, _ := s.ReverseMappings(KindUser)
	if rev["wg-2"] != "u1" {
		t.Fatalf("反向映射不符: %v", rev)
	}
	if _, ok := rev["wg-1"]; ok {
		t.Fatalf("旧反向映射应清除: %v", rev)
	}
	if err := s.DeleteMapping(KindUser, "u1"); err != nil {
		t.Fatalf("DeleteMapping: %v", err)
	}
	m, _ = s.Mappings(KindUser)
	if len(m) != 0 {
		t.Fatalf("映射应删除: %v", m)
	}
}

// 版本登记单调推进 + 失败保留既有版本 + 最后有效快照保存。
func TestStoreVersionState(t *testing.T) {
	s := newTestStore(t)
	st, _ := s.ApplyState()
	if st.AppliedVersion != 0 || st.LastValidVersion != 0 {
		t.Fatalf("初始版本应为 0: %+v", st)
	}
	if err := s.SaveApplied(3, []byte("snap-3"), time.Now()); err != nil {
		t.Fatalf("SaveApplied: %v", err)
	}
	st, _ = s.ApplyState()
	if st.AppliedVersion != 3 || st.LastValidVersion != 3 || string(st.LastValidSnapshot) != "snap-3" || st.AppliedAt.IsZero() {
		t.Fatalf("登记不符: %+v", st)
	}
	// 失败：不推进版本，记录错误，保留最后有效快照。
	if err := s.SaveFailure("boom"); err != nil {
		t.Fatalf("SaveFailure: %v", err)
	}
	st, _ = s.ApplyState()
	if st.AppliedVersion != 3 || st.LastValidVersion != 3 || st.LastError != "boom" || string(st.LastValidSnapshot) != "snap-3" {
		t.Fatalf("失败应保持版本与快照: %+v", st)
	}
	// 再次成功清空错误。
	if err := s.SaveApplied(4, []byte("snap-4"), time.Now()); err != nil {
		t.Fatalf("SaveApplied 4: %v", err)
	}
	st, _ = s.ApplyState()
	if st.AppliedVersion != 4 || st.LastError != "" {
		t.Fatalf("成功应推进并清空错误: %+v", st)
	}
}

// 应用流水按序落库与读取。
func TestStoreJournal(t *testing.T) {
	s := newTestStore(t)
	for i, action := range []string{"revoke", "add", "register"} {
		if err := s.Journal(JournalEntry{Version: 7, Step: string(rune('a' + i)), ObjectKind: KindUser, PlatformID: "u1", Action: action, OK: true}); err != nil {
			t.Fatalf("Journal: %v", err)
		}
	}
	entries, err := s.JournalEntries(7)
	if err != nil {
		t.Fatalf("JournalEntries: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("应 3 条流水，得 %d", len(entries))
	}
	if entries[0].Action != "revoke" || entries[2].Action != "register" {
		t.Fatalf("流水顺序不符: %+v", entries)
	}
	other, _ := s.JournalEntries(8)
	if len(other) != 0 {
		t.Fatalf("其他版本应无流水: %+v", other)
	}
}
