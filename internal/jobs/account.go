package jobs

import (
	"errors"
	"regexp"
	"strings"

	"github.com/turingkeystone/fornax/internal/store"
)

// Linux 账户映射受理接入（F12-fix，设计 §7.1）：instance_create 受理时
// 分配/复用 (节点, 用户) 账户映射（与任务/期望变更同事务），用户名合法性
// 在受理层校验（POSIX 规则 + 系统保留名），数字 ID 段与冲突规则见
// docs/specs/F12-fix-enrichment.md。Executor 执行前按同一规则复核
//（internal/executor validateAccount，F12 规格 §6）——两处清单须同步。

// 用户名校验（shadow-utils 惯例：小写字母/数字/_/-，1–32 字符；
// 含大写/@/./空白/shell 元字符等一律拒绝，不做静默转换）。
var usernameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// 系统保留账户名（固定清单，与 Executor F12 §6 同款；systemd-* 前缀另行拒绝）。
var reservedUsernames = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"games": true, "man": true, "lp": true, "mail": true, "news": true,
	"uucp": true, "proxy": true, "www-data": true, "backup": true, "list": true,
	"irc": true, "gnats": true, "nobody": true, "nogroup": true, "sshd": true,
	"messagebus": true, "_apt": true, "systemd-network": true, "systemd-resolve": true,
	"systemd-timesync": true, "uuidd": true, "dnsmasq": true, "pollinate": true,
}

// validateUsername 校验 ZITADEL 原始用户名能否作为节点 Linux 账户名。
// 非法 → invalid_username（400）；保留名 → reserved_username（409）。
func validateUsername(username string) *Error {
	if !usernameRE.MatchString(username) {
		return errf(ErrInvalid, "invalid_username", "用户名不符合 POSIX 账户名规则: %q", username)
	}
	if reservedUsernames[username] || strings.HasPrefix(username, "systemd-") {
		return errf(ErrPrecondition, "reserved_username", "系统保留用户名: %q", username)
	}
	return nil
}

// mapAccountError 把账户分配存储错误映射为受理业务错误（apply 回调内
// 返回，经 EnqueueJobWithApply 包装后由 mapStoreError 还原种类）。
func mapAccountError(err error) error {
	switch {
	case errors.Is(err, store.ErrUsernameConflict):
		return errf(ErrConflict, "username_conflict", "同节点用户名已被其他用户占用: %v", err)
	case errors.Is(err, store.ErrAccountIDExhausted):
		return errf(ErrPrecondition, "account_id_exhausted", "节点账户数字 ID 段耗尽: %v", err)
	default:
		return err
	}
}
