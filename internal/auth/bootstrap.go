package auth

import (
	"fmt"
	"net/url"
	"strings"
)

// 首任平台管理员自举（F19-fix，设计 §2.2）。
//
// 安全语义：BootstrapAdminSubjects 是**部署期信任根**——仅部署管理员可设置
// （经环境变量/flag 注入，与数据库口令同级保管）。登录回调 upsert 用户后，
// 若 (issuer, subject) 命中清单且尚无 platform_admin 授权，则同事务授予
// platform_admin（平台作用域）并写 bootstrap_admin 审计事件（存储层
// store.BootstrapPlatformAdmin）。幂等：已有授权不重复授予；清单为空不生效；
// 配置变更重启生效（NewHandler 启动时解析一次）。
//
// 授予后从配置移除**不影响**已授予授权；撤销走正常授权管理 API。
// 注意：若撤销授权时清单仍含该身份，其下次登录会再次自举授予——
// 撤销前须先从清单移除并重启（部署手册说明）。

// BootstrapAdminEntry 是自举清单的一条：Subject 必填；Issuer 为空表示
// 不限定签发方（匹配任意 issuer），非空时须与登录身份的 issuer 精确一致。
type BootstrapAdminEntry struct {
	Issuer  string
	Subject string
}

// ParseBootstrapAdmins 解析逗号分隔的自举清单（FNX_BOOTSTRAP_ADMIN_SUBJECTS）。
// 条目为 "subject" 或 "issuer|subject"（issuer 限定形式，issuer 须为绝对
// http(s) URL）。空白条目跳过（容忍尾逗号与空格）；空串返回 nil（清单为空
// 不生效）。非法条目返回错误（启动失败），错误只含条目序号与原因，不含取值。
func ParseBootstrapAdmins(raw string) ([]BootstrapAdminEntry, error) {
	var entries []BootstrapAdminEntry
	for i, seg := range strings.Split(raw, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		e := BootstrapAdminEntry{Subject: seg}
		if issuer, subject, found := strings.Cut(seg, "|"); found {
			e.Issuer = strings.TrimSpace(issuer)
			e.Subject = strings.TrimSpace(subject)
			if e.Issuer == "" || e.Subject == "" {
				return nil, fmt.Errorf("auth: BootstrapAdminSubjects 第 %d 条 issuer|subject 两段均不能为空", i+1)
			}
			if strings.Contains(e.Subject, "|") {
				return nil, fmt.Errorf("auth: BootstrapAdminSubjects 第 %d 条只能含一个 | 分隔符", i+1)
			}
			u, err := url.Parse(e.Issuer)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, fmt.Errorf("auth: BootstrapAdminSubjects 第 %d 条 issuer 必须为绝对 http(s) URL", i+1)
			}
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// matches 判定登录身份 (issuer, subject) 是否命中本条目。
func (e BootstrapAdminEntry) matches(issuer, subject string) bool {
	if e.Subject != subject {
		return false
	}
	return e.Issuer == "" || e.Issuer == issuer
}

// bootstrapAdminMatches 判定登录身份是否命中自举清单（空清单恒不命中）。
func (h *Handler) bootstrapAdminMatches(issuer, subject string) bool {
	for _, e := range h.bootstrapAdmins {
		if e.matches(issuer, subject) {
			return true
		}
	}
	return false
}
