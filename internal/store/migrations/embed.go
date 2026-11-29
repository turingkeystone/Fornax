// Package migrations 以 embed.FS 提供 goose SQL 迁移（F02 数据模型、F03 会话），
// 随二进制分发（设计 §2.1/§2.3）。
package migrations

import "embed"

// FS 包含全部按版本号命名的 goose SQL 迁移文件。
//
//go:embed *.sql
var FS embed.FS
