// Package buildinfo 保存构建时注入的版本信息。
//
// Version、Commit、Date 为链接器注入位，构建时通过 -ldflags -X 覆盖，例如：
//
//	go build -ldflags "-X github.com/turingkeystone/fornax/internal/buildinfo.Version=v0.1.0" ./cmd/...
//
// 未注入时保留开发构建默认值。
package buildinfo

import "fmt"

// 构建信息变量（ldflags -X 注入位）。
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String 返回单行构建信息，供各二进制入口的 -version 输出使用。
func String() string {
	return fmt.Sprintf("version=%s commit=%s date=%s", Version, Commit, Date)
}
