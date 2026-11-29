// Package webui 将面板构建产物内嵌进 controller 二进制（go:embed），
// 以 SPA 方式服务静态资源（F19 入口形态变更：去除独立 web 容器，
// controller 一个进程同时提供管理 API 与面板）。
//
// dist/ 仅在镜像构建或 make web-embed 时填充真实产物；仓库只入库
// .gitkeep 占位，保证没有前端产物时 Go 构建仍通过（CI 的 Go job 不装 node）。
package webui

import "embed"

// distFS 内嵌 dist 目录全部内容（all: 前缀含 .gitkeep 等点文件；
// 点文件由 handler 一律 404 不对外服务，_ 开头的 vite chunk 正常服务）。
//
//go:embed all:dist
var distFS embed.FS
