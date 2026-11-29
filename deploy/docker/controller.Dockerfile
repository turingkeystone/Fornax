# syntax=docker/dockerfile:1
# F21 自研镜像 fornax-controller（设计 §10.5 四镜像清单；规格 docs/specs/F21-cicd.md）。
# 双二进制：controller + worker 同镜像（F19 契约 §2.2，worker 服务换入口复用）。
# 面板静态资源内嵌：node 阶段构建 web/ 产物，Go 阶段经 go:embed 嵌入 controller
# 二进制（F19 入口形态变更，无独立 web 镜像）。
# 构建：docker build -f deploy/docker/controller.Dockerfile \
#   --build-arg VERSION=v0.1.0 --build-arg COMMIT=<sha> --build-arg DATE=<RFC3339> -t fornax-controller:dev .
# 运行阶段选 alpine（非 distroless）：compose healthcheck 需 busybox wget（F19 §2.2 契约）。

# 前端构建阶段（musl：lockfile 已含 rolldown/lightningcss linux-x64-musl 绑定）。
FROM node:26.13.1-alpine3.24 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27.4-alpine3.24 AS build
ENV CGO_ENABLED=0
WORKDIR /src
# 依赖层先行缓存（go.mod/go.sum 不变时免重复下载）。
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
# 前端产物注入内嵌目录（internal/webui/dist，go:embed all:dist）；
# 本地产物已被 .dockerignore 排除，镜像内以本阶段构建结果为准。
COPY --from=web /web/dist/ internal/webui/dist/
# buildinfo 注入位（internal/buildinfo）：Version/Commit/Date。
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
RUN go build -trimpath -ldflags "-s -w \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Version=${VERSION} \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Commit=${COMMIT} \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Date=${DATE}" \
      -o /out/controller ./cmd/controller \
 && go build -trimpath -ldflags "-s -w \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Version=${VERSION} \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Commit=${COMMIT} \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Date=${DATE}" \
      -o /out/worker ./cmd/worker

FROM alpine:3.24.4
# ca-certificates：controller 经系统根池核验 ZITADEL 公共 CA 证书（F19 手册「公共 CA
# 默认信任」前提）；自签场景另按 F19 §10 注入 CA。apk 包版本随 alpine 基底滚动，
# 基底已钉精确 tag，故不钉包版本。
# hadolint ignore=DL3018
RUN apk add --no-cache ca-certificates \
 && addgroup -g 1000 fornax && adduser -u 1000 -G fornax -D -H fornax
COPY --from=build /out/controller /usr/local/bin/controller
COPY --from=build /out/worker /usr/local/bin/worker
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/controller"]
