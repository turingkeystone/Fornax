# syntax=docker/dockerfile:1
# F21 自研镜像 fornax-gateway-agent（设计 §10.5；规格 docs/specs/F21-cicd.md）。
# 运行阶段选 alpine（非 distroless）：compose healthcheck 需 coreutils test（F20 §8 契约，
# busybox 提供 test -f/-S）；非特权 uid 1000，状态目录经宿主绑定挂载（属主 1000）。
FROM golang:1.27.4-alpine3.24 AS build
ENV CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
RUN go build -trimpath -ldflags "-s -w \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Version=${VERSION} \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Commit=${COMMIT} \
      -X github.com/turingkeystone/fornax/internal/buildinfo.Date=${DATE}" \
      -o /out/gateway-agent ./cmd/gateway-agent

FROM alpine:3.24.4
# ca-certificates：与其余自研镜像一致的 TLS 根证书基底（Agent 主通道用私有 CA 显式
# 信任池，不依赖系统根池）。apk 包版本随 alpine 基底滚动，基底已钉精确 tag。
# hadolint ignore=DL3018
RUN apk add --no-cache ca-certificates \
 && addgroup -g 1000 fornax && adduser -u 1000 -G fornax -D -H fornax
COPY --from=build /out/gateway-agent /usr/local/bin/gateway-agent
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/gateway-agent"]
