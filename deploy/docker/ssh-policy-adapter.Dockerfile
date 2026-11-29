# syntax=docker/dockerfile:1
# F21 自研镜像 fornax-ssh-policy-adapter（设计 §10.5；规格 docs/specs/F21-cicd.md）。
# 运行阶段选 alpine（非 distroless）：compose healthcheck 需 coreutils test（F20 §8 契约，
# busybox 提供 test -S）；非特权 uid 1000。Warpgate 管理 API 客户端为标准库 net/http，
# 自签 TLS 信任经 SSL_CERT_FILE（compose 注入，Go x509 覆盖系统根池）。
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
      -o /out/ssh-policy-adapter ./cmd/ssh-policy-adapter

FROM alpine:3.24.4
# ca-certificates：与其余自研镜像一致的 TLS 根证书基底（部署默认 SSL_CERT_FILE 指向
# Warpgate 自签证书；公共 CA 场景回退系统根池）。apk 包版本随 alpine 基底滚动，基底已钉精确 tag。
# hadolint ignore=DL3018
RUN apk add --no-cache ca-certificates \
 && addgroup -g 1000 fornax && adduser -u 1000 -G fornax -D -H fornax
COPY --from=build /out/ssh-policy-adapter /usr/local/bin/ssh-policy-adapter
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/ssh-policy-adapter"]
