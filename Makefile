GO ?= go
NPM ?= npm
# buf 与 protoc 插件经 go install 安装到 GOPATH/bin（版本锁定见
# docs/version-baseline.md；安装命令见 proto/README.md）。
GOBIN_DIR = $(shell $(GO) env GOPATH)/bin

.PHONY: build test vet fmt-check proto proto-lint web-install web-build web-embed web-lint lint clean

## Go 后端

build:
	$(GO) build -o bin/ ./cmd/... ./internal/...

## Protobuf（buf 管理，生成代码入库 internal/gen）

proto:
	cd proto && PATH="$(GOBIN_DIR):$$PATH" buf generate

proto-lint:
	cd proto && PATH="$(GOBIN_DIR):$$PATH" buf lint

test:
	$(GO) test ./cmd/... ./internal/...

vet:
	$(GO) vet ./cmd/... ./internal/...

fmt-check:
	@files=$$(gofmt -l cmd internal); \
	if [ -n "$$files" ]; then \
		echo "gofmt 检查未通过，以下文件需要格式化："; \
		echo "$$files"; \
		exit 1; \
	fi

## web 前端

web-install:
	cd web && $(NPM) install

web-build:
	cd web && $(NPM) run build

# 面板产物内嵌（F19 入口形态变更）：复制到 internal/webui/dist 供 go:embed；
# 保留 .gitkeep 占位。build/test/vet/fmt-check 不依赖本目标（无产物也能构建）。
web-embed: web-build
	mkdir -p internal/webui/dist
	find internal/webui/dist -mindepth 1 ! -name '.gitkeep' -delete
	cp -R web/dist/. internal/webui/dist/

web-lint:
	cd web && $(NPM) run lint

## 聚合与清理

lint: vet fmt-check web-lint

clean:
	rm -rf bin coverage web/dist
	find internal/webui/dist -mindepth 1 ! -name '.gitkeep' -delete
