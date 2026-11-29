# proto/

本目录存放平台的 Protobuf 接口定义（buf 管理），覆盖两类通道：

- **管理通道（F08 已引入）**：`node/v1/management.proto` 定义 Controller 与 Gateway Agent 之间的 gRPC 双向管理流（心跳、节点能力、任务分发与回执、资源变化、SSH 配置快照）及独立的一次请求式指标上报（设计 §3.3）。规格见 [docs/specs/F08-channel.md](../docs/specs/F08-channel.md)。
- **本机 RPC（F11 引入 Executor，F14 引入 Adapter）**：节点内 Gateway Agent 经文件系统 Unix Socket 调用 Incus Executor 与 SSH Policy Adapter 的强类型 gRPC 接口（设计 §4.1）。`executor/v1/executor.proto` 定义 Executor 有限能力 RPC（Health/EnsureProject/Inventory/GetInstanceState/TakeoverRecord/MarkManaged/LockInfo/WatchEvents；Execute/Metrics 占位待 F12/F13/F18），规格见 [docs/specs/F11-executor-base.md](../docs/specs/F11-executor-base.md)。`adapter/v1/adapter.proto` 定义 SSH Policy Adapter RPC（ApplySnapshot/GetStatus/Health；快照先撤后增 + 核验 + 版本登记），规格见 [docs/specs/F14-ssh-adapter.md](../docs/specs/F14-ssh-adapter.md)。

## 工具链（版本锁定见 docs/version-baseline.md）

buf v1.75.0 + protoc-gen-go v1.36.12 + protoc-gen-go-grpc v1.6.2（grpc-go v1.85.0 / protobuf-go v1.36.12）。
以 buf 编译生成，不下载 protoc 二进制。安装：

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2
go install github.com/bufbuild/buf/cmd/buf@v1.75.0
```

## 生成与检查（仓库根目录）

```sh
make proto        # buf generate → internal/gen/（生成代码入库）
make proto-lint   # buf lint
```

配置：`buf.yaml`（v2 模块 + lint）、`buf.gen.yaml`（v2 插件，`paths=source_relative`，输出 `../internal/gen`）。
生成代码包路径与 `go_package` 一致：`internal/gen/node/v1`（包名 `nodev1`）、`internal/gen/executor/v1`（包名 `executorv1`）、`internal/gen/adapter/v1`（包名 `adapterv1`）。
