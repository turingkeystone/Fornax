# 节点 ZFS 存储池准备指引

计算节点的 ZFS 池由部署者创建。平台只把已存在的 zpool 或 dataset 注册到 Incus 并使用，
不创建池、不分区、不安装 ZFS。节点部署见 [node.md](node.md)。

官方参考：[Incus ZFS 存储驱动](https://linuxcontainers.org/incus/docs/main/reference/storage_zfs/) ·
[OpenZFS 文档](https://openzfs.github.io/openzfs-docs/)

## 1. 安装 ZFS 工具

Debian/Ubuntu：

```bash
sudo apt-get update
sudo apt-get install -y zfsutils-linux
```

其他发行版按 OpenZFS 文档安装对应包。安装后确认 `zfs` 与 `zpool` 命令可用，
内核模块已加载（`sudo modprobe zfs`，并按发行版方式持久化）。

## 2. 选择专用盘

给 Incus 准备整盘或专用分区，不与其他业务共享。用 `/dev/disk/by-id/` 下的稳定标识，
避免盘符漂移：

```bash
ls -l /dev/disk/by-id/
```

## 3. 创建 zpool

```bash
# 单盘示例；ashift 按盘的物理扇区选择（4K 扇区盘用 12）
sudo zpool create -o ashift=12 tank /dev/disk/by-id/<专用盘>

# 多盘镜像示例
sudo zpool create -o ashift=12 tank mirror /dev/disk/by-id/<盘1> /dev/disk/by-id/<盘2>
```

可选：在池下建一个专用 dataset，把 Incus 数据与池内其他数据分开：

```bash
sudo zfs create tank/incus
```

`FNX_ZFS_SOURCE` 填 `tank`（整池交给 Incus）或 `tank/incus`（只交给该 dataset）。

## 4. 交给 Incus 后的边界

- Incus 假定全权管理该源，会在其下创建实例与卷的 dataset。**不要**手工在其下维护
  子 dataset、快照或挂载点，也不要把同一源同时注册给两个存储池。
- 平台按卷设置容量配额。Incus 在 ZFS 上默认使用 `quota` 属性（含快照与克隆占用），
  需要只限制数据本身时可在池或卷上设 `zfs.use_refquota`（官方 storage_zfs）。
- ZFS 不是原生 Linux 文件系统，I/O 限额对其效果有限（官方 limitations）；平台的
  I/O 压力观测按 PSI 与实例用量给出，不承诺 ZFS 上的硬 I/O 限速。
- 池容量规划留出快照与重建余量；`zpool status` 与 `zfs list` 用于日常巡检。

## 5. 填写节点配置

在 `deploy/node/node.env`：

```
FNX_STORAGE_POOL=local        # 注册到 Incus 的逻辑池名
FNX_ZFS_SOURCE=tank/incus     # 上一步创建的 zpool 或 dataset
```

`init-incus.sh` 会核验 `zfs list` 能列出该源，缺失即报错退出；注册后核验 driver 为 zfs。
重复部署不覆盖既有池配置。

## 6. 核验清单

- [ ] `zpool status tank` 状态 ONLINE，无降级盘。
- [ ] `zfs list -H -o name <FNX_ZFS_SOURCE>` 能列出该源。
- [ ] `incus storage show <FNX_STORAGE_POOL>` 显示 driver=zfs、source 与配置一致。
- [ ] 平台创建卷后 `zfs list` 出现对应 dataset，配额与面板设置一致。
