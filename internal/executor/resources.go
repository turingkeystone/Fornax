package executor

import (
	"context"
	"fmt"

	"github.com/lxc/incus/v7/shared/api"
)

// 存储池与物理 GPU 发现（设计 §5.2/§6.1，任务 F13；规格
// docs/specs/F13-storage-resources.md）。DiscoverPools 读取 Incus 池
// （驱动/容量/使用）供平台登记；GPU 发现解析稳定标识与当前 PCI 映射。
// 库存对账（inventory.go）复用本文件发现函数，经对账报告上报中央登记。

// PoolDiscovery 为一个已发现存储池（驱动/容量/使用）。
type PoolDiscovery struct {
	Name           string `json:"name"`
	Driver         string `json:"driver"`
	Status         string `json:"status"`
	TotalBytes     uint64 `json:"total_bytes"`
	UsedBytes      uint64 `json:"used_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

// DiscoverPools 读取全部 Incus 存储池及容量/使用（GetStoragePools +
// 每池 GetStoragePoolResources）。available = total - used（下限 0）。
func (e *Executor) DiscoverPools(ctx context.Context) ([]PoolDiscovery, error) {
	return discoverPools(ctx, e.client)
}

func discoverPools(ctx context.Context, c metricsIncus) ([]PoolDiscovery, error) {
	pools, err := c.Pools(ctx)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取存储池: %w", err)
	}
	out := make([]PoolDiscovery, 0, len(pools))
	for _, p := range pools {
		d := PoolDiscovery{Name: p.Name, Driver: p.Driver, Status: p.Status}
		res, err := c.PoolResources(ctx, p.Name)
		if err != nil {
			return nil, fmt.Errorf("executor: 读取池 %s 容量: %w", p.Name, err)
		}
		d.TotalBytes = res.Space.Total
		d.UsedBytes = res.Space.Used
		if res.Space.Total > res.Space.Used {
			d.AvailableBytes = res.Space.Total - res.Space.Used
		}
		out = append(out, d)
	}
	return out, nil
}

// GPUDiscovery 为一块已发现物理 GPU（稳定标识 + 当前 PCI 映射 + 驱动）。
type GPUDiscovery struct {
	DeviceID   string `json:"device_id"`
	PCIAddress string `json:"pci_address"`
	Driver     string `json:"driver"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Nvidia     bool   `json:"nvidia"`
}

// gpuStableID 计算 GPU 稳定标识：NVIDIA 卡用 GPU UUID（跨重启/PCI 重映射
// 稳定）；其余卡用 PCI 地址（无 NVIDIA UUID 时最稳定的可用标识）。
func gpuStableID(card api.ResourcesGPUCard) string {
	if card.Nvidia != nil && card.Nvidia.UUID != "" {
		return card.Nvidia.UUID
	}
	return card.PCIAddress
}

// DiscoverGPUs 读取宿主机物理 GPU（GetServerResources.GPU.Cards），解析
// 稳定标识与当前 PCI 映射。跳过无稳定标识的卡（无法定位）。
func (e *Executor) DiscoverGPUs(ctx context.Context) ([]GPUDiscovery, error) {
	return discoverGPUs(ctx, e.client)
}

func discoverGPUs(ctx context.Context, c *IncusClient) ([]GPUDiscovery, error) {
	res, err := c.ServerResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("executor: 读取宿主机资源: %w", err)
	}
	out := make([]GPUDiscovery, 0)
	for _, card := range res.GPU.Cards {
		id := gpuStableID(card)
		if id == "" {
			continue
		}
		out = append(out, GPUDiscovery{
			DeviceID:   id,
			PCIAddress: card.PCIAddress,
			Driver:     card.Driver,
			Vendor:     card.Vendor,
			Product:    card.Product,
			// UUID 缺失卡（proc 回退路径）不可附加（附加侧 fail-closed 拒绝），
			// 发现登记降级 nvidia=false，目录与可附加性一致。
			Nvidia: card.Nvidia != nil && card.Nvidia.UUID != "",
		})
	}
	return out, nil
}

// resolveGPU 按稳定标识解析当前 GPU 卡（NVIDIA UUID 或 PCI 地址匹配）。
// 返回匹配卡与是否找到；调用方据当前 PCI 映射附加设备并核验驱动存在。
func (e *Executor) resolveGPU(ctx context.Context, deviceID string) (api.ResourcesGPUCard, bool, error) {
	res, err := e.client.ServerResources(ctx)
	if err != nil {
		return api.ResourcesGPUCard{}, false, fmt.Errorf("executor: 读取宿主机资源: %w", err)
	}
	for _, card := range res.GPU.Cards {
		if gpuStableID(card) == deviceID || card.PCIAddress == deviceID {
			return card, true, nil
		}
	}
	return api.ResourcesGPUCard{}, false, nil
}
