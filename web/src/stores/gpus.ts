// GPU 库存与独占设置（F13 §6.2，admin 端点）。分配关系读取属契约缺口
// （期望并入 instanceJSON.gpus，F16 §8.5）；附加/移除提交经 instances store。

import { defineStore } from 'pinia'
import { api } from '@/api'
import type { GPUInfo } from '@/api/types'
import { entryMap, loadEntry } from './async'

export const useGPUsStore = defineStore('gpus', () => {
  const byNode = entryMap<GPUInfo[]>()

  const fetchNodeGPUs = (nodeId: string) =>
    loadEntry(byNode.entry(nodeId), async () => (await api.listNodeGPUs(nodeId)).gpus)

  /** 独占设置（置独占时有效分配 >1 → 409 gpu_exclusive_conflict，视图展示冲突键）。 */
  const setExclusive = async (gpuId: string, exclusive: boolean, nodeId: string) => {
    const res = await api.setGPUExclusive(gpuId, exclusive)
    await fetchNodeGPUs(nodeId)
    return res
  }

  return { byNode: byNode.map, fetchNodeGPUs, setExclusive }
})
