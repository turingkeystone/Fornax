// 实例目录与操作提交（F05 提交端点；列表/详情为期望契约，缺口时降级，见 F16 §3.2/§8）。

import { computed, ref, watch } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type {
  InstanceAction,
  InstanceCreateRequest,
  InstanceInfo,
  InstanceMetrics,
  InstanceResizeRequest,
  JobSubmitResult,
} from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useInstancesStore = defineStore('instances', () => {
  const list = asyncEntry<InstanceInfo[]>()
  const detail = entryMap<InstanceInfo>()
  const metrics = entryMap<InstanceMetrics>()
  const filterProjectId = ref('')
  const filterNodeId = ref('')
  // 分页（M3：此前 limit 硬编码 200 且无 offset，超出部分静默截断）。
  const limit = ref(200)
  const offset = ref(0)

  /** 上一页/下一页：无总数返回，按满页推断还有下一页（与任务列表一致）。 */
  const hasMore = computed(() => (list.value.data?.length ?? 0) >= limit.value)
  const hasPrev = computed(() => offset.value > 0)

  // 过滤变更即重置偏移（sync：向导/详情直接写过滤后立即 fetchList 亦生效）。
  watch([filterProjectId, filterNodeId], () => { offset.value = 0 }, { flush: 'sync' })

  const fetchList = () =>
    loadEntry(list, async () => {
      const res = await api.listInstances({
        project_id: filterProjectId.value || undefined,
        node_id: filterNodeId.value || undefined,
        limit: limit.value,
        offset: offset.value,
      })
      return res.instances
    })

  function nextPage() {
    offset.value += limit.value
    return fetchList()
  }

  function prevPage() {
    offset.value = Math.max(0, offset.value - limit.value)
    return fetchList()
  }

  const fetchDetail = (id: string) => loadEntry(detail.entry(id), async () => (await api.instanceDetail(id)).instance)
  const fetchMetrics = (id: string) => loadEntry(metrics.entry(id), async () => (await api.instanceMetrics(id)).metrics)

  // --- 操作提交（202 {job,replayed}；错误抛出由视图展示） ---

  const create = (body: InstanceCreateRequest, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.createInstance(body, { idempotencyKey })
  const remove = (id: string, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.deleteInstance(id, { idempotencyKey })
  const action = (id: string, act: InstanceAction, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.instanceAction(id, act, { idempotencyKey })
  const resize = (id: string, body: InstanceResizeRequest, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.resizeInstance(id, body, { idempotencyKey })
  const attachGPU = (id: string, gpuId: string): Promise<JobSubmitResult> => api.attachGPU(id, gpuId)
  const detachGPU = (id: string, gpuId: string): Promise<JobSubmitResult> => api.detachGPU(id, gpuId)

  return {
    list,
    detail: detail.map,
    metrics: metrics.map,
    filterProjectId,
    filterNodeId,
    limit,
    offset,
    hasMore,
    hasPrev,
    fetchList,
    nextPage,
    prevPage,
    fetchDetail,
    fetchMetrics,
    create,
    remove,
    action,
    resize,
    attachGPU,
    detachGPU,
  }
})
