// 独立数据卷（F05 提交端点；列表/详情为期望契约，缺口时降级，见 F16 §3.2/§8）。

import { computed, ref, watch } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type { JobSubmitResult, VolumeCreateRequest, VolumeInfo } from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useVolumesStore = defineStore('volumes', () => {
  const list = asyncEntry<VolumeInfo[]>()
  const detail = entryMap<VolumeInfo>()
  const filterProjectId = ref('')
  const filterNodeId = ref('')
  // 分页（M3：后端缺省 limit=50，此前不传参导致列表静默截断且无感知）。
  const limit = ref(50)
  const offset = ref(0)

  /** 上一页/下一页：无总数返回，按满页推断还有下一页（与任务列表一致）。 */
  const hasMore = computed(() => (list.value.data?.length ?? 0) >= limit.value)
  const hasPrev = computed(() => offset.value > 0)

  // 过滤变更即重置偏移（sync：向导/详情直接写过滤后立即 fetchList 亦生效）。
  watch([filterProjectId, filterNodeId], () => { offset.value = 0 }, { flush: 'sync' })

  const fetchList = () =>
    loadEntry(list, async () => {
      const res = await api.listVolumes({
        project_id: filterProjectId.value || undefined,
        node_id: filterNodeId.value || undefined,
        limit: limit.value,
        offset: offset.value,
      })
      return res.volumes
    })

  function nextPage() {
    offset.value += limit.value
    return fetchList()
  }

  function prevPage() {
    offset.value = Math.max(0, offset.value - limit.value)
    return fetchList()
  }

  const fetchDetail = (id: string) => loadEntry(detail.entry(id), async () => (await api.volumeDetail(id)).volume)

  const create = (body: VolumeCreateRequest, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.createVolume(body, { idempotencyKey })
  const remove = (id: string, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.deleteVolume(id, { idempotencyKey })
  const resize = (id: string, sizeBytes: number, idempotencyKey?: string): Promise<JobSubmitResult> =>
    api.resizeVolume(id, sizeBytes, { idempotencyKey })

  return {
    list,
    detail: detail.map,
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
    create,
    remove,
    resize,
  }
})
