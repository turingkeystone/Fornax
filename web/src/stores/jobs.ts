// 操作任务（F05 查询端点：过滤 + 分页；详情含锁与回执）。

import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type { Job, JobDetail, JobListFilter, JobStatus } from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useJobsStore = defineStore('jobs', () => {
  const list = asyncEntry<Job[]>()
  const detail = entryMap<JobDetail>()

  const filterStatus = ref<JobStatus | ''>('')
  const filterNodeId = ref('')
  const filterTargetKind = ref('')
  const filterTargetId = ref('')
  const filterActorId = ref('')
  const limit = ref(50)
  const offset = ref(0)

  /** 上一页/下一页：无总数返回，按满页推断还有下一页。 */
  const hasMore = computed(() => (list.value.data?.length ?? 0) >= limit.value)
  const hasPrev = computed(() => offset.value > 0)

  function currentFilter(): JobListFilter {
    return {
      status: filterStatus.value || undefined,
      node_id: filterNodeId.value || undefined,
      target_kind: filterTargetKind.value || undefined,
      target_id: filterTargetId.value || undefined,
      actor_id: filterActorId.value || undefined,
      limit: limit.value,
      offset: offset.value,
    }
  }

  const fetchList = (signal?: AbortSignal) => loadEntry(list, async () => (await api.listJobs(currentFilter(), signal)).jobs)

  const fetchDetail = (id: string) => loadEntry(detail.entry(id), () => api.jobDetail(id))

  function applyFilter(patch: Partial<{ status: JobStatus | ''; nodeId: string; targetKind: string; targetId: string; actorId: string }>) {
    if (patch.status !== undefined) filterStatus.value = patch.status
    if (patch.nodeId !== undefined) filterNodeId.value = patch.nodeId
    if (patch.targetKind !== undefined) filterTargetKind.value = patch.targetKind
    if (patch.targetId !== undefined) filterTargetId.value = patch.targetId
    if (patch.actorId !== undefined) filterActorId.value = patch.actorId
    offset.value = 0
  }

  function nextPage() {
    offset.value += limit.value
    return fetchList()
  }

  function prevPage() {
    offset.value = Math.max(0, offset.value - limit.value)
    return fetchList()
  }

  return {
    list,
    detail: detail.map,
    filterStatus,
    filterNodeId,
    filterTargetKind,
    filterTargetId,
    filterActorId,
    limit,
    offset,
    hasMore,
    hasPrev,
    fetchList,
    fetchDetail,
    applyFilter,
    nextPage,
    prevPage,
  }
})
