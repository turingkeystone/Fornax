// 管理操作审计（F18，设计 §10.1）：过滤查询（操作者/节点/目标/动作/时间）+ 分页。
// 仅 platform_admin（audit_view）；查询错误入条目，视图按 error 渲染。

import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type { AuditEvent, AuditListFilter } from '@/api/types'
import { asyncEntry, loadEntry } from './async'

export const useAuditStore = defineStore('audit', () => {
  const list = asyncEntry<AuditEvent[]>()

  const filterActorId = ref('')
  const filterNodeId = ref('')
  const filterTargetKind = ref('')
  const filterTargetId = ref('')
  const filterAction = ref('')
  const filterSince = ref('')
  const filterUntil = ref('')
  const limit = ref(50)
  const offset = ref(0)

  const hasMore = computed(() => (list.value.data?.length ?? 0) >= limit.value)
  const hasPrev = computed(() => offset.value > 0)

  function currentFilter(): AuditListFilter {
    return {
      actor_id: filterActorId.value || undefined,
      node_id: filterNodeId.value || undefined,
      target_kind: filterTargetKind.value || undefined,
      target_id: filterTargetId.value || undefined,
      action: filterAction.value || undefined,
      since: filterSince.value || undefined,
      until: filterUntil.value || undefined,
      limit: limit.value,
      offset: offset.value,
    }
  }

  const fetchList = () => loadEntry(list, async () => (await api.listAuditEvents(currentFilter())).events)

  function applyFilter(
    patch: Partial<{
      actorId: string
      nodeId: string
      targetKind: string
      targetId: string
      action: string
      since: string
      until: string
    }>,
  ) {
    if (patch.actorId !== undefined) filterActorId.value = patch.actorId
    if (patch.nodeId !== undefined) filterNodeId.value = patch.nodeId
    if (patch.targetKind !== undefined) filterTargetKind.value = patch.targetKind
    if (patch.targetId !== undefined) filterTargetId.value = patch.targetId
    if (patch.action !== undefined) filterAction.value = patch.action
    if (patch.since !== undefined) filterSince.value = patch.since
    if (patch.until !== undefined) filterUntil.value = patch.until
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
    filterActorId,
    filterNodeId,
    filterTargetKind,
    filterTargetId,
    filterAction,
    filterSince,
    filterUntil,
    limit,
    offset,
    hasMore,
    hasPrev,
    fetchList,
    applyFilter,
    nextPage,
    prevPage,
  }
})
