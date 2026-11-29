// 压力告警（F18，设计 §10.1）：列表（过滤节点/状态/指标）、确认、处置（附备注）；
// 阈值配置（管理员，全局/节点级）。全部端点 platform_admin 门控；查询错误入条目，
// 变更错误抛出由视图展示。

import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type { Alert, AlertListFilter, AlertStatus, AlertThreshold, AlertThresholdRequest } from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useAlertsStore = defineStore('alerts', () => {
  const list = asyncEntry<Alert[]>()
  const detail = entryMap<Alert>()
  const thresholds = asyncEntry<AlertThreshold[]>()

  const filterStatus = ref<AlertStatus | ''>('')
  const filterNodeId = ref('')
  const filterMetricType = ref('')
  const limit = ref(50)
  const offset = ref(0)

  const hasMore = computed(() => (list.value.data?.length ?? 0) >= limit.value)
  const hasPrev = computed(() => offset.value > 0)

  function currentFilter(): AlertListFilter {
    return {
      status: filterStatus.value || undefined,
      node_id: filterNodeId.value || undefined,
      metric_type: filterMetricType.value || undefined,
      limit: limit.value,
      offset: offset.value,
    }
  }

  const fetchList = () => loadEntry(list, async () => (await api.listAlerts(currentFilter())).alerts)
  const fetchDetail = (id: string) => loadEntry(detail.entry(id), async () => (await api.alertDetail(id)).alert)
  const fetchThresholds = (nodeId?: string) =>
    loadEntry(thresholds, async () => (await api.listThresholds(nodeId)).thresholds)

  function applyFilter(patch: Partial<{ status: AlertStatus | ''; nodeId: string; metricType: string }>) {
    if (patch.status !== undefined) filterStatus.value = patch.status
    if (patch.nodeId !== undefined) filterNodeId.value = patch.nodeId
    if (patch.metricType !== undefined) filterMetricType.value = patch.metricType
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

  // --- 变更（错误抛出，视图 ErrorAlert 展示） ---

  const ack = async (id: string): Promise<Alert> => {
    const res = await api.ackAlert(id)
    await fetchList()
    return res.alert
  }

  const resolve = async (id: string, note: string): Promise<Alert> => {
    const res = await api.resolveAlert(id, note)
    await fetchList()
    return res.alert
  }

  const configureThreshold = async (body: AlertThresholdRequest): Promise<AlertThreshold> => {
    const res = await api.configureThreshold(body)
    await fetchThresholds(filterNodeId.value || undefined)
    return res.threshold
  }

  const deleteThreshold = async (id: string) => {
    await api.deleteThreshold(id)
    await fetchThresholds(filterNodeId.value || undefined)
  }

  return {
    list,
    detail: detail.map,
    thresholds,
    filterStatus,
    filterNodeId,
    filterMetricType,
    limit,
    offset,
    hasMore,
    hasPrev,
    fetchList,
    fetchDetail,
    fetchThresholds,
    applyFilter,
    nextPage,
    prevPage,
    ack,
    resolve,
    configureThreshold,
    deleteThreshold,
  }
})
