// 节点管理（F07 登记/启用禁用/JWT 轮换/证书/恢复批准，F09 状态/漂移，F15 SSH 状态/入口）。
// 全部端点 platform_admin 门控；查询错误入条目，变更错误抛出由视图展示。

import { defineStore } from 'pinia'
import { api } from '@/api'
import type {
  DriftRecord,
  DriftResolution,
  NodeCertificate,
  NodeConfigPackage,
  NodeInfo,
  NodeMetrics,
  NodeSSHStatus,
  NodeStatus,
} from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useNodesStore = defineStore('nodes', () => {
  const list = asyncEntry<NodeInfo[]>()
  const detail = entryMap<NodeInfo>()
  const status = entryMap<NodeStatus>()
  const certs = entryMap<NodeCertificate[]>()
  const sshStatus = entryMap<NodeSSHStatus>()
  const drifts = entryMap<DriftRecord[]>()
  const metrics = entryMap<NodeMetrics>()

  const fetchList = () => loadEntry(list, async () => (await api.listNodes()).nodes)
  const fetchDetail = (id: string) => loadEntry(detail.entry(id), async () => (await api.getNode(id)).node)
  const fetchStatus = (id: string) => loadEntry(status.entry(id), async () => (await api.nodeStatus(id)).status)
  const fetchCerts = (id: string) => loadEntry(certs.entry(id), async () => (await api.listCerts(id)).certificates)
  const fetchSSHStatus = (id: string) => loadEntry(sshStatus.entry(id), () => api.nodeSSHStatus(id))
  const fetchDrifts = (id: string, filter: 'open' | 'resolved' | 'all' = 'open') =>
    loadEntry(drifts.entry(id), async () => (await api.listDrift(id, filter)).drifts)
  const fetchMetrics = (id: string) => loadEntry(metrics.entry(id), async () => (await api.nodeMetrics(id)).metrics)

  // --- 变更（错误抛出，视图 ErrorAlert 展示） ---

  const register = async (name: string): Promise<{ node: NodeInfo; config: NodeConfigPackage }> => {
    const res = await api.registerNode(name)
    await fetchList()
    return res
  }

  const setState = async (id: string, state: 'enabled' | 'disabled'): Promise<NodeInfo> => {
    const res = await api.setNodeState(id, state)
    detail.entry(id).value.data = res.node
    await fetchList()
    return res.node
  }

  const rotateKey = (id: string) => api.rotateJwtKey(id)

  const revokeCert = async (id: string, serial: string, reason: string) => {
    await api.revokeCert(id, serial, reason)
    await fetchCerts(id)
  }

  const approveRecovery = (id: string) => api.approveRecovery(id)

  const setSSHEndpoint = async (id: string, host: string, port: number) => {
    const res = await api.setNodeSSHEndpoint(id, host, port)
    await fetchSSHStatus(id)
    return res
  }

  const resolveDrift = async (nodeId: string, driftId: string, resolution: DriftResolution) => {
    const res = await api.resolveDrift(nodeId, driftId, resolution)
    await fetchDrifts(nodeId)
    return res
  }

  return {
    list,
    detail: detail.map,
    status: status.map,
    certs: certs.map,
    sshStatus: sshStatus.map,
    drifts: drifts.map,
    metrics: metrics.map,
    fetchList,
    fetchDetail,
    fetchStatus,
    fetchCerts,
    fetchSSHStatus,
    fetchDrifts,
    fetchMetrics,
    register,
    setState,
    rotateKey,
    revokeCert,
    approveRecovery,
    setSSHEndpoint,
    resolveDrift,
  }
})
