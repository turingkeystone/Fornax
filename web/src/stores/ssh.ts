// SSH（F15）：本人公钥自助管理、实例 SSH 就绪与连接信息。
// 节点 SSH 状态/入口在 nodes store（admin）。

import { defineStore } from 'pinia'
import { api } from '@/api'
import type { InstanceSSHInfo, UserSSHKey } from '@/api/types'
import { asyncEntry, entryMap, loadEntry } from './async'

export const useSSHStore = defineStore('ssh', () => {
  const myKeys = asyncEntry<UserSSHKey[]>()
  const instanceInfo = entryMap<InstanceSSHInfo>()

  const fetchMyKeys = () => loadEntry(myKeys, async () => (await api.mySSHKeys()).keys)

  const fetchInstanceSSH = (instanceId: string) =>
    loadEntry(instanceInfo.entry(instanceId), () => api.instanceSSH(instanceId))

  /** 登记公钥（即时触发快照刷新，F15 §3）；错误抛出（指纹冲突 409 等）。 */
  const addKey = async (publicKey: string, comment?: string) => {
    const res = await api.addSSHKey(publicKey, comment)
    await fetchMyKeys()
    return res.key
  }

  /** 撤销公钥（属主限定；即时触发快照刷新）。 */
  const revokeKey = async (id: string) => {
    await api.revokeSSHKey(id)
    await fetchMyKeys()
  }

  return { myKeys, instanceInfo: instanceInfo.map, fetchMyKeys, fetchInstanceSSH, addKey, revokeKey }
})
