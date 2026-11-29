// 授权管理（F04，仅 platform_admin）：列表过滤、授予（单条/角色模板）、撤销。
// 撤销即时生效（后端实时读库判定）；授予后刷新本人权限摘要。

import { ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import type { Grant, GrantScope, RoleTemplate } from '@/api/types'
import { asyncEntry, loadEntry } from './async'
import { useSessionStore } from './session'

export const useGrantsStore = defineStore('grants', () => {
  const list = asyncEntry<Grant[]>()
  const filterUserId = ref('')
  const filterScope = ref<GrantScope | ''>('')
  const filterTargetId = ref('')

  const fetchList = () =>
    loadEntry(list, async () => {
      const res = await api.listGrants({
        user_id: filterUserId.value || undefined,
        scope: filterScope.value || undefined,
        target_id: filterTargetId.value || undefined,
      })
      return res.grants
    })

  /** 单条授予（幂等：重复授予返回既有记录）。 */
  const grant = async (body: { user_id: string; scope: GrantScope; target_id?: string; permission: string }) => {
    const res = await api.createGrant(body)
    await fetchList()
    await useSessionStore().refreshPermissions()
    return res.grants
  }

  /** 角色模板授予（仅实例目标，F04 E3；viewer/operator/manager）。 */
  const grantRole = async (userId: string, targetId: string, role: RoleTemplate) => {
    const res = await api.createGrant({ user_id: userId, scope: 'instance', target_id: targetId, role })
    await fetchList()
    await useSessionStore().refreshPermissions()
    return res.grants
  }

  /** 精确撤销一条（撤销即时生效）。 */
  const revoke = async (query: { user_id: string; scope: GrantScope; permission: string; target_id?: string }) => {
    await api.deleteGrant(query)
    await fetchList()
    await useSessionStore().refreshPermissions()
  }

  return { list, filterUserId, filterScope, filterTargetId, fetchList, grant, grantRole, revoke }
})
