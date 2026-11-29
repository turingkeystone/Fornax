// 权限门控（F04 有效权限摘要 → 前端展示层）。
// 前端只做展示门控，Controller 对每次提交校验（设计 §2.2）。

import { computed } from 'vue'
import { useSessionStore } from '@/stores/session'
import type { InstancePermission, ProjectPermission } from '@/api/types'

export type CanQuery =
  | { kind: 'platform' }
  | { kind: 'project'; projectId: string; permission: ProjectPermission }
  | { kind: 'instance'; instanceId: string; permission: InstancePermission }

export function usePermission() {
  const session = useSessionStore()

  /** platform_admin 隐含全部能力（F04 E1）。 */
  const isAdmin = computed(() => session.isAdmin)

  function canProject(projectId: string, permission: ProjectPermission): boolean {
    if (!projectId) return false
    if (session.isAdmin) return true
    const entry = session.permissions?.projects.find((p) => p.project_id === projectId)
    return entry?.permissions.includes(permission) ?? false
  }

  function canInstance(instanceId: string, permission: InstancePermission): boolean {
    if (!instanceId) return false
    if (session.isAdmin) return true
    const entry = session.permissions?.instances.find((i) => i.instance_id === instanceId)
    if (entry?.permissions.includes(permission)) return true
    // 实例 view 可由归属 Project 的 view 满足（F04 E4；摘要已并入派生 view，此处兜底）。
    if (permission === 'view' && entry) {
      return canProject(entry.project_id, 'view')
    }
    return false
  }

  function can(query: CanQuery): boolean {
    switch (query.kind) {
      case 'platform':
        return session.isAdmin
      case 'project':
        return canProject(query.projectId, query.permission)
      case 'instance':
        return canInstance(query.instanceId, query.permission)
    }
  }

  /** 任一 Project 持有某权限（创建入口等聚合门控）。 */
  function canAnyProject(permission: ProjectPermission): boolean {
    if (session.isAdmin) return true
    return session.permissions?.projects.some((p) => p.permissions.includes(permission)) ?? false
  }

  return { isAdmin, can, canProject, canInstance, canAnyProject }
}
