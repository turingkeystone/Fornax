// 会话与有效权限（F03 /api/auth/me、F04 /api/me/permissions）。
// 登录为整页跳转 /api/auth/login（控制器 302 至 ZITADEL）；回调后控制器种
// 会话 Cookie 并 302 至 /，路由守卫经 bootstrap 恢复会话。

import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api'
import { ApiError } from '@/api/errors'
import type { PermissionsSummary, SessionMe } from '@/api/types'

export type SessionStatus = 'idle' | 'loading' | 'ready' | 'anonymous'

const EMPTY_PERMISSIONS: PermissionsSummary = { platform_admin: false, projects: [], instances: [] }

export const useSessionStore = defineStore('session', () => {
  const user = ref<SessionMe | null>(null)
  const permissions = ref<PermissionsSummary | null>(null)
  const status = ref<SessionStatus>('idle')
  /** 非 401 的引导错误（如 500）；401 属正常未认证，不记错误。 */
  const bootstrapError = ref<ApiError | null>(null)
  /** 权限摘要加载失败（已认证但摘要不可用）：fail-closed，门控全部拒绝。 */
  const permissionsError = ref<ApiError | null>(null)

  let inflight: Promise<void> | null = null

  const isAdmin = computed(() => permissions.value?.platform_admin === true)
  const isAuthenticated = computed(() => status.value === 'ready' && user.value !== null)

  function clearLocal(): void {
    user.value = null
    permissions.value = null
    status.value = 'anonymous'
    bootstrapError.value = null
    permissionsError.value = null
  }

  /** 引导会话（幂等；并发导航共享同一请求）。 */
  function bootstrap(): Promise<void> {
    if (status.value === 'ready') return Promise.resolve()
    if (inflight) return inflight
    inflight = (async () => {
      status.value = 'loading'
      bootstrapError.value = null
      try {
        const me = await api.me()
        user.value = me
        try {
          permissions.value = await api.myPermissions()
          permissionsError.value = null
        } catch (err) {
          permissions.value = EMPTY_PERMISSIONS
          permissionsError.value = err instanceof ApiError ? err : new ApiError(0, 'network_error', '权限摘要加载失败')
        }
        status.value = 'ready'
      } catch (err) {
        clearLocal()
        if (err instanceof ApiError && !err.isUnauthorized) bootstrapError.value = err
      } finally {
        inflight = null
      }
    })()
    return inflight
  }

  /** 整页跳转控制器登录端点（302 → ZITADEL）。 */
  function loginRedirect(): void {
    window.location.assign('/api/auth/login')
  }

  /** 登出：撤销会话（幂等），清理本地状态；跳转由调用方执行。 */
  async function logout(): Promise<void> {
    try {
      await api.logout()
    } catch {
      // 登出幂等：会话已失效仍清理本地状态。
    }
    clearLocal()
  }

  /** 刷新权限摘要（授权变更后）。 */
  async function refreshPermissions(): Promise<void> {
    try {
      permissions.value = await api.myPermissions()
      permissionsError.value = null
    } catch (err) {
      permissionsError.value = err instanceof ApiError ? err : new ApiError(0, 'network_error', '权限摘要加载失败')
    }
  }

  return {
    user,
    permissions,
    status,
    bootstrapError,
    permissionsError,
    isAdmin,
    isAuthenticated,
    bootstrap,
    clearLocal,
    loginRedirect,
    logout,
    refreshPermissions,
  }
})
