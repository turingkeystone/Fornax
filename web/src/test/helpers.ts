// 测试助手：fetch mock（store 经全局 api 单例，stubGlobal 注入）。
import { vi } from 'vitest'
import type { PermissionsSummary } from '@/api/types'

export interface MockResponse {
  status?: number
  body?: unknown
}

/**
 * 按 URL 前缀匹配路由；键可带方法前缀（如「POST /api/nodes」）区分同路径不同方法。
 * 未匹配返回 404。返回 mock 函数供断言调用参数。
 */
export function mockFetch(routes: Record<string, MockResponse>) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input)
    const method = (init?.method ?? 'GET').toUpperCase()
    for (const [key, resp] of Object.entries(routes)) {
      const spaceIdx = key.indexOf(' ')
      const keyMethod = spaceIdx > 0 ? key.slice(0, spaceIdx) : null
      const prefix = spaceIdx > 0 ? key.slice(spaceIdx + 1) : key
      if (url.startsWith(prefix) && (keyMethod === null || keyMethod === method)) {
        const status = resp.status ?? 200
        if (status === 204 || status === 205) return new Response(null, { status })
        return new Response(JSON.stringify(resp.body ?? null), {
          status,
          headers: { 'Content-Type': 'application/json' },
        })
      }
    }
    return new Response(JSON.stringify({ error: { code: 'not_found', message: '未 mock 的路径' } }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    })
  })
  vi.stubGlobal('fetch', fn)
  return fn
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

export const PERMISSIONS_ADMIN: PermissionsSummary = {
  platform_admin: true,
  projects: [],
  instances: [],
}

export const PERMISSIONS_USER: PermissionsSummary = {
  platform_admin: false,
  projects: [{ project_id: 'p-1', permissions: ['view', 'volume_manage'] }],
  instances: [
    { instance_id: 'i-1', project_id: 'p-1', permissions: ['view', 'ssh', 'power'] },
    { instance_id: 'i-2', project_id: 'p-2', permissions: ['view'] },
  ],
}
