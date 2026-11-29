// 全局 API 客户端单例。401 处理器由 main.ts 接线（会话清理 + 登录重定向），
// 避免 store ↔ router 循环依赖。

import { createApiClient } from './client'
import { createEndpoints } from './endpoints'

let unauthorizedHandler: (() => void) | null = null

export function setUnauthorizedHandler(fn: () => void): void {
  unauthorizedHandler = fn
}

export const client = createApiClient({
  onUnauthorized: () => unauthorizedHandler?.(),
})

export const api = createEndpoints(client)

export { ApiError, reasonLabel } from './errors'
