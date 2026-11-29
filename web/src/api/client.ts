// fetch 封装：同源 Cookie（F03 会话 fornax_session）、统一错误模型解析、401 回调。
// 非安全方法的 Origin 头由浏览器自动携带（F03 CSRF 校验）；Origin 为 forbidden
// header，不手动设置。可选 Idempotency-Key 头（F05 幂等约定）。

import { ApiError, parseApiError } from './errors'

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined | null>
  body?: unknown
  idempotencyKey?: string
  signal?: AbortSignal
}

export interface ApiClientOptions {
  /** 401 时回调（会话清理 + 登录重定向由 store 接线）；随后仍抛出 ApiError。 */
  onUnauthorized?: () => void
  /** 测试注入 fetch 实现；缺省用全局 fetch。 */
  fetchImpl?: typeof fetch
}

export interface ApiClient {
  request<T>(method: string, path: string, opts?: RequestOptions): Promise<T>
  get<T>(path: string, query?: RequestOptions['query'], signal?: AbortSignal): Promise<T>
  post<T>(path: string, body?: unknown, opts?: RequestOptions): Promise<T>
  patch<T>(path: string, body?: unknown, opts?: RequestOptions): Promise<T>
  put<T>(path: string, body?: unknown, opts?: RequestOptions): Promise<T>
  del<T>(path: string, opts?: RequestOptions): Promise<T>
}

export function buildQuery(query?: RequestOptions['query']): string {
  if (!query) return ''
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue
    params.set(key, String(value))
  }
  const s = params.toString()
  return s ? `?${s}` : ''
}

export function createApiClient(options: ApiClientOptions = {}): ApiClient {
  const doFetch: typeof fetch = options.fetchImpl ?? ((...args) => fetch(...args))

  async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const headers: Record<string, string> = { Accept: 'application/json' }
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
    if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey

    let response: Response
    try {
      response = await doFetch(path + buildQuery(opts.query), {
        method,
        credentials: 'same-origin',
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        signal: opts.signal,
      })
    } catch (err) {
      if (err instanceof ApiError) throw err
      // 网络失败/中止：统一错误模型，status=0。
      throw new ApiError(0, 'network_error', '网络请求失败，请检查连接后重试')
    }

    if (response.status === 401) {
      options.onUnauthorized?.()
    }

    if (response.status === 204 || response.status === 205) {
      if (!response.ok) throw parseApiError(response.status, null)
      return null as T
    }

    // body 读取阶段的网络异常（头已到达但传输中断）同样纳入统一错误模型（M1）。
    let text: string
    try {
      text = await response.text()
    } catch (err) {
      if (err instanceof ApiError) throw err
      throw new ApiError(0, 'network_error', '网络请求失败，请检查连接后重试')
    }
    let body: unknown = null
    if (text) {
      try {
        body = JSON.parse(text)
      } catch {
        throw new ApiError(response.status, 'invalid_response', '服务端响应不是合法 JSON')
      }
    }

    if (!response.ok) {
      throw parseApiError(response.status, body)
    }
    return body as T
  }

  return {
    request,
    get: (path, query, signal) => request('GET', path, { query, signal }),
    post: (path, body, opts) => request('POST', path, { ...opts, body }),
    patch: (path, body, opts) => request('PATCH', path, { ...opts, body }),
    put: (path, body, opts) => request('PUT', path, { ...opts, body }),
    del: (path, opts) => request('DELETE', path, opts ?? {}),
  }
}
