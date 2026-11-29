// API 客户端：统一错误模型、401 处理、204、网络失败、query/头（F16 规格 §9）。
import { describe, expect, it, vi } from 'vitest'
import { createApiClient, buildQuery } from './client'
import { ApiError } from './errors'
import { jsonResponse } from '@/test/helpers'

function ok(body: unknown): Response {
  return jsonResponse(body)
}

describe('buildQuery', () => {
  it('跳过空值并序列化', () => {
    expect(buildQuery({ a: '1', b: undefined, c: null, d: '', e: 2, f: false })).toBe('?a=1&e=2&f=false')
    expect(buildQuery(undefined)).toBe('')
    expect(buildQuery({})).toBe('')
  })
})

describe('createApiClient', () => {
  it('同源 Cookie 与 Accept 头；成功解析 JSON', async () => {
    const fetchImpl = vi.fn(async () => ok({ nodes: [] }))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const res = await client.get<{ nodes: unknown[] }>('/api/nodes')
    expect(res.nodes).toEqual([])
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/nodes')
    expect(init.credentials).toBe('same-origin')
    expect((init.headers as Record<string, string>).Accept).toBe('application/json')
    expect(init.method).toBe('GET')
  })

  it('POST 携带 JSON body 与 Content-Type；Idempotency-Key 可选', async () => {
    const fetchImpl = vi.fn(async () => ok({ job: { id: 'j' }, replayed: false }))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    await client.post('/api/instances', { name: 'a' }, { idempotencyKey: 'key-1' })
    const [, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    const headers = init.headers as Record<string, string>
    expect(headers['Content-Type']).toBe('application/json')
    expect(headers['Idempotency-Key']).toBe('key-1')
    expect(init.body).toBe(JSON.stringify({ name: 'a' }))
  })

  it('GET 无 body 时不设 Content-Type', async () => {
    const fetchImpl = vi.fn(async () => ok({}))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    await client.get('/api/jobs')
    const [, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect((init.headers as Record<string, string>)['Content-Type']).toBeUndefined()
    expect(init.body).toBeUndefined()
  })

  it('解析统一错误模型（code/message/reason/conflict_keys）', async () => {
    const fetchImpl = vi.fn(async () =>
      jsonResponse(
        { error: { code: 'resource_conflict', message: '资源冲突', reason: 'resource_locked', conflict_keys: ['instance:x', 'volume:y'] } },
        409,
      ),
    )
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const err = await client.post('/api/instances', {}).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    const e = err as ApiError
    expect(e.status).toBe(409)
    expect(e.code).toBe('resource_conflict')
    expect(e.message).toBe('资源冲突')
    expect(e.reason).toBe('resource_locked')
    expect(e.conflictKeys).toEqual(['instance:x', 'volume:y'])
    expect(e.isGap).toBe(false)
  })

  it('401 触发 onUnauthorized 且仍抛错', async () => {
    const onUnauthorized = vi.fn()
    const fetchImpl = vi.fn(async () => jsonResponse({ error: { code: 'unauthenticated', message: '未认证' } }, 401))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch, onUnauthorized })
    const err = await client.get('/api/jobs').catch((e: unknown) => e)
    expect(onUnauthorized).toHaveBeenCalledTimes(1)
    expect((err as ApiError).isUnauthorized).toBe(true)
  })

  it('501 not_implemented 标记契约缺口', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ error: { code: 'not_implemented', message: '尚未实现' } }, 501))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const err = (await client.get('/api/instances').catch((e: unknown) => e)) as ApiError
    expect(err.isGap).toBe(true)
  })

  it('204 返回 null', async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 204 }))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    expect(await client.del('/api/me/ssh-keys/x')).toBeNull()
  })

  it('网络失败 → status 0 network_error', async () => {
    const fetchImpl = vi.fn(async () => {
      throw new TypeError('failed to fetch')
    })
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const err = (await client.get('/api/nodes').catch((e: unknown) => e)) as ApiError
    expect(err.status).toBe(0)
    expect(err.code).toBe('network_error')
  })

  it('响应 body 读取中断 → status 0 network_error（统一错误模型，M1）', async () => {
    const fetchImpl = vi.fn(async () => {
      // 响应头已到达但 body 传输中断（连接重置）：text() 抛原生 TypeError。
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.error(new TypeError('terminated'))
        },
      })
      return new Response(stream, { status: 200, headers: { 'Content-Type': 'application/json' } })
    })
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const err = (await client.get('/api/nodes').catch((e: unknown) => e)) as ApiError
    expect(err).toBeInstanceOf(ApiError)
    expect(err.status).toBe(0)
    expect(err.code).toBe('network_error')
  })

  it('非 JSON 响应 → invalid_response', async () => {
    const fetchImpl = vi.fn(async () => new Response('<html>bad gateway</html>', { status: 502 }))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const err = (await client.get('/api/nodes').catch((e: unknown) => e)) as ApiError
    expect(err.code).toBe('invalid_response')
    expect(err.status).toBe(502)
  })

  it('错误体缺失时按状态兜底', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({}, 500))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    const err = (await client.get('/api/nodes').catch((e: unknown) => e)) as ApiError
    expect(err.code).toBe('http_500')
    expect(err.message).toBe('服务端内部错误')
  })

  it('query 拼接到 URL', async () => {
    const fetchImpl = vi.fn(async () => ok({ jobs: [] }))
    const client = createApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch })
    await client.get('/api/jobs', { status: 'failed', limit: 50, offset: 0, node_id: undefined })
    const [url] = fetchImpl.mock.calls[0] as unknown as [string]
    expect(url).toBe('/api/jobs?status=failed&limit=50&offset=0')
  })
})
