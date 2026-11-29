// 异步条目助手：loadEntry 并发竞态（M2）与 entryMap 容量上限/LRU（M11）。
import { describe, expect, it } from 'vitest'
import { asyncEntry, entryMap, loadEntry } from './async'
import { ApiError } from '@/api/errors'

describe('loadEntry 并发竞态（M2）', () => {
  it('慢旧响应不得覆盖新响应（按发起序号写回）', async () => {
    const entry = asyncEntry<string>()
    let resolveOld!: (v: string) => void
    const old = new Promise<string>((r) => {
      resolveOld = r
    })
    const p1 = loadEntry(entry, () => old)
    const p2 = loadEntry(entry, async () => 'new')
    await p2
    expect(entry.value.data).toBe('new')
    // 最新请求已完成：loading 反映最新请求状态。
    expect(entry.value.loading).toBe(false)
    resolveOld('old')
    await p1
    expect(entry.value.data).toBe('new')
    expect(entry.value.loading).toBe(false)
    expect(entry.value.error).toBeNull()
  })

  it('旧请求先完成不得把仍在途的新请求 loading 提前置 false', async () => {
    const entry = asyncEntry<string>()
    let resolveNew!: (v: string) => void
    const newer = new Promise<string>((r) => {
      resolveNew = r
    })
    const p1 = loadEntry(entry, async () => 'old')
    const p2 = loadEntry(entry, () => newer)
    await p1
    // 新请求仍在途：过期完成者不得写数据/清 loading。
    expect(entry.value.loading).toBe(true)
    expect(entry.value.data).toBeNull()
    resolveNew('new')
    await p2
    expect(entry.value.data).toBe('new')
    expect(entry.value.loading).toBe(false)
  })

  it('慢旧失败不得把新成功覆盖为错误', async () => {
    const entry = asyncEntry<string>()
    let rejectOld!: (e: unknown) => void
    const old = new Promise<string>((_, rej) => {
      rejectOld = rej
    })
    const p1 = loadEntry(entry, () => old)
    const p2 = loadEntry(entry, async () => 'new')
    await p2
    rejectOld(new ApiError(0, 'network_error', '旧请求失败'))
    await p1
    expect(entry.value.data).toBe('new')
    expect(entry.value.error).toBeNull()
    expect(entry.value.loading).toBe(false)
  })

  it('顺序加载行为不变：成功写数据、失败写错误、gap 标记', async () => {
    const entry = asyncEntry<string>()
    await loadEntry(entry, async () => 'ok')
    expect(entry.value.data).toBe('ok')
    expect(entry.value.loading).toBe(false)
    await loadEntry(entry, async () => {
      throw new ApiError(501, 'not_implemented', '缺口')
    })
    expect(entry.value.error?.isGap).toBe(true)
    expect(entry.value.gap).toBe(true)
    expect(entry.value.data).toBe('ok') // 失败保留旧数据
  })
})

describe('entryMap 容量上限与 LRU 淘汰（M11）', () => {
  it('超出容量上限的条目被淘汰（有界缓存）', () => {
    const m = entryMap<number>(4)
    for (let i = 0; i < 10; i++) m.entry(`k-${i}`)
    expect(Object.keys(m.map.value).length).toBeLessThanOrEqual(4)
  })

  it('缺省容量有界（长驻会话浏览大量资源不无界增长）', () => {
    const m = entryMap<number>()
    for (let i = 0; i < 300; i++) m.entry(`k-${i}`)
    expect(Object.keys(m.map.value).length).toBeLessThanOrEqual(64)
  })

  it('最近访问的条目不被淘汰（LRU）', () => {
    const m = entryMap<number>(3)
    m.entry('a')
    m.entry('b')
    m.entry('c')
    m.entry('a') // 触碰 a → b 成为最久未访问
    m.entry('d')
    expect(m.map.value['a']).toBeDefined()
    expect(m.map.value['b']).toBeUndefined()
    expect(m.map.value['c']).toBeDefined()
    expect(m.map.value['d']).toBeDefined()
  })

  it('在途加载的条目不被淘汰', async () => {
    const m = entryMap<string>(2)
    let resolveSlow!: (v: string) => void
    const slow = new Promise<string>((r) => {
      resolveSlow = r
    })
    const slowEntry = m.entry('slow')
    const p = loadEntry(slowEntry, () => slow)
    m.entry('x')
    m.entry('y') // 容量压力：slow 在途，应优先淘汰其他条目
    expect(m.map.value['slow']).toBeDefined()
    resolveSlow('done')
    await p
    expect(m.map.value['slow']?.data).toBe('done')
  })
})
