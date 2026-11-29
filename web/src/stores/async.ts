// store 异步条目助手：统一 loading/error/gap（501 契约缺口）状态。

import { ref, toRef, type Ref } from 'vue'
import { ApiError } from '@/api/errors'

export interface AsyncEntry<T> {
  data: T | null
  error: ApiError | null
  loading: boolean
  /** 后端接口尚未提供（501 not_implemented），视图渲染缺口空态。 */
  gap: boolean
}

export function asyncEntry<T>(): Ref<AsyncEntry<T>> {
  // data 为纯 API DTO（无嵌套 ref），ref 的 UnwrapRef 泛型推导不适用，显式断言。
  return ref({ data: null, error: null, loading: false, gap: false }) as unknown as Ref<AsyncEntry<T>>
}

/** entryMap 缺省容量上限（M11：长驻会话按 ID 浏览资源，无界缓存令内存只增不减）。 */
const DEFAULT_ENTRY_CAPACITY = 64

/**
 * 按 ID 缓存的异步条目表（详情/子资源）。map 供视图读取，entry(id) 供加载。
 * 容量上限 + LRU 淘汰（M11）：超出容量时淘汰最久未访问且非在途加载的条目；
 * 在途条目优先保留（其结果仍需写回）。大对象目录（镜像）可用更小容量。
 */
export function entryMap<T>(capacity: number = DEFAULT_ENTRY_CAPACITY) {
  const map = ref<Record<string, AsyncEntry<T>>>({})
  // Map 插入顺序即访问顺序（触碰时先 delete 再 set 移到末尾）。
  const order = new Map<string, true>()
  function entry(id: string): Ref<AsyncEntry<T>> {
    if (!map.value[id]) {
      while (order.size >= capacity) {
        let evict: string | undefined
        for (const key of order.keys()) {
          if (!map.value[key]?.loading) {
            evict = key
            break
          }
        }
        if (evict === undefined) evict = order.keys().next().value
        if (evict === undefined || evict === id) break
        delete map.value[evict]
        order.delete(evict)
      }
      map.value[id] = { data: null, error: null, loading: false, gap: false }
    }
    order.delete(id)
    order.set(id, true)
    return toRef(map.value, id)
  }
  return { map, entry }
}

export function asApiError(err: unknown): ApiError {
  if (err instanceof ApiError) return err
  return new ApiError(0, 'network_error', '请求失败')
}

// 每条目加载序号（M2）：并发加载按发起顺序写回，慢旧响应（成功或失败）
// 不得覆盖新响应；loading 仅由最新一次请求清除。键为条目对象本身（弱引用，
// 条目淘汰后可回收）。
const loadSeq = new WeakMap<object, number>()

/** 执行查询并写入条目；错误不抛出（视图按 error/gap 渲染）。返回数据或 null。 */
export async function loadEntry<T>(entry: Ref<AsyncEntry<T>>, fn: () => Promise<T>): Promise<T | null> {
  const target = entry.value as object
  const seq = (loadSeq.get(target) ?? 0) + 1
  loadSeq.set(target, seq)
  entry.value.loading = true
  entry.value.error = null
  entry.value.gap = false
  try {
    const data = await fn()
    if (loadSeq.get(target) !== seq) return null // 已有更新的加载，丢弃过期响应
    entry.value.data = data
    return data
  } catch (err) {
    if (loadSeq.get(target) !== seq) return null
    const e = asApiError(err)
    entry.value.error = e
    entry.value.gap = e.isGap
    return null
  } finally {
    if (loadSeq.get(target) === seq) entry.value.loading = false
  }
}
