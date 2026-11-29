// 实例观测摘要解析（F18-fix：instances.observed_state 为节点侧
// InstanceObservation 的 protojson——int64 字段编码为字符串，零值字段缺省）。
// 缺失/非法输入返回 null（不伪造）；停机实例 usage 缺省（CPU/内存不可观测）。

export interface InstanceObservedUsage {
  cpuUsageNs: number | null
  memoryUsageBytes: number | null
  memoryTotalBytes: number | null
}

export interface InstanceObservedState {
  status: string | null
  statusCode: number | null
  usage: InstanceObservedUsage | null
  diskUsageBytes: Record<string, number>
  observedAt: string | null
}

/** protojson int64（字符串）/number → 非负有限数值；非法返回 null。 */
function toCount(v: unknown): number | null {
  if (typeof v === 'number') return Number.isFinite(v) && v >= 0 ? v : null
  if (typeof v === 'string' && /^\d+$/.test(v)) {
    const n = Number(v)
    return Number.isFinite(n) ? n : null
  }
  return null
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** 解析 observed_state（protojson InstanceObservation）；非对象输入返回 null。 */
export function parseObservedState(raw: unknown): InstanceObservedState | null {
  if (!isRecord(raw)) return null
  const out: InstanceObservedState = {
    status: typeof raw.status === 'string' ? raw.status : null,
    statusCode: typeof raw.statusCode === 'number' ? raw.statusCode : null,
    usage: null,
    diskUsageBytes: {},
    observedAt: typeof raw.observedAt === 'string' ? raw.observedAt : null,
  }
  if (isRecord(raw.usage)) {
    out.usage = {
      cpuUsageNs: toCount(raw.usage.cpuUsageNs),
      memoryUsageBytes: toCount(raw.usage.memoryUsageBytes),
      memoryTotalBytes: toCount(raw.usage.memoryTotalBytes),
    }
  }
  if (isRecord(raw.diskUsageBytes)) {
    for (const [dev, v] of Object.entries(raw.diskUsageBytes)) {
      const n = toCount(v)
      if (n !== null) out.diskUsageBytes[dev] = n
    }
  }
  return out
}

/** 累计 CPU 核时间（纳秒 → 核秒展示）；缺失返回 null。 */
export function cpuCoreSeconds(ns: number | null): number | null {
  return ns === null ? null : ns / 1e9
}