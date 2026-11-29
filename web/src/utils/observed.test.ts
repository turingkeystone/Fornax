// 实例观测摘要解析（F18-fix）：protojson int64 字符串口径、缺失/非法不伪造、
// 停机 usage 缺省。
import { describe, expect, it } from 'vitest'
import { cpuCoreSeconds, parseObservedState } from './observed'

describe('实例观测解析', () => {
  it('运行中观测（protojson int64 字符串）', () => {
    const s = parseObservedState({
      instanceId: 'i-1',
      status: 'Running',
      statusCode: 103,
      usage: { cpuUsageNs: '5000000000', memoryUsageBytes: '1048576', memoryTotalBytes: '2097152' },
      diskUsageBytes: { root: '1024', home: '2048' },
      observedAt: '2026-11-25T00:00:00Z',
    })
    expect(s).not.toBeNull()
    expect(s!.status).toBe('Running')
    expect(s!.statusCode).toBe(103)
    expect(s!.usage).toEqual({ cpuUsageNs: 5000000000, memoryUsageBytes: 1048576, memoryTotalBytes: 2097152 })
    expect(s!.diskUsageBytes).toEqual({ root: 1024, home: 2048 })
    expect(s!.observedAt).toBe('2026-11-25T00:00:00Z')
  })

  it('停机观测：usage 缺省，磁盘使用仍可读', () => {
    const s = parseObservedState({ status: 'Stopped', statusCode: 102, diskUsageBytes: { root: '512' } })
    expect(s!.usage).toBeNull()
    expect(s!.diskUsageBytes).toEqual({ root: 512 })
  })

  it('缺失/非法输入返回 null（不伪造）', () => {
    expect(parseObservedState(null)).toBeNull()
    expect(parseObservedState(undefined)).toBeNull()
    expect(parseObservedState('text')).toBeNull()
    expect(parseObservedState([])).toBeNull()
  })

  it('非法数值字段丢弃', () => {
    const s = parseObservedState({
      usage: { cpuUsageNs: 'abc', memoryUsageBytes: -1 },
      diskUsageBytes: { root: '1024', bad: 'x' },
    })
    expect(s!.usage).toEqual({ cpuUsageNs: null, memoryUsageBytes: null, memoryTotalBytes: null })
    expect(s!.diskUsageBytes).toEqual({ root: 1024 })
  })

  it('空对象返回空观测', () => {
    const s = parseObservedState({})
    expect(s).toEqual({ status: null, statusCode: null, usage: null, diskUsageBytes: {}, observedAt: null })
  })

  it('CPU 核秒换算', () => {
    expect(cpuCoreSeconds(5000000000)).toBe(5)
    expect(cpuCoreSeconds(null)).toBeNull()
  })
})