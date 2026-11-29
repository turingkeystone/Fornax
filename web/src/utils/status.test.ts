// 状态映射约定（F16 规格 §6）：已知值文案/颜色、未知值 fail-safe。
import { describe, expect, it } from 'vitest'
import {
  appHealthDisplay,
  componentHealthDisplay,
  connectionDisplay,
  driftStatusDisplay,
  isJobPending,
  jobStatusDisplay,
  lifecycleDisplay,
  nodeMgmtDisplay,
  volumeStateDisplay,
} from './status'

describe('状态映射', () => {
  it('节点管理状态', () => {
    expect(nodeMgmtDisplay('ready')).toEqual({ label: '就绪', type: 'success' })
    expect(nodeMgmtDisplay('degraded')).toEqual({ label: '降级', type: 'warning' })
    expect(nodeMgmtDisplay('disabled')).toEqual({ label: '禁用', type: 'danger' })
  })

  it('实例生命周期', () => {
    expect(lifecycleDisplay('running').type).toBe('success')
    expect(lifecycleDisplay('stopped').label).toBe('已停机')
    expect(lifecycleDisplay('pending_verification')).toEqual({ label: 'pending_verification', type: 'info' })
  })

  it('任务状态与未决判定', () => {
    expect(jobStatusDisplay('pending_verification')).toEqual({ label: '待核对', type: 'danger' })
    expect(jobStatusDisplay('succeeded').type).toBe('success')
    expect(isJobPending('queued')).toBe(true)
    expect(isJobPending('pending_verification')).toBe(true)
    expect(isJobPending('succeeded')).toBe(false)
    expect(isJobPending('failed')).toBe(false)
    expect(isJobPending('cancelled')).toBe(false)
  })

  it('卷状态 / 漂移 / 连接', () => {
    expect(volumeStateDisplay('attached').type).toBe('primary')
    expect(volumeStateDisplay('available').type).toBe('success')
    expect(driftStatusDisplay('open').type).toBe('warning')
    expect(connectionDisplay('online').type).toBe('success')
  })

  it('未知值 fail-safe：info + 原值；空值占位', () => {
    expect(jobStatusDisplay('brand_new')).toEqual({ label: 'brand_new', type: 'info' })
    expect(lifecycleDisplay(null)).toEqual({ label: '—', type: 'info' })
    expect(lifecycleDisplay(undefined)).toEqual({ label: '—', type: 'info' })
  })
})

describe('健康报告缺失 fail-safe（M6）', () => {
  it('appHealthy 缺失（无报告）→ 未知 info，不伪造不健康', () => {
    expect(appHealthDisplay(undefined)).toEqual({ label: '未知', type: 'info' })
    expect(appHealthDisplay(false)).toEqual({ label: '不健康', type: 'danger' })
    expect(appHealthDisplay(true)).toEqual({ label: '健康', type: 'success' })
  })

  it('组件 healthy 缺失 → 未知 info；仅 false 为不健康', () => {
    expect(componentHealthDisplay('incus', undefined)).toEqual({ label: 'incus 未知', type: 'info' })
    expect(componentHealthDisplay('incus', false)).toEqual({ label: 'incus 不健康', type: 'danger' })
    expect(componentHealthDisplay('incus', true)).toEqual({ label: 'incus 健康', type: 'success' })
  })
})
