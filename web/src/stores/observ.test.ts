// F18 可观测性与审计 store/门控测试：告警列表过滤/确认/处置/阈值配置、审计过滤分页、
// 节点/实例指标读取、告警与审计路由 admin 门控。
import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mockFetch } from '@/test/helpers'
import { useAlertsStore } from './alerts'
import { useAuditStore } from './audit'
import { useNodesStore } from './nodes'
import { useInstancesStore } from './instances'
import router from '@/router'

beforeEach(() => {
  setActivePinia(createPinia())
})

const ALERT = {
  id: 'a-1',
  node_id: 'n-1',
  threshold_id: 't-1',
  metric_type: 'cpu_pressure',
  metric_field: 'some_avg10',
  resource_id: null,
  status: 'firing',
  comparator: 'gte',
  value: 85,
  threshold_value: 80,
  message: 'cpu_pressure some_avg10 = 85 ≥ 阈值 80',
  details: {},
  fired_at: '2026-11-25T00:00:00Z',
  resolved_at: null,
  acknowledged_at: null,
  acknowledged_by: null,
  resolution_note: null,
}

describe('alerts store', () => {
  it('过滤参数进入查询串', async () => {
    const fn = mockFetch({ '/api/alerts': { body: { alerts: [] } } })
    const alerts = useAlertsStore()
    alerts.applyFilter({ status: 'firing', nodeId: 'n-1', metricType: 'cpu_pressure' })
    await alerts.fetchList()
    const url = String(fn.mock.calls[0][0])
    expect(url).toContain('status=firing')
    expect(url).toContain('node_id=n-1')
    expect(url).toContain('metric_type=cpu_pressure')
    expect(url).toContain('limit=50')
  })

  it('确认后刷新列表', async () => {
    const fn = mockFetch({
      'POST /api/alerts/a-1/ack': { body: { alert: { ...ALERT, status: 'acknowledged' } } },
      'GET /api/alerts': { body: { alerts: [{ ...ALERT, status: 'acknowledged' }] } },
    })
    const alerts = useAlertsStore()
    const res = await alerts.ack('a-1')
    expect(res.status).toBe('acknowledged')
    expect(fn.mock.calls.some((c) => String(c[0]).startsWith('/api/alerts') && (c[1]?.method ?? 'GET') === 'GET')).toBe(true)
  })

  it('处置附备注后刷新列表', async () => {
    const fn = mockFetch({
      'POST /api/alerts/a-1/resolve': { body: { alert: { ...ALERT, status: 'resolved', resolution_note: '已处理' } } },
      'GET /api/alerts': { body: { alerts: [] } },
    })
    const alerts = useAlertsStore()
    const res = await alerts.resolve('a-1', '已处理')
    expect(res.status).toBe('resolved')
    expect(res.resolution_note).toBe('已处理')
    const resolveCall = fn.mock.calls.find((c) => String(c[0]) === '/api/alerts/a-1/resolve')
    expect(JSON.parse(String(resolveCall?.[1]?.body)).note).toBe('已处理')
  })

  it('阈值配置与删除刷新阈值列表', async () => {
    const fn = mockFetch({
      'POST /api/alert-thresholds': { body: { threshold: { id: 't-1', node_id: null, metric_type: 'cpu_pressure', metric_field: 'some_avg10', comparator: 'gte', threshold_value: 80, enabled: true, created_by: null, created_at: '2026-11-25T00:00:00Z', updated_at: '2026-11-25T00:00:00Z' } } },
      'GET /api/alert-thresholds': { body: { thresholds: [] } },
      'DELETE /api/alert-thresholds/t-1': { status: 204 },
    })
    const alerts = useAlertsStore()
    const th = await alerts.configureThreshold({ metric_type: 'cpu_pressure', metric_field: 'some_avg10', comparator: 'gte', threshold_value: 80 })
    expect(th.id).toBe('t-1')
    await alerts.deleteThreshold('t-1')
    expect(fn.mock.calls.some((c) => String(c[0]) === '/api/alert-thresholds/t-1' && c[1]?.method === 'DELETE')).toBe(true)
  })

  it('分页：满页推断下一页', async () => {
    const alerts50 = Array.from({ length: 50 }, (_, i) => ({ ...ALERT, id: `a-${i}` }))
    mockFetch({ '/api/alerts': { body: { alerts: alerts50 } } })
    const alerts = useAlertsStore()
    await alerts.fetchList()
    expect(alerts.hasMore).toBe(true)
    expect(alerts.hasPrev).toBe(false)
    await alerts.nextPage()
    expect(alerts.offset).toBe(50)
  })

  it('查询错误入条目（不抛出）', async () => {
    mockFetch({ '/api/alerts': { status: 403, body: { error: { code: 'forbidden', message: '无权限' } } } })
    const alerts = useAlertsStore()
    await alerts.fetchList()
    expect(alerts.list.error?.code).toBe('forbidden')
    expect(alerts.list.data).toBeNull()
  })
})

describe('audit store', () => {
  it('过滤参数进入查询串（操作者/节点/目标/动作/时间）', async () => {
    const fn = mockFetch({ '/api/audit-events': { body: { events: [] } } })
    const audit = useAuditStore()
    audit.applyFilter({
      actorId: 'u-1',
      nodeId: 'n-1',
      targetKind: 'instance',
      targetId: 'i-1',
      action: 'job_accept',
      since: '2026-11-25T00:00:00Z',
      until: '2026-11-26T00:00:00Z',
    })
    await audit.fetchList()
    const url = String(fn.mock.calls[0][0])
    expect(url).toContain('actor_id=u-1')
    expect(url).toContain('node_id=n-1')
    expect(url).toContain('target_kind=instance')
    expect(url).toContain('target_id=i-1')
    expect(url).toContain('action=job_accept')
    expect(url).toContain('since=')
    expect(url).toContain('until=')
  })

  it('applyFilter 重置偏移；分页递增', async () => {
    const events50 = Array.from({ length: 50 }, (_, i) => ({ id: `e-${i}` }))
    mockFetch({ '/api/audit-events': { body: { events: events50 } } })
    const audit = useAuditStore()
    await audit.fetchList()
    expect(audit.hasMore).toBe(true)
    await audit.nextPage()
    expect(audit.offset).toBe(50)
    audit.applyFilter({ action: 'node_register' })
    expect(audit.offset).toBe(0)
  })

  it('审计查询 403 → 错误入条目', async () => {
    mockFetch({ '/api/audit-events': { status: 403, body: { error: { code: 'forbidden', message: '无权限' } } } })
    const audit = useAuditStore()
    await audit.fetchList()
    expect(audit.list.error?.code).toBe('forbidden')
  })
})

describe('指标读取', () => {
  it('nodes.fetchMetrics 写入节点指标条目', async () => {
    mockFetch({
      '/api/nodes/n-1/metrics': {
        body: {
          metrics: {
            node_id: 'n-1',
            last_observed_at: '2026-11-25T00:00:00Z',
            samples: [{ metric_type: 'memory', sampled_at: '2026-11-25T00:00:00Z', payload: { totalBytes: '1000', usedBytes: '600' } }],
            storage_pools: [],
            gpus: [],
          },
        },
      },
    })
    const nodes = useNodesStore()
    await nodes.fetchMetrics('n-1')
    expect(nodes.metrics['n-1'].data?.node_id).toBe('n-1')
    expect(nodes.metrics['n-1'].data?.samples[0].metric_type).toBe('memory')
  })

  it('instances.fetchMetrics 写入实例用量摘要', async () => {
    mockFetch({
      '/api/instances/i-1/metrics': {
        body: {
          metrics: {
            instance_id: 'i-1',
            node_id: 'n-1',
            lifecycle_state: 'running',
            limits: { cpu_limit: 2, memory_limit_bytes: 1024, root_disk_size_bytes: 10737418240, root_disk_pool_id: 'pool-1' },
            observed_state: null,
            observed_at: null,
            gpus: [],
            root_disk_pool: null,
          },
        },
      },
    })
    const instances = useInstancesStore()
    await instances.fetchMetrics('i-1')
    expect(instances.metrics['i-1'].data?.limits.cpu_limit).toBe(2)
  })
})

describe('路由门控', () => {
  it('告警与审计路由均为 admin 门控', () => {
    const alerts = router.getRoutes().find((r) => r.name === 'alerts')
    const audit = router.getRoutes().find((r) => r.name === 'audit')
    expect(alerts?.meta.admin).toBe(true)
    expect(audit?.meta.admin).toBe(true)
  })
})
