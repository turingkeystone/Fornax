// store 逻辑：session 引导/401/权限降级、jobs 过滤与分页、nodes 登记配置包、
// volumes/instances 契约缺口标记（F16 规格 §9）。
import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { mockFetch, PERMISSIONS_ADMIN, PERMISSIONS_USER } from '@/test/helpers'
import { useSessionStore } from './session'
import { useJobsStore } from './jobs'
import { useNodesStore } from './nodes'
import { useVolumesStore } from './volumes'
import { useInstancesStore } from './instances'
import { useCatalogStore } from './catalog'

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('session store', () => {
  it('引导成功：me + permissions，admin 标志', async () => {
    mockFetch({
      '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-25T12:00:00Z' } },
      '/api/me/permissions': { body: PERMISSIONS_ADMIN },
    })
    const session = useSessionStore()
    await session.bootstrap()
    expect(session.status).toBe('ready')
    expect(session.isAuthenticated).toBe(true)
    expect(session.user?.username).toBe('alice')
    expect(session.isAdmin).toBe(true)
  })

  it('401 → 匿名，不记引导错误', async () => {
    mockFetch({ '/api/auth/me': { status: 401, body: { error: { code: 'unauthenticated', message: '未认证' } } } })
    const session = useSessionStore()
    await session.bootstrap()
    expect(session.status).toBe('anonymous')
    expect(session.isAuthenticated).toBe(false)
    expect(session.bootstrapError).toBeNull()
  })

  it('权限摘要失败 → fail-closed 空权限 + 错误记录', async () => {
    mockFetch({
      '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-25T12:00:00Z' } },
      '/api/me/permissions': { status: 500, body: { error: { code: 'internal_error', message: '内部错误' } } },
    })
    const session = useSessionStore()
    await session.bootstrap()
    expect(session.status).toBe('ready')
    expect(session.isAdmin).toBe(false)
    expect(session.permissions?.projects).toEqual([])
    expect(session.permissionsError?.code).toBe('internal_error')
  })

  it('并发引导共享同一请求', async () => {
    const fn = mockFetch({
      '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-25T12:00:00Z' } },
      '/api/me/permissions': { body: PERMISSIONS_USER },
    })
    const session = useSessionStore()
    await Promise.all([session.bootstrap(), session.bootstrap(), session.bootstrap()])
    expect(fn.mock.calls.filter((c) => String(c[0]).startsWith('/api/auth/me'))).toHaveLength(1)
  })

  it('登出清理本地状态（后端幂等）', async () => {
    mockFetch({
      '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-25T12:00:00Z' } },
      '/api/me/permissions': { body: PERMISSIONS_USER },
      '/api/auth/logout': { status: 204 },
    })
    const session = useSessionStore()
    await session.bootstrap()
    await session.logout()
    expect(session.status).toBe('anonymous')
    expect(session.user).toBeNull()
    expect(session.permissions).toBeNull()
  })
})

describe('jobs store', () => {
  it('过滤参数进入查询串', async () => {
    const fn = mockFetch({ '/api/jobs': { body: { jobs: [] } } })
    const jobs = useJobsStore()
    jobs.applyFilter({ status: 'failed', nodeId: 'n-1', targetKind: 'instance', targetId: 'i-1', actorId: 'u-1' })
    await jobs.fetchList()
    const url = String(fn.mock.calls[0][0])
    expect(url).toContain('status=failed')
    expect(url).toContain('node_id=n-1')
    expect(url).toContain('target_kind=instance')
    expect(url).toContain('target_id=i-1')
    expect(url).toContain('actor_id=u-1')
    expect(url).toContain('limit=50')
  })

  it('分页：满页推断下一页，偏移递增/递减', async () => {
    const jobs50 = Array.from({ length: 50 }, (_, i) => ({ id: `j-${i}` }))
    mockFetch({ '/api/jobs': { body: { jobs: jobs50 } } })
    const jobs = useJobsStore()
    await jobs.fetchList()
    expect(jobs.hasMore).toBe(true)
    expect(jobs.hasPrev).toBe(false)
    await jobs.nextPage()
    expect(jobs.offset).toBe(50)
    expect(jobs.hasPrev).toBe(true)
    await jobs.prevPage()
    expect(jobs.offset).toBe(0)
  })

  it('applyFilter 重置偏移', async () => {
    mockFetch({ '/api/jobs': { body: { jobs: [] } } })
    const jobs = useJobsStore()
    jobs.offset = 100
    jobs.applyFilter({ status: 'running' })
    expect(jobs.offset).toBe(0)
  })
})

describe('nodes store', () => {
  it('登记返回一次性配置包并刷新列表', async () => {
    const config = { node_id: 'n-1', controller_addr: 'ctrl.example:8443', ca_cert_pem: 'PEM', jwt_key_b64: 'KEY' }
    const fn = mockFetch({
      'POST /api/nodes': { status: 201, body: { node: { id: 'n-1', name: 'node-01' }, config } },
      'GET /api/nodes': { body: { nodes: [{ id: 'n-1', name: 'node-01' }] } },
    })
    const nodes = useNodesStore()
    const res = await nodes.register('node-01')
    expect(res.config.jwt_key_b64).toBe('KEY')
    expect(res.config.controller_addr).toBe('ctrl.example:8443')
    // 登记后刷新列表（GET /api/nodes）
    expect(fn.mock.calls.some((c) => String(c[0]) === '/api/nodes')).toBe(true)
  })

  it('漂移处置后刷新列表', async () => {
    mockFetch({
      '/api/nodes/n-1/drift/d-1/resolve': { body: { drift: { id: 'd-1', status: 'resolved' }, job_id: 'j-9' } },
      '/api/nodes/n-1/drift': { body: { drifts: [] } },
    })
    const nodes = useNodesStore()
    const res = await nodes.resolveDrift('n-1', 'd-1', 'restore_desired')
    expect(res.job_id).toBe('j-9')
  })
})

describe('契约缺口标记', () => {
  it('volumes 列表 501 → gap', async () => {
    mockFetch({ '/api/volumes': { status: 501, body: { error: { code: 'not_implemented', message: '尚未实现' } } } })
    const volumes = useVolumesStore()
    await volumes.fetchList()
    expect(volumes.list.gap).toBe(true)
    expect(volumes.list.error?.isGap).toBe(true)
    expect(volumes.list.data).toBeNull()
  })

  it('instances 详情 501 → gap；提交错误传播', async () => {
    mockFetch({
      'GET /api/instances/i-1': { status: 501, body: { error: { code: 'not_implemented', message: '尚未实现' } } },
      'POST /api/instances/i-1/actions': {
        status: 409,
        body: { error: { code: 'node_unavailable', message: '节点不可用', reason: 'node_offline' } },
      },
    })
    const instances = useInstancesStore()
    await instances.fetchDetail('i-1')
    expect(instances.detail['i-1'].gap).toBe(true)
    const err = await instances.action('i-1', 'start').catch((e: unknown) => e)
    expect((err as { reason?: string }).reason).toBe('node_offline')
  })
})

describe('实例/卷列表分页（M3）', () => {
  it('volumes fetchList 携带 limit/offset；满页推断下一页', async () => {
    const vols50 = Array.from({ length: 50 }, (_, i) => ({ id: `v-${i}` }))
    const fn = mockFetch({ '/api/volumes': { body: { volumes: vols50 } } })
    const volumes = useVolumesStore()
    await volumes.fetchList()
    expect(String(fn.mock.calls[0][0])).toContain('limit=50')
    expect(String(fn.mock.calls[0][0])).toContain('offset=0')
    expect(volumes.hasMore).toBe(true)
    expect(volumes.hasPrev).toBe(false)
    await volumes.nextPage()
    expect(volumes.offset).toBe(50)
    expect(String(fn.mock.calls[1][0])).toContain('offset=50')
    expect(volumes.hasPrev).toBe(true)
    await volumes.prevPage()
    expect(volumes.offset).toBe(0)
  })

  it('instances fetchList 携带 offset；过滤变更重置偏移', async () => {
    const fn = mockFetch({ '/api/instances': { body: { instances: [] } } })
    const instances = useInstancesStore()
    instances.offset = 200
    await instances.fetchList()
    expect(String(fn.mock.calls[0][0])).toContain('offset=200')
    instances.filterProjectId = 'p-1'
    await instances.fetchList()
    expect(instances.offset).toBe(0)
    expect(String(fn.mock.calls[1][0])).toContain('offset=0')
    expect(String(fn.mock.calls[1][0])).toContain('project_id=p-1')
  })

  it('volumes 过滤变更重置偏移（向导/详情写入过滤亦生效）', async () => {
    mockFetch({ '/api/volumes': { body: { volumes: [] } } })
    const volumes = useVolumesStore()
    volumes.offset = 50
    volumes.filterProjectId = 'p-2'
    expect(volumes.offset).toBe(0)
  })
})

describe('catalog store（F16-fix 目录对接）', () => {
  it('fetchProjects 写入可见 Project 列表', async () => {
    mockFetch({ '/api/projects': { body: { projects: [{ id: 'p-1', node_id: 'n-1', user_id: 'u-1', incus_name: 'proj', instance_limit: null, created_at: '2026-11-25T00:00:00Z' }] } } })
    const catalog = useCatalogStore()
    await catalog.fetchProjects()
    expect(catalog.projects.data?.[0].id).toBe('p-1')
    expect(catalog.projects.gap).toBe(false)
  })

  it('fetchProjectPools 读取用户侧获准池目录（pools/configured/pool_ids）', async () => {
    const fn = mockFetch({
      '/api/projects/p-1/pools': { body: { pool_ids: ['pool-1'], pools: [{ id: 'pool-1', node_id: 'n-1', name: 'tank', driver: 'zfs', total_bytes: 100, used_bytes: 10, available_bytes: 90, is_default_root: true, observed_at: null }], configured: true } },
    })
    const catalog = useCatalogStore()
    await catalog.fetchProjectPools('p-1')
    const data = catalog.projectPools['p-1'].data
    expect(data?.configured).toBe(true)
    expect(data?.pools[0].id).toBe('pool-1')
    expect(data?.pool_ids).toEqual(['pool-1'])
    expect(String(fn.mock.calls[0][0])).toBe('/api/projects/p-1/pools')
  })

  it('fetchImages 走 GET /api/images?source_id=&arch=（F16-fix 路径）', async () => {
    const fn = mockFetch({
      '/api/images': { body: { images: [{ fingerprint: 'fp', architecture: 'x86_64', distribution: 'Ubuntu', release: 'noble', version: '20261118_07:42', variant: 'default', type: 'squashfs', aliases: ['ubuntu/noble'] }] } },
    })
    const catalog = useCatalogStore()
    await catalog.fetchImages('s-1', 'x86_64')
    const url = String(fn.mock.calls[0][0])
    expect(url).toContain('/api/images')
    expect(url).toContain('source_id=s-1')
    expect(url).toContain('arch=x86_64')
    expect(catalog.images['s-1'].data?.[0].type).toBe('squashfs')
    expect(catalog.images['s-1'].data?.[0].aliases).toEqual(['ubuntu/noble'])
  })

  it('fetchUsers 写入用户最小目录', async () => {
    mockFetch({ '/api/users': { body: { users: [{ id: 'u-1', username: 'alice' }] } } })
    const catalog = useCatalogStore()
    await catalog.fetchUsers()
    expect(catalog.users.data?.[0].username).toBe('alice')
  })

  it('镜像源拉取失败 → error（非 gap，明确错误不伪造）', async () => {
    mockFetch({ '/api/images': { status: 502, body: { error: { code: 'image_source_unavailable', message: '镜像源拉取失败', reason: 'image_source_unavailable' } } } })
    const catalog = useCatalogStore()
    await catalog.fetchImages('s-1')
    expect(catalog.images['s-1'].error?.code).toBe('image_source_unavailable')
    expect(catalog.images['s-1'].gap).toBe(false)
    expect(catalog.images['s-1'].data).toBeNull()
  })
})
