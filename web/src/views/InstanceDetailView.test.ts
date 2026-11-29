// InstanceDetailView：关联卷「未知」不得断言为「无」（M5）。
// 卷列表不可用（403/未加载）或分页未覆盖时显示「无法确认关联卷」；
// 仅当列表完整覆盖归属 Project（首页未满且过滤一致）才可断言「未关联」。
import { describe, expect, it } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'
import { mockFetch, PERMISSIONS_USER, type MockResponse } from '@/test/helpers'
import { useSessionStore } from '@/stores/session'
import InstanceDetailView from './InstanceDetailView.vue'

function instanceJSON() {
  return {
    id: 'i-1',
    project_id: 'p-1',
    node_id: 'n-1',
    name: 'inst-1',
    lifecycle_state: 'running',
    desired_config: { root_disk: { size_bytes: 10737418240 } },
    observed_state: null,
    observed_at: null,
    config_version: 1,
    ssh_address: null,
    created_job_id: null,
    created_at: '2026-11-26T00:00:00Z',
    updated_at: '2026-11-26T00:00:00Z',
    gpus: [],
  }
}

function volumeJSON(overrides: Record<string, unknown> = {}) {
  return {
    id: 'v-1',
    project_id: 'p-1',
    node_id: 'n-1',
    pool_id: 'pool-1',
    name: 'home-vol',
    size_bytes: 1073741824,
    state: 'available',
    attached_instance_id: null,
    linux_account: null,
    linux_uid: null,
    linux_gid: null,
    config_version: 1,
    observed_state: null,
    observed_at: null,
    created_at: '2026-11-26T00:00:00Z',
    updated_at: '2026-11-26T00:00:00Z',
    ...overrides,
  }
}

function makeRouter(): Router {
  const stub = { template: '<div />' }
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: stub },
      { path: '/instances/:id', name: 'instance-detail', component: InstanceDetailView },
      { path: '/volumes/:id', name: 'volume-detail', component: stub },
      { path: '/jobs/:id', name: 'job-detail', component: stub },
    ],
  })
}

async function mountDetail(volumesResp: MockResponse) {
  const pinia = createPinia()
  setActivePinia(pinia)
  mockFetch({
    '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-27T12:00:00Z' } },
    '/api/me/permissions': { body: PERMISSIONS_USER },
    // 具体路径先插入（mockFetch 前缀匹配，避免详情路由吞掉子资源路径）。
    'GET /api/instances/i-1/metrics': { status: 404, body: { error: { code: 'not_found', message: '无观测' } } },
    'GET /api/instances/i-1/ssh': {
      body: { instance_id: 'i-1', node_id: 'n-1', lifecycle_state: 'running', ready: false, reasons: [], desired_version: 1, applied_version: null, connection: null },
    },
    'GET /api/instances/i-1': { body: { instance: instanceJSON() } },
    '/api/jobs': { body: { jobs: [] } },
    '/api/volumes': volumesResp,
  })
  const session = useSessionStore()
  await session.bootstrap()
  const router = makeRouter()
  router.push('/instances/i-1')
  await router.isReady()
  const wrapper = mount(InstanceDetailView, { global: { plugins: [pinia, router] } })
  await flushPromises()
  return wrapper
}

describe('InstanceDetailView 关联卷展示（M5）', () => {
  it('卷列表 403（仅实例级 view）→ 无法确认，不断言未关联', async () => {
    const wrapper = await mountDetail({ status: 403, body: { error: { code: 'forbidden', message: '无此操作权限', reason: 'no_grant' } } })
    expect(wrapper.text()).toContain('无法确认关联卷')
    expect(wrapper.text()).not.toContain('未关联独立卷')
  })

  it('列表完整覆盖（首页未满）且无关联 → 未关联独立卷', async () => {
    const wrapper = await mountDetail({ body: { volumes: [volumeJSON()] } })
    expect(wrapper.text()).toContain('未关联独立卷')
    expect(wrapper.text()).not.toContain('无法确认关联卷')
  })

  it('列表含关联卷 → 展示卷名链接', async () => {
    const wrapper = await mountDetail({ body: { volumes: [volumeJSON({ state: 'attached', attached_instance_id: 'i-1' })] } })
    expect(wrapper.text()).toContain('home-vol')
    expect(wrapper.text()).not.toContain('未关联独立卷')
  })

  it('满页（可能截断）且未命中 → 无法确认，不断言未关联', async () => {
    const page = Array.from({ length: 50 }, (_, i) => volumeJSON({ id: `v-${i}`, name: `vol-${i}` }))
    const wrapper = await mountDetail({ body: { volumes: page } })
    expect(wrapper.text()).toContain('无法确认关联卷')
    expect(wrapper.text()).not.toContain('未关联独立卷')
  })
})
