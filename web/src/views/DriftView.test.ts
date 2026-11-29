// DriftView：卷漂移处置门控按资源归属 Project 直接判定（M4），
// 不依赖分页卷列表反查（卷不在列表首页/过滤残留时授权用户按钮被误隐藏）。
import { describe, expect, it } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'
import { mockFetch, PERMISSIONS_USER } from '@/test/helpers'
import { useSessionStore } from '@/stores/session'
import DriftView from './DriftView.vue'

const NODE_ID = '11111111-1111-4111-8111-111111111111'

function driftRow(overrides: Record<string, unknown> = {}) {
  return {
    id: 'd-1',
    node_id: NODE_ID,
    resource_kind: 'volume',
    resource_id: 'v-99',
    desired_snapshot: { size_bytes: 1 },
    actual_snapshot: { size_bytes: 2 },
    detected_at: '2026-11-26T00:00:00Z',
    status: 'open',
    resolution: null,
    resolved_by: null,
    resolved_at: null,
    resolution_job_id: null,
    ...overrides,
  }
}

function makeRouter(): Router {
  const stub = { template: '<div />' }
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: stub },
      { path: '/drift', name: 'drift', component: DriftView },
      { path: '/instances/:id', name: 'instance-detail', component: stub },
      { path: '/volumes/:id', name: 'volume-detail', component: stub },
      { path: '/jobs/:id', name: 'job-detail', component: stub },
    ],
  })
}

async function mountDrift(drifts: unknown[]) {
  const pinia = createPinia()
  setActivePinia(pinia)
  mockFetch({
    '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-27T12:00:00Z' } },
    '/api/me/permissions': { body: PERMISSIONS_USER },
    // 卷列表为空（模拟卷不在首页/过滤残留）：处置门控不得依赖它。
    '/api/volumes': { body: { volumes: [] } },
    [`/api/nodes/${NODE_ID}/drift`]: { body: { drifts } },
  })
  const session = useSessionStore()
  await session.bootstrap()
  const router = makeRouter()
  router.push('/drift')
  await router.isReady()
  const wrapper = mount(DriftView, { global: { plugins: [pinia, router] } })
  await flushPromises()
  return wrapper
}

async function selectNode(wrapper: ReturnType<typeof mount>) {
  await wrapper.find('input[placeholder="节点 UUID"]').setValue(NODE_ID)
  await flushPromises()
}

describe('DriftView 卷漂移处置门控（M4）', () => {
  it('卷不在卷列表但持归属 Project volume_manage → 处置按钮渲染', async () => {
    const wrapper = await mountDrift([driftRow({ project_id: 'p-1' })])
    await selectNode(wrapper)
    expect(wrapper.text()).toContain('以节点当前配置为准')
    expect(wrapper.text()).toContain('恢复为平台记录')
  })

  it('归属 Project 无 volume_manage → 不渲染处置按钮', async () => {
    const wrapper = await mountDrift([driftRow({ project_id: 'p-other' })])
    await selectNode(wrapper)
    expect(wrapper.text()).not.toContain('以节点当前配置为准')
    expect(wrapper.text()).not.toContain('恢复为平台记录')
  })

  it('project_id 缺失 → fail-closed 不渲染处置按钮', async () => {
    const wrapper = await mountDrift([driftRow()])
    await selectNode(wrapper)
    expect(wrapper.text()).not.toContain('以节点当前配置为准')
  })
})
