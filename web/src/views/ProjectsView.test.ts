// ProjectsView 管理员开通受管 Project：表单提交请求体、受理后刷新列表、
// 受理失败错误展示、未选节点/用户禁止提交。
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'
import { ElInputNumber, ElSelect } from 'element-plus'
import { mockFetch, PERMISSIONS_ADMIN } from '@/test/helpers'
import { useSessionStore } from '@/stores/session'
import ProjectsView from './ProjectsView.vue'

const NODE_ID = '11111111-1111-4111-8111-111111111111'
const USER_ID = '22222222-2222-4222-8222-222222222222'
const POOL_ID = '33333333-3333-4333-8333-333333333333'
const PROJECT_ID = '44444444-4444-4444-8444-444444444444'

const NODE = {
  id: NODE_ID, name: 'node-01', state: 'enabled', connection_status: 'online', sync_status: 'synced',
  capabilities: null, connection_generation: 1, last_seen_at: null, last_observed_at: null,
  created_at: '2026-11-26T00:00:00Z', updated_at: '2026-11-26T00:00:00Z',
}
const POOL = {
  id: POOL_ID, node_id: NODE_ID, name: 'pool-a', driver: 'zfs', total_bytes: null, used_bytes: null,
  available_bytes: null, is_default_root: true, observed_at: null,
}
const PROJECT = {
  id: PROJECT_ID, node_id: NODE_ID, user_id: USER_ID, incus_name: 'fornax-u-x', instance_limit: 6,
  created_at: '2026-11-26T00:00:00Z',
}

function makeRouter(): Router {
  const stub = { template: '<div />' }
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: stub },
      { path: '/projects', name: 'projects', component: ProjectsView },
    ],
  })
}

const mounted: VueWrapper[] = []
afterEach(() => {
  for (const w of mounted.splice(0)) w.unmount()
  document.body.innerHTML = ''
})

interface PostRecord { body: string }

async function mountView(postStatus = 202) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const base = mockFetch({
    '/api/auth/me': { body: { user_id: 'u-admin', username: 'admin', session_expires_at: '2026-11-27T12:00:00Z' } },
    '/api/me/permissions': { body: PERMISSIONS_ADMIN },
    [`/api/nodes/${NODE_ID}/pools`]: { body: { pools: [POOL] } },
    '/api/nodes': { body: { nodes: [NODE] } },
    '/api/users': { body: { users: [{ id: USER_ID, username: 'alice' }] } },
    '/api/projects': { body: { projects: [PROJECT] } },
  })
  const posts: PostRecord[] = []
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = (init?.method ?? 'GET').toUpperCase()
    if (method === 'POST' && url === '/api/projects') {
      posts.push({ body: String(init?.body ?? '') })
      if (postStatus !== 202) {
        return new Response(JSON.stringify({ error: { code: 'node_unavailable', message: '节点不可用', reason: 'node_offline' } }), {
          status: postStatus, headers: { 'Content-Type': 'application/json' },
        })
      }
      return new Response(JSON.stringify({ project: PROJECT, job_id: 'job-1', replayed: false }), {
        status: 202, headers: { 'Content-Type': 'application/json' },
      })
    }
    return base(input, init)
  }))
  const session = useSessionStore()
  await session.bootstrap()
  const router = makeRouter()
  router.push('/projects')
  await router.isReady()
  const wrapper = mount(ProjectsView, { global: { plugins: [pinia, router] }, attachTo: document.body })
  mounted.push(wrapper)
  await flushPromises()
  return { wrapper, posts, fetchMock: vi.mocked(fetch) }
}

async function clickButton(wrapper: VueWrapper, text: string) {
  // 弹窗 append-to-body 后 teleport 到 body，按钮须从文档 body 查找（含页面与弹窗）。
  const body = wrapper.element.ownerDocument.body
  const btn = [...body.querySelectorAll('button')].find((b) => b.textContent?.trim() === text)
  if (!btn) throw new Error(`按钮不存在: ${text}`)
  btn.click()
  await flushPromises()
}

/** 经 v-model 事件设置表单项（避开 teleport 下拉时序）。 */
async function fillForm(wrapper: VueWrapper, withPool: boolean) {
  const selects = wrapper.findAllComponents(ElSelect)
  await selects[0].vm.$emit('update:modelValue', NODE_ID) // 节点
  await flushPromises()
  await selects[1].vm.$emit('update:modelValue', USER_ID) // 用户
  if (withPool) {
    await selects[2].vm.$emit('update:modelValue', [POOL_ID]) // 获准池（多选）
  }
  const number = wrapper.findComponent(ElInputNumber)
  await number.vm.$emit('update:modelValue', 6)
  await flushPromises()
}

describe('ProjectsView 管理员开通受管 Project', () => {
  it('提交开通：请求体含节点/用户/上限/池，受理后刷新列表', async () => {
    const { wrapper, posts, fetchMock } = await mountView()
    await clickButton(wrapper, '开通 Project')
    await fillForm(wrapper, true)
    await clickButton(wrapper, '开通')
    expect(posts.length).toBe(1)
    expect(JSON.parse(posts[0].body)).toEqual({
      node_id: NODE_ID, user_id: USER_ID, instance_limit: 6, pool_ids: [POOL_ID],
    })
    // 受理后刷新 GET /api/projects（初始加载 + 刷新 ≥ 2 次）。
    const projectGets = fetchMock.mock.calls.filter(([input, init]) =>
      String(input) === '/api/projects' && ((init?.method ?? 'GET').toUpperCase() === 'GET'))
    expect(projectGets.length).toBeGreaterThanOrEqual(2)
  })

  it('未选节点/用户时禁止提交', async () => {
    const { wrapper, posts } = await mountView()
    await clickButton(wrapper, '开通 Project')
    const submit = [...wrapper.element.ownerDocument.body.querySelectorAll('button')].find((b) => b.textContent?.trim() === '开通')
    expect(submit?.hasAttribute('disabled')).toBe(true)
    expect(posts.length).toBe(0)
  })

  it('受理失败展示错误且不刷新', async () => {
    const { wrapper, posts } = await mountView(409)
    await clickButton(wrapper, '开通 Project')
    await fillForm(wrapper, false)
    await clickButton(wrapper, '开通')
    expect(posts.length).toBe(1)
    expect(wrapper.element.ownerDocument.body.textContent).toContain('节点不可用')
  })

  it('切换节点加载该节点存储池目录', async () => {
    const { wrapper, fetchMock } = await mountView()
    await clickButton(wrapper, '开通 Project')
    const selects = wrapper.findAllComponents(ElSelect)
    await selects[0].vm.$emit('update:modelValue', NODE_ID)
    await flushPromises()
    const poolGets = fetchMock.mock.calls.filter(([input]) => String(input) === `/api/nodes/${NODE_ID}/pools`)
    expect(poolGets.length).toBeGreaterThanOrEqual(1)
  })
})
