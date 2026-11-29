// InstanceCreateView：幂等重放参数漂移（M7）。
// 响应丢失后：未改表单重试须复用同键（幂等防重复受理）；修改表单后重提
// 须重新生成键（不得同键重放旧任务令修改静默丢失）；重放成功须有提示。
import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'
import { ElMessage } from 'element-plus'
import { mockFetch, jsonResponse } from '@/test/helpers'
import InstanceCreateView from './InstanceCreateView.vue'

const PROJECT_ID = '22222222-2222-4222-8222-222222222222'
const SOURCE_ID = '33333333-3333-4333-8333-333333333333'
const NODE_ID = '11111111-1111-4111-8111-111111111111'
const FINGERPRINT = 'a'.repeat(64)

function makeRouter(): Router {
  const stub = { template: '<div />' }
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: stub },
      { path: '/instances/new', name: 'instance-create', component: InstanceCreateView },
      { path: '/jobs/:id', name: 'job-detail', component: stub },
    ],
  })
}

/** 响应头已到达但 body 传输中断（受理可能已成功，响应丢失窗口）。 */
function lostResponse(): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.error(new TypeError('terminated'))
    },
  })
  return new Response(stream, { status: 202, headers: { 'Content-Type': 'application/json' } })
}

interface PostRecord {
  key: string | undefined
  body: string
}

// 卸载清理：teleport 到 body 的下拉/消息残留会干扰后续用例的选项定位。
const mounted: VueWrapper[] = []
afterEach(() => {
  for (const w of mounted.splice(0)) w.unmount()
  document.body.innerHTML = ''
})

/** postMaker 按调用次序返回 POST /api/instances 响应；记录幂等键与请求体。 */
async function mountWizard(postMakers: Array<() => Response>) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const base = mockFetch({
    '/api/projects': { body: { projects: [{ id: PROJECT_ID, node_id: NODE_ID, user_id: 'u-1', incus_name: 'proj', instance_limit: null, created_at: '2026-11-26T00:00:00Z' }] } },
    '/api/image-sources': { body: { sources: [{ id: SOURCE_ID, name: 'images', remote_url: 'https://images.example.test', protocol: 'simplestreams', enabled: true }] } },
    '/api/images': { body: { images: [] } },
    '/api/volumes': { body: { volumes: [] } },
    [`/api/projects/${PROJECT_ID}/pools`]: { body: { pool_ids: [], pools: [], configured: false } },
  })
  const posts: PostRecord[] = []
  let call = 0
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = (init?.method ?? 'GET').toUpperCase()
    if (method === 'POST' && url === '/api/instances') {
      const headers = (init?.headers ?? {}) as Record<string, string>
      posts.push({ key: headers['Idempotency-Key'], body: String(init?.body ?? '') })
      const maker = postMakers[call] ?? postMakers[postMakers.length - 1]
      call += 1
      return maker()
    }
    return base(input, init)
  }))
  const router = makeRouter()
  router.push('/instances/new')
  await router.isReady()
  const wrapper = mount(InstanceCreateView, { global: { plugins: [pinia, router] } })
  mounted.push(wrapper)
  await flushPromises()
  return { wrapper, posts }
}

/** 等待下拉选项渲染（teleport 到 body，含过渡时序）。 */
async function waitForOption(value: string): Promise<Element> {
  for (let i = 0; i < 30; i++) {
    const hit = Array.from(document.body.querySelectorAll('.el-select-dropdown__item')).find((o) => o.textContent === value)
    if (hit) return hit
    await new Promise((r) => setTimeout(r, 10))
  }
  throw new Error(`下拉选项未出现: ${value}`)
}

/** ElSelect（allow-create）按表单项标签定位：输入过滤 → 展开下拉 → 点击选项。 */
async function selectByLabel(wrapper: VueWrapper, label: string, value: string) {
  const item = wrapper.findAll('.el-form-item').find((it) => it.find('.el-form-item__label').text() === label)
  if (!item) throw new Error(`表单项不存在: ${label}`)
  const input = item.find('input')
  await input.setValue(value)
  await input.trigger('click') // toggleMenu 展开下拉
  const opt = await waitForOption(value)
  opt.dispatchEvent(new MouseEvent('click', { bubbles: true }))
  await flushPromises()
}

async function clickButton(wrapper: VueWrapper, text: string) {
  const btn = wrapper.findAll('button').find((b) => b.text() === text)
  if (!btn) throw new Error(`按钮不存在: ${text}`)
  await btn.trigger('click')
  await flushPromises()
}

/** 驱动向导到确认页（名称可指定）。 */
async function fillWizard(wrapper: VueWrapper, name: string) {
  await selectByLabel(wrapper, '目标 Project', PROJECT_ID)
  await clickButton(wrapper, '下一步')
  await selectByLabel(wrapper, '镜像来源', SOURCE_ID)
  await selectByLabel(wrapper, '架构', 'x86_64')
  await selectByLabel(wrapper, '镜像', FINGERPRINT)
  await clickButton(wrapper, '下一步')
  await clickButton(wrapper, '下一步') // 独立卷留空
  await setName(wrapper, name)
  await clickButton(wrapper, '下一步')
}

async function setName(wrapper: VueWrapper, name: string) {
  const item = wrapper.findAll('.el-form-item').find((it) => it.find('.el-form-item__label').text() === '实例名称')
  if (!item) throw new Error('表单项不存在: 实例名称')
  await item.find('input').setValue(name)
}

describe('InstanceCreateView 幂等键载荷漂移（M7）', () => {
  it('响应丢失后未改表单重试：复用同键（幂等防重复受理）', async () => {
    const { wrapper, posts } = await mountWizard([lostResponse, lostResponse])
    await fillWizard(wrapper, 'inst-a')
    await clickButton(wrapper, '提交创建')
    await clickButton(wrapper, '提交创建')
    expect(posts.length).toBe(2)
    expect(posts[0].key).toBeTruthy()
    expect(posts[1].key).toBe(posts[0].key)
    expect(posts[1].body).toBe(posts[0].body)
  })

  it('响应丢失后修改表单重提：重新生成幂等键（修改不得静默丢失）', async () => {
    const { wrapper, posts } = await mountWizard([lostResponse, lostResponse])
    await fillWizard(wrapper, 'inst-a')
    await clickButton(wrapper, '提交创建')
    // 返回资源步骤改名后再提交。
    await clickButton(wrapper, '上一步')
    await setName(wrapper, 'inst-b')
    await clickButton(wrapper, '下一步')
    await clickButton(wrapper, '提交创建')
    expect(posts.length).toBe(2)
    expect(posts[0].key).toBeTruthy()
    expect(posts[1].key).toBeTruthy()
    expect(posts[1].key).not.toBe(posts[0].key)
    expect(posts[1].body).not.toBe(posts[0].body)
  })

  it('幂等重放成功：消息标注重复提交（返回此前创建的任务）', async () => {
    const spy = vi.spyOn(ElMessage, 'success').mockImplementation(() => ({ close: () => {} }) as never)
    try {
      const { wrapper } = await mountWizard([() => jsonResponse({ job: { id: 'j-1' }, replayed: true }, 200)])
      await fillWizard(wrapper, 'inst-a')
      await clickButton(wrapper, '提交创建')
      expect(spy).toHaveBeenCalled()
      expect(String(spy.mock.calls[0][0])).toContain('重复提交')
    } finally {
      spy.mockRestore()
    }
  })
})
