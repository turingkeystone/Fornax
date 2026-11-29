// AuditView 审计时间过滤（复查 M5）：ElDatePicker value-format 须用未转义 Z
// token（dayjs 输出真实时区偏移，RFC3339 兼容），不得用转义 [Z]（字面量 Z
// 被后端按 UTC 解释，非 UTC 浏览器时区下查询窗口静默偏移）。
import { describe, expect, it } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'
import { ElDatePicker } from 'element-plus'
import dayjs from 'dayjs'
import { mockFetch, PERMISSIONS_ADMIN } from '@/test/helpers'
import { useSessionStore } from '@/stores/session'
import AuditView from './AuditView.vue'

// vitest 运行于 Node，process 为运行时全局；web tsconfig 未含 node 类型，
// 局部声明仅用于机制测试设置时区环境变量（不引入 @types/node 依赖）。
declare const process: { env: Record<string, string | undefined> }

function makeRouter(): Router {
  const stub = { template: '<div />' }
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: stub },
      { path: '/audit', name: 'audit', component: AuditView },
      { path: '/jobs/:id', name: 'job-detail', component: stub },
    ],
  })
}

async function mountAudit() {
  const pinia = createPinia()
  setActivePinia(pinia)
  mockFetch({
    '/api/auth/me': { body: { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-27T12:00:00Z' } },
    '/api/me/permissions': { body: PERMISSIONS_ADMIN },
    '/api/nodes': { body: { nodes: [] } },
    '/api/audit-events': { body: { events: [] } },
  })
  const session = useSessionStore()
  await session.bootstrap()
  const router = makeRouter()
  router.push('/audit')
  await router.isReady()
  const wrapper = mount(AuditView, { global: { plugins: [pinia, router] } })
  await flushPromises()
  return wrapper
}

describe('AuditView 审计时间过滤时区口径（M5）', () => {
  it('起止时间选择器 value-format 用真实偏移 Z token（非转义 [Z]）', async () => {
    const wrapper = await mountAudit()
    const pickers = wrapper.findAllComponents(ElDatePicker)
    expect(pickers.length).toBe(2)
    for (const p of pickers) {
      const fmt = p.props('valueFormat') as string
      expect(fmt).toBe('YYYY-MM-DDTHH:mm:ssZ')
      expect(fmt).not.toContain('[Z]')
    }
  })

  it('非 UTC 时区（UTC+8）：Z token 输出真实偏移，[Z] 字面量被按 UTC 误读偏移 +8h', () => {
    // 真实瞬间 03:00Z，在 UTC+8 浏览器本地为 11:00。
    const prevTZ = process.env.TZ
    process.env.TZ = 'Asia/Shanghai'
    try {
      const local = dayjs('2026-11-26T03:00:00Z')
      const expected = Date.parse('2026-11-26T03:00:00Z')
      // 修复后形态：未转义 Z → 真实偏移 +08:00，后端 RFC3339 解析还原同一瞬间。
      const fixed = local.format('YYYY-MM-DDTHH:mm:ssZ')
      expect(fixed).toBe('2026-11-26T11:00:00+08:00')
      expect(Date.parse(fixed)).toBe(expected)
      // 修复前形态：转义 [Z] → 字面量 Z，后端按 UTC 解释 11:00Z（偏移 +8h）。
      const broken = local.format('YYYY-MM-DDTHH:mm:ss[Z]')
      expect(broken).toBe('2026-11-26T11:00:00Z')
      expect(Date.parse(broken)).toBe(expected + 8 * 3600 * 1000)
    } finally {
      process.env.TZ = prevTZ
    }
  })
})