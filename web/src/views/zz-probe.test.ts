// 创建向导渲染冒烟：步骤与关键表单项齐全（视图级测试的 DOM 定位基础）。
import { describe, expect, it } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import { mockFetch } from '@/test/helpers'
import InstanceCreateView from '@/views/InstanceCreateView.vue'

describe('InstanceCreateView 渲染', () => {
  it('五个步骤与关键表单项齐全', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    mockFetch({
      '/api/projects': { body: { projects: [] } },
      '/api/image-sources': { body: { sources: [] } },
      '/api/volumes': { body: { volumes: [] } },
    })
    const stub = { template: '<div />' }
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: stub },
        { path: '/instances/new', name: 'instance-create', component: InstanceCreateView },
        { path: '/jobs/:id', name: 'job-detail', component: stub },
      ],
    })
    router.push('/instances/new')
    await router.isReady()
    const wrapper = mount(InstanceCreateView, { global: { plugins: [pinia, router] } })
    await flushPromises()
    const labels = wrapper.findAll('.el-form-item__label').map((l) => l.text())
    for (const expected of ['目标 Project', '镜像来源', '架构', '镜像', '独立卷', '实例名称', 'CPU 上限', '内存（GiB）', '根盘（GiB）', '根盘池']) {
      expect(labels).toContain(expected)
    }
    expect(wrapper.findAll('button').some((b) => b.text() === '下一步')).toBe(true)
  })
})
