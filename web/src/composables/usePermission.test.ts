// 权限门控：admin 全通、逐项实例/Project 权限、Project view 派生实例 view、
// v-can 指令无权限不渲染（F16 规格 §4/§9）。
import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia, type Pinia } from 'pinia'
import { defineComponent, h, withDirectives } from 'vue'
import { mount } from '@vue/test-utils'
import { usePermission } from './usePermission'
import { canDirective } from '@/directives/permission'
import { useSessionStore } from '@/stores/session'
import type { PermissionsSummary } from '@/api/types'
import { PERMISSIONS_ADMIN, PERMISSIONS_USER } from '@/test/helpers'

let pinia: Pinia

function loginAs(permissions: PermissionsSummary) {
  const session = useSessionStore()
  session.user = { user_id: 'u-1', username: 'alice', session_expires_at: '2026-11-25T12:00:00Z' }
  session.permissions = permissions
  session.status = 'ready'
}

beforeEach(() => {
  pinia = createPinia()
  setActivePinia(pinia)
})

describe('usePermission', () => {
  it('platform_admin 全通（F04 E1）', () => {
    loginAs(PERMISSIONS_ADMIN)
    const { can, canInstance, canProject, canAnyProject } = usePermission()
    expect(can({ kind: 'platform' })).toBe(true)
    expect(canInstance('anything', 'instance_delete')).toBe(true)
    expect(canProject('anything', 'volume_manage')).toBe(true)
    expect(canAnyProject('instance_create')).toBe(true)
  })

  it('普通用户逐项实例权限', () => {
    loginAs(PERMISSIONS_USER)
    const { canInstance } = usePermission()
    expect(canInstance('i-1', 'power')).toBe(true)
    expect(canInstance('i-1', 'ssh')).toBe(true)
    expect(canInstance('i-1', 'resize')).toBe(false)
    expect(canInstance('i-1', 'instance_delete')).toBe(false)
    expect(canInstance('i-2', 'power')).toBe(false)
    expect(canInstance('unknown', 'view')).toBe(false)
  })

  it('Project view 派生实例只读可见性（F04 E4），不隐含操作', () => {
    loginAs({
      platform_admin: false,
      projects: [{ project_id: 'p-9', permissions: ['view'] }],
      instances: [{ instance_id: 'i-9', project_id: 'p-9', permissions: ['view'] }],
    })
    const { canInstance } = usePermission()
    expect(canInstance('i-9', 'view')).toBe(true)
    expect(canInstance('i-9', 'power')).toBe(false)
    expect(canInstance('i-9', 'ssh')).toBe(false)
  })

  it('Project 权限与聚合门控', () => {
    loginAs(PERMISSIONS_USER)
    const { canProject, canAnyProject } = usePermission()
    expect(canProject('p-1', 'volume_manage')).toBe(true)
    expect(canProject('p-1', 'instance_create')).toBe(false)
    expect(canAnyProject('volume_manage')).toBe(true)
    expect(canAnyProject('instance_create')).toBe(false)
  })

  it('未登录/空摘要全部拒绝（fail-closed）', () => {
    const { can, canInstance } = usePermission()
    expect(can({ kind: 'platform' })).toBe(false)
    expect(canInstance('i-1', 'view')).toBe(false)
  })
})

describe('v-can 指令', () => {
  const TestComp = defineComponent({
    setup() {
      return () =>
        h('div', [
          withDirectives(h('button', { id: 'start' }, '启动'), [
            [canDirective, { kind: 'instance', instanceId: 'i-1', permission: 'power' }],
          ]),
          withDirectives(h('button', { id: 'delete' }, '删除'), [
            [canDirective, { kind: 'instance', instanceId: 'i-1', permission: 'instance_delete' }],
          ]),
          withDirectives(h('button', { id: 'admin' }, '管理'), [[canDirective, { kind: 'platform' }]]),
        ])
    },
  })

  it('有权限渲染、无权限移除', () => {
    loginAs(PERMISSIONS_USER)
    const wrapper = mount(TestComp, { global: { plugins: [pinia] } })
    expect(wrapper.find('#start').exists()).toBe(true)
    expect(wrapper.find('#delete').exists()).toBe(false)
    expect(wrapper.find('#admin').exists()).toBe(false)
  })

  it('admin 全部渲染', () => {
    loginAs(PERMISSIONS_ADMIN)
    const wrapper = mount(TestComp, { global: { plugins: [pinia] } })
    expect(wrapper.find('#start').exists()).toBe(true)
    expect(wrapper.find('#delete').exists()).toBe(true)
    expect(wrapper.find('#admin').exists()).toBe(true)
  })
})
