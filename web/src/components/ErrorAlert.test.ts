// 错误展示组件：中文 message + reason 译文 + 冲突键（F16 规格 §5）。
import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { createPinia } from 'pinia'
import ErrorAlert from './ErrorAlert.vue'
import { ApiError } from '@/api/errors'

describe('ErrorAlert', () => {
  it('无错误不渲染', () => {
    const wrapper = mount(ErrorAlert, { props: { error: null }, global: { plugins: [createPinia()] } })
    expect(wrapper.find('.error-alert').exists()).toBe(false)
  })

  it('展示 message/code/reason 译文/冲突键', () => {
    const error = new ApiError(409, 'resource_conflict', '资源冲突', 'resource_locked', ['instance:x', 'volume:y'])
    const wrapper = mount(ErrorAlert, { props: { error }, global: { plugins: [createPinia()] } })
    expect(wrapper.text()).toContain('资源冲突')
    expect(wrapper.text()).toContain('resource_conflict')
    expect(wrapper.text()).toContain('资源被未决任务锁定')
    expect(wrapper.text()).toContain('instance:x')
    expect(wrapper.text()).toContain('volume:y')
  })

  it('未知 reason 原样展示', () => {
    const error = new ApiError(409, 'precondition_failed', '前置条件不满足', 'some_new_reason')
    const wrapper = mount(ErrorAlert, { props: { error }, global: { plugins: [createPinia()] } })
    expect(wrapper.text()).toContain('some_new_reason')
  })

  it('SSH 就绪原因译文', () => {
    const error = new ApiError(409, 'node_unavailable', '节点不可用', 'ssh_never_valid')
    const wrapper = mount(ErrorAlert, { props: { error }, global: { plugins: [createPinia()] } })
    expect(wrapper.text()).toContain('节点首次有效授权尚未生效')
  })
})
