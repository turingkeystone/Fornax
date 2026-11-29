// v-can 指令：无权限不渲染操作项（挂载/更新时移除元素）。
// 权限可能动态变化的场景用 usePermission().can + v-if（响应式）；
// 指令用于静态操作项（移除后不恢复，权限摘要变化时视图应重新渲染）。

import type { Directive } from 'vue'
import { usePermission, type CanQuery } from '@/composables/usePermission'

export const canDirective: Directive<HTMLElement, CanQuery> = {
  mounted(el, binding) {
    removeIfDenied(el, binding.value)
  },
  updated(el, binding) {
    removeIfDenied(el, binding.value)
  },
}

function removeIfDenied(el: HTMLElement, query: CanQuery): void {
  if (!query) return
  const { can } = usePermission()
  if (!can(query)) {
    el.parentNode?.removeChild(el)
  }
}
