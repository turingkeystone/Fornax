<script setup lang="ts">
// 配置上限 vs 实际用量（设计 §2.1/§5.2/§10.1）。
// 实际用量缺失时明确标注「暂无观测」，不伪造数据（F18-fix：实例实际用量
// 经节点侧采样写入 instances.observed_state；停机/未采样时仍可能缺失）。
import { computed } from 'vue'
import { ElProgress } from 'element-plus'
import { formatBytes } from '@/utils/format'

const props = defineProps<{
  label: string
  limit: number | null | undefined
  actual: number | null | undefined
  kind?: 'bytes' | 'count'
  observedAt?: string | null
  missingText?: string
}>()

const fmt = (v: number | null | undefined): string => {
  if (v === null || v === undefined) return '未设上限'
  return props.kind === 'bytes' ? formatBytes(v) : String(v)
}

const limitText = computed(() => (props.limit === null || props.limit === undefined ? '未设上限' : fmt(props.limit)))
const actualText = computed(() => (props.actual === null || props.actual === undefined ? null : fmt(props.actual)))
const percent = computed(() => {
  if (props.limit && props.actual !== null && props.actual !== undefined && props.limit > 0) {
    return Math.min(100, Math.round((props.actual / props.limit) * 100))
  }
  return null
})
</script>

<template>
  <div class="usage-meter">
    <div class="usage-label">
      {{ label }}
    </div>
    <div class="usage-values">
      <span>上限：{{ limitText }}</span>
      <span v-if="actualText !== null">实际：{{ actualText }}</span>
      <span
        v-else
        class="usage-missing"
      >实际：{{ props.missingText ?? '暂无观测' }}</span>
    </div>
    <ElProgress
      v-if="percent !== null"
      :percentage="percent"
      :status="percent >= 90 ? 'exception' : percent >= 75 ? 'warning' : 'success'"
      :stroke-width="8"
    />
  </div>
</template>

<style scoped>
.usage-meter {
  margin-bottom: var(--fx-space-2);
}
.usage-label {
  font-weight: 600;
  margin-bottom: 2px;
}
.usage-values {
  display: flex;
  gap: var(--fx-space-4);
  font-size: var(--fx-text-sm);
}
.usage-missing {
  color: var(--el-text-color-secondary);
}
</style>
