<script setup lang="ts">
// JSON 只读展示（params/desired_changes/result/快照等）。
import { computed } from 'vue'
import { ElEmpty } from 'element-plus'

const props = defineProps<{ value: unknown; emptyText?: string }>()

const text = computed(() => {
  if (props.value === null || props.value === undefined) return ''
  try {
    return JSON.stringify(props.value, null, 2)
  } catch {
    return String(props.value)
  }
})
</script>

<template>
  <pre
    v-if="text"
    class="json-viewer"
  >{{ text }}</pre>
  <ElEmpty
    v-else
    :description="emptyText ?? '无数据'"
    :image-size="40"
  />
</template>

<style scoped>
.json-viewer {
  background: var(--el-fill-color-light);
  border: 1px solid var(--el-border-color-lighter);
  border-radius: var(--fx-radius-sm);
  padding: 8px 12px;
  font-family: var(--fx-font-mono);
  font-size: 12px;
  line-height: 1.6;
  overflow: auto;
  max-height: 320px;
  margin: 0;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
