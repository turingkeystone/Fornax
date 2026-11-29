<script setup lang="ts">
// 状态标签（颜色/文案约定见 F16 规格 §6，映射在 utils/status.ts）。
import { ElTag } from 'element-plus'
import type { StatusDisplay } from '@/utils/status'

defineProps<{ display: StatusDisplay }>()
</script>

<template>
  <ElTag
    :type="display.type"
    size="small"
    effect="light"
    class="fx-status"
  >
    {{ display.label }}
  </ElTag>
</template>
