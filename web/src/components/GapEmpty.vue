<script setup lang="ts">
// 接口尚未提供（501）时的空态：不伪装数据，说明功能未开放与降级入口。
import { ElEmpty, ElAlert } from 'element-plus'

defineProps<{
  /** 缺失的端点描述（仅用于调试定位，不展示给用户）。 */
  endpoint: string
  /** 降级操作说明。 */
  hint?: string
}>()
</script>

<template>
  <div class="gap-empty">
    <ElEmpty description="功能尚未开放">
      <ElAlert
        type="info"
        :closable="false"
        show-icon
        title="功能尚未开放"
      >
        <p>这部分能力还在建设中，开放后这里会自动显示数据。</p>
        <p v-if="hint">
          {{ hint }}
        </p>
      </ElAlert>
    </ElEmpty>
    <slot />
  </div>
</template>

<style scoped>
.gap-empty {
  padding: 12px 0;
}
.gap-empty p {
  margin: 4px 0;
}
</style>
