<script setup lang="ts">
// 统一错误展示（F16 规格 §5）：后端中文 message + code + reason 译文 + 冲突键。
import { computed } from 'vue'
import { ElAlert, ElTag } from 'element-plus'
import { ApiError, reasonLabel } from '@/api/errors'

const props = defineProps<{ error: ApiError | null }>()

const reasonText = computed(() => (props.error?.reason ? reasonLabel(props.error.reason) : ''))
</script>

<template>
  <ElAlert
    v-if="error"
    type="error"
    :closable="false"
    show-icon
    class="error-alert"
  >
    <template #title>
      <span>{{ error.message }}</span>
      <span class="error-code">（{{ error.code }}<template v-if="error.status"> · HTTP {{ error.status }}</template>）</span>
    </template>
    <div
      v-if="reasonText"
      class="error-reason"
    >
      原因：{{ reasonText }}<template v-if="error.reason">
        （{{ error.reason }}）
      </template>
    </div>
    <div
      v-if="error.conflictKeys.length"
      class="error-conflicts"
    >
      冲突资源：
      <ElTag
        v-for="key in error.conflictKeys"
        :key="key"
        size="small"
        type="warning"
        class="conflict-tag"
      >
        {{ key }}
      </ElTag>
      <div class="conflict-hint">
        上述资源正被未完成的任务占用，可在「操作任务」中按目标查询。
      </div>
    </div>
  </ElAlert>
</template>

<style scoped>
.error-alert {
  margin-bottom: 12px;
}
.error-code {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.error-reason {
  margin-top: 4px;
}
.error-conflicts {
  margin-top: 4px;
}
.conflict-tag {
  margin-right: 4px;
}
.conflict-hint {
  color: var(--el-text-color-secondary);
  font-size: 12px;
  margin-top: 4px;
}
</style>
