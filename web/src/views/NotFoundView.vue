<script setup lang="ts">
import { ElButton } from 'element-plus'
import { useRouter } from 'vue-router'
import EmptyState from '@/components/EmptyState.vue'

const router = useRouter()
</script>

<template>
  <div class="not-found">
    <EmptyState description="页面不存在，可能已被移除或地址有误。">
      <ElButton
        type="primary"
        @click="router.push('/')"
      >
        返回首页
      </ElButton>
    </EmptyState>
  </div>
</template>

<style scoped>
.not-found {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
}
</style>
