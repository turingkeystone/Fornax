<script setup lang="ts">
// 视图页头：标题 + 一句说明 + 右侧操作区，各视图间距一致。
defineProps<{
  title: string
  description?: string
}>()
</script>

<template>
  <div class="page-header">
    <div class="page-header-text">
      <h1 class="page-title">
        {{ title }}
      </h1>
      <p
        v-if="description"
        class="page-desc"
      >
        {{ description }}
      </p>
    </div>
    <div class="page-actions">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.page-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: var(--fx-space-3);
  margin-bottom: var(--fx-space-4);
}
.page-title {
  margin: 0;
  font-size: var(--fx-text-lg);
  letter-spacing: -0.02em;
  line-height: 1.2;
}
.page-desc {
  margin: var(--fx-space-1) 0 0;
  color: var(--fx-text-2);
  font-size: var(--fx-text-sm);
  line-height: 1.5;
  max-width: 60ch;
}
.page-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--fx-space-2);
}
</style>
