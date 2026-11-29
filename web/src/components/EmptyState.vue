<script setup lang="ts">
// 空态：图标 + 一句说明 + 主操作按钮（操作经默认插槽传入）。
defineProps<{
  description: string
}>()
</script>

<template>
  <div class="empty-state">
    <svg
      class="empty-icon"
      viewBox="0 0 48 48"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="M8 30V14a4 4 0 0 1 4-4h24a4 4 0 0 1 4 4v16" />
      <path d="M8 30h9l3 5h8l3-5h9v6a4 4 0 0 1-4 4H12a4 4 0 0 1-4-4v-6Z" />
    </svg>
    <p class="empty-desc">
      {{ description }}
    </p>
    <div class="empty-action">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--fx-space-2);
  padding: var(--fx-space-6) var(--fx-space-4);
  color: var(--fx-text-3);
}
.empty-icon {
  width: 48px;
  height: 48px;
  opacity: 0.65;
}
.empty-desc {
  margin: 0;
  color: var(--fx-text-2);
  font-size: var(--fx-text-sm);
  line-height: 1.5;
  text-align: center;
}
.empty-action {
  margin-top: var(--fx-space-2);
}
.empty-action:empty {
  display: none;
}
</style>
