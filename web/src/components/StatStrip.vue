<script setup lang="ts">
// 轻量统计条：列表页顶部一行小统计。数据由视图从既有 store 计算，
// 无数据时传空数组即不渲染，不显示假数字。
interface StatItem {
  label: string
  value: number
  tone?: 'success' | 'warning' | 'danger' | 'info' | 'neutral'
}

defineProps<{
  items: StatItem[]
  /** 统计口径说明（如分页列表仅统计当前页）。 */
  note?: string
}>()
</script>

<template>
  <div
    v-if="items.length"
    class="stat-strip"
  >
    <span
      v-for="item in items"
      :key="item.label"
      class="stat-item"
    >
      <span
        class="stat-dot"
        :class="`stat-dot-${item.tone ?? 'neutral'}`"
      />
      <span class="stat-label">{{ item.label }}</span>
      <span class="stat-value">{{ item.value }}</span>
    </span>
    <span
      v-if="note"
      class="stat-note"
    >{{ note }}</span>
  </div>
</template>

<style scoped>
.stat-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--fx-space-4);
  padding: var(--fx-space-2) var(--fx-space-4);
  margin-bottom: var(--fx-space-3);
  background: var(--el-bg-color);
  border-radius: var(--fx-radius-sm);
  box-shadow: var(--fx-shadow-1);
  font-size: var(--fx-text-sm);
}
.stat-item {
  display: inline-flex;
  align-items: center;
  gap: var(--fx-space-2);
}
.stat-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}
.stat-dot-success { background: var(--fx-success); }
.stat-dot-warning { background: var(--fx-warning); }
.stat-dot-danger { background: var(--fx-danger); }
.stat-dot-info { background: var(--fx-info); }
.stat-dot-neutral { background: var(--fx-neutral); }
.stat-label {
  color: var(--fx-text-2);
}
.stat-value {
  font-weight: 650;
  font-variant-numeric: tabular-nums;
  color: var(--fx-text-1);
}
.stat-note {
  margin-left: auto;
  color: var(--fx-text-3);
  font-size: var(--fx-text-xs);
}
</style>
