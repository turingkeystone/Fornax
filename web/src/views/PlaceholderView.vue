<script setup lang="ts">
// 占位视图：未开放页面的兜底展示。
import { ElCard } from 'element-plus'
</script>

<template>
  <ElCard class="placeholder-card">
    <template #header>
      <span>Fornax</span>
    </template>
    <p>此页面尚未开放，请从左侧菜单进入已开放的功能。</p>
  </ElCard>
</template>

<style scoped>
.placeholder-card {
  max-width: 640px;
  margin: 48px auto;
}
</style>
