<script setup lang="ts">
// 侧边菜单图标：内联 SVG（无图标库依赖），stroke 继承文字颜色。
import { computed } from 'vue'

const props = defineProps<{ name: string }>()

// 简洁线性图标路径（24x24 viewBox，stroke 绘制）。
const PATHS: Record<string, string[]> = {
  // 实例：容器立方体
  instance: ['M21 8 12 3 3 8v8l9 5 9-5V8Z', 'M3 8l9 5 9-5', 'M12 13v8'],
  // 数据卷：存储盘
  volume: ['M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Z', 'M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6', 'M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'],
  // GPU：芯片
  gpu: ['M7 7h10v10H7z', 'M4 10h3M4 14h3M17 10h3M17 14h3M10 4v3M14 4v3M10 17v3M14 17v3'],
  // 操作任务：列表
  jobs: ['M8 6h13M8 12h13M8 18h13', 'M3.5 6h.01M3.5 12h.01M3.5 18h.01'],
  // 配置漂移：双向差异
  drift: ['M7 4v12', 'M7 16l-3-3M7 16l3-3', 'M17 20V8', 'M17 8l-3 3M17 8l3 3'],
  // SSH 公钥：钥匙
  key: ['M14.5 9.5a4.5 4.5 0 1 0-4.4 5.6L12 17h2v2h2v2h3v-3l-5.4-5.4a4.5 4.5 0 0 0 .9-3.1Z', 'M15.5 8.5h.01'],
  // 节点：服务器
  node: ['M4 4h16v7H4z', 'M4 13h16v7H4z', 'M7.5 7.5h.01M7.5 16.5h.01'],
  // Project：隔离边界（文件夹）
  project: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z'],
  // 授权：盾牌
  grant: ['M12 3l8 3v6c0 4.5-3.2 7.6-8 9-4.8-1.4-8-4.5-8-9V6l8-3Z', 'M9 12l2 2 4-4'],
  // 告警：铃
  alert: ['M18 9a6 6 0 1 0-12 0c0 6-2 7-2 7h16s-2-1-2-7', 'M10.5 20a1.7 1.7 0 0 0 3 0'],
  // 审计：文档
  audit: ['M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z', 'M14 3v6h6', 'M9 13h6M9 17h6'],
}

const paths = computed(() => PATHS[props.name] ?? PATHS.instance)
</script>

<template>
  <svg
    class="nav-icon"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.7"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path
      v-for="(d, i) in paths"
      :key="i"
      :d="d"
    />
  </svg>
</template>

<style scoped>
.nav-icon {
  width: 17px;
  height: 17px;
  flex-shrink: 0;
}
</style>
