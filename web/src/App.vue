<script setup lang="ts">
// 根组件：ElConfigProvider 注册中文 locale（替代全量 app.use(ElementPlus, {locale})）。
import { ElConfigProvider } from 'element-plus'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
</script>

<template>
  <ElConfigProvider :locale="zhCn">
    <RouterView />
  </ElConfigProvider>
</template>
