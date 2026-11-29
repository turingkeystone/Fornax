<script setup lang="ts">
// 主布局：侧边菜单（按权限展示，内联 SVG 图标）+ 顶栏（用户名/会话到期/登出）+ 内容区。
// 侧边栏/顶栏为半透明材质层，页面内容在其下滚动；路由切换用 transform/opacity 过渡。
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ElAside,
  ElContainer,
  ElHeader,
  ElMain,
  ElMenu,
  ElMenuItem,
  ElButton,
  ElTooltip,
  ElDivider,
} from 'element-plus'
import { useSessionStore } from '@/stores/session'
import { usePermission } from '@/composables/usePermission'
import { formatTime } from '@/utils/format'
import ErrorAlert from '@/components/ErrorAlert.vue'
import NavIcon from '@/components/NavIcon.vue'

const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const { isAdmin } = usePermission()

const activePath = computed(() => {
  const path = route.path
  if (path.startsWith('/nodes')) return '/nodes'
  if (path.startsWith('/projects')) return '/projects'
  if (path.startsWith('/instances')) return '/instances'
  if (path.startsWith('/volumes')) return '/volumes'
  if (path.startsWith('/gpus')) return '/gpus'
  if (path.startsWith('/ssh/grants')) return '/ssh/grants'
  if (path.startsWith('/ssh/keys')) return '/ssh/keys'
  if (path.startsWith('/jobs')) return '/jobs'
  if (path.startsWith('/drift')) return '/drift'
  if (path.startsWith('/alerts')) return '/alerts'
  if (path.startsWith('/audit')) return '/audit'
  return path
})

const SECTION_TITLES: Record<string, string> = {
  '/instances': '实例管理',
  '/volumes': '独立数据卷',
  '/gpus': 'GPU 管理',
  '/jobs': '操作任务',
  '/drift': '配置漂移',
  '/ssh/keys': '我的 SSH 公钥',
  '/ssh/grants': '授权管理',
  '/nodes': '节点管理',
  '/projects': 'Project 管理',
  '/alerts': '压力告警',
  '/audit': '管理操作审计',
}
const sectionTitle = computed(() => SECTION_TITLES[activePath.value] ?? '')

async function onLogout() {
  await session.logout()
  await router.push({ name: 'login' })
}
</script>

<template>
  <ElContainer class="layout">
    <ElAside
      width="220px"
      class="layout-aside fx-glass-heavy fx-edge-right"
    >
      <div class="layout-brand">
        <svg
          class="brand-mark"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="1.8"
          stroke-linecap="round"
          stroke-linejoin="round"
          aria-hidden="true"
        >
          <path d="M12 3c1 3-3 4.5-3 8a3 3 0 0 0 6 0c0-1.2-.5-2.2-1-3 2.5 1 4 3.2 4 5.5A6 6 0 0 1 6 13.5C6 8.5 10.5 6.5 12 3Z" />
        </svg>
        <div class="brand-text">
          <span class="brand-name">Fornax</span>
          <span class="brand-sub">Incus 多节点管理</span>
        </div>
      </div>
      <ElMenu
        :router="true"
        :default-active="activePath"
        class="layout-menu"
      >
        <ElMenuItem index="/instances">
          <NavIcon name="instance" />
          <span>实例</span>
        </ElMenuItem>
        <ElMenuItem index="/volumes">
          <NavIcon name="volume" />
          <span>数据卷</span>
        </ElMenuItem>
        <ElMenuItem index="/gpus">
          <NavIcon name="gpu" />
          <span>GPU</span>
        </ElMenuItem>
        <ElMenuItem index="/jobs">
          <NavIcon name="jobs" />
          <span>操作任务</span>
        </ElMenuItem>
        <ElMenuItem index="/drift">
          <NavIcon name="drift" />
          <span>配置漂移</span>
        </ElMenuItem>
        <ElMenuItem index="/ssh/keys">
          <NavIcon name="key" />
          <span>SSH 公钥</span>
        </ElMenuItem>
        <template v-if="isAdmin">
          <ElDivider class="menu-divider" />
          <ElMenuItem index="/nodes">
            <NavIcon name="node" />
            <span>节点管理</span>
          </ElMenuItem>
          <ElMenuItem index="/projects">
            <NavIcon name="project" />
            <span>Project 管理</span>
          </ElMenuItem>
          <ElMenuItem index="/ssh/grants">
            <NavIcon name="grant" />
            <span>授权管理</span>
          </ElMenuItem>
          <ElMenuItem index="/alerts">
            <NavIcon name="alert" />
            <span>压力告警</span>
          </ElMenuItem>
          <ElMenuItem index="/audit">
            <NavIcon name="audit" />
            <span>管理审计</span>
          </ElMenuItem>
        </template>
      </ElMenu>
    </ElAside>
    <ElContainer class="layout-body">
      <ElHeader class="layout-header fx-glass fx-edge-bottom">
        <span class="header-title">{{ sectionTitle }}</span>
        <span class="header-spacer" />
        <template v-if="session.user">
          <ElTooltip
            :content="`会话到期：${formatTime(session.user.session_expires_at)}`"
            placement="bottom"
          >
            <span class="header-user">{{ session.user.username }}</span>
          </ElTooltip>
          <ElButton
            size="small"
            @click="onLogout"
          >
            登出
          </ElButton>
        </template>
      </ElHeader>
      <ElMain class="layout-main">
        <ErrorAlert
          v-if="session.permissionsError"
          :error="session.permissionsError"
        />
        <RouterView v-slot="{ Component }">
          <Transition
            name="page"
            mode="out-in"
          >
            <component :is="Component" />
          </Transition>
        </RouterView>
      </ElMain>
    </ElContainer>
  </ElContainer>
</template>

<style scoped>
.layout {
  display: block;
  min-height: 100vh;
}
/* 侧边栏固定，重材质；内容滚动时其右缘渐变遮罩替代硬边框 */
.layout-aside {
  position: fixed;
  top: 0;
  bottom: 0;
  left: 0;
  z-index: 40;
  overflow-y: auto;
  border-right: none;
}
.layout-brand {
  display: flex;
  align-items: center;
  gap: var(--fx-space-3);
  padding: var(--fx-space-4);
}
.brand-mark {
  width: 26px;
  height: 26px;
  color: var(--el-color-primary);
  flex-shrink: 0;
}
.brand-text {
  display: flex;
  flex-direction: column;
}
.brand-name {
  font-weight: 700;
  font-size: var(--fx-text-md);
  letter-spacing: -0.02em;
  line-height: 1.2;
}
.brand-sub {
  font-size: var(--fx-text-xs);
  color: var(--fx-text-2);
  line-height: 1.4;
}
.layout-menu {
  border-right: none;
  background: transparent;
  padding-bottom: var(--fx-space-4);
}
.layout-menu :deep(.el-menu-item) {
  display: flex;
  align-items: center;
  gap: 10px;
}
.menu-divider {
  margin: var(--fx-space-2) var(--fx-space-3);
}
.layout-body {
  display: flex;
  flex-direction: column;
  margin-left: 220px;
  min-height: 100vh;
}
/* 顶栏粘性轻材质，内容在其下滚动 */
.layout-header {
  position: sticky;
  top: 0;
  z-index: 30;
  display: flex;
  align-items: center;
  gap: var(--fx-space-3);
  height: 56px;
  flex-shrink: 0;
  padding: 0 var(--fx-space-5);
  border-bottom: none;
}
.header-title {
  font-weight: 600;
  font-size: var(--fx-text-sm);
  color: var(--fx-text-2);
  letter-spacing: 0;
}
.header-spacer {
  flex: 1;
}
/* 半透明表面上用高对比文字，不用灰字 */
.header-user {
  color: var(--fx-text-1);
  font-weight: 500;
}
.layout-main {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  padding: var(--fx-space-5) var(--fx-space-6);
  overflow: visible;
}
</style>
