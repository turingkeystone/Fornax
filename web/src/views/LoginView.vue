<script setup lang="ts">
// 登录：整页跳转 /api/auth/login（控制器 302 → ZITADEL，Authorization Code + PKCE，F03）。
// 回调成功后控制器种会话 Cookie 并 302 至 /，路由守卫恢复会话。
import { onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElButton, ElCard } from 'element-plus'
import { useSessionStore } from '@/stores/session'
import ErrorAlert from '@/components/ErrorAlert.vue'

const session = useSessionStore()
const router = useRouter()

onMounted(async () => {
  await session.bootstrap()
  if (session.isAuthenticated) {
    await router.replace({ name: 'instances' })
  }
})

function login() {
  session.loginRedirect()
}
</script>

<template>
  <div class="login-page">
    <ElCard class="login-card">
      <div class="login-brand">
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
        <span class="brand-name">Fornax</span>
      </div>
      <p class="login-tagline">
        管理多台服务器上的 Incus 容器与 SSH 接入。
      </p>
      <ErrorAlert :error="session.bootstrapError" />
      <p class="login-hint">
        使用团队账号登录，登录过程由平台安全处理。
      </p>
      <ElButton
        type="primary"
        size="large"
        class="login-btn"
        :loading="session.status === 'loading'"
        @click="login"
      >
        使用 ZITADEL 登录
      </ElButton>
    </ElCard>
  </div>
</template>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: var(--fx-space-5);
  box-sizing: border-box;
  /* 材质背景：静态柔和渐变（不做全视口动画） */
  background:
    radial-gradient(60rem 30rem at 15% -10%, color-mix(in srgb, var(--el-color-primary) 14%, transparent), transparent 60%),
    radial-gradient(50rem 28rem at 110% 110%, color-mix(in srgb, var(--fx-warning) 10%, transparent), transparent 60%),
    var(--fx-bg-page);
}
.login-card {
  width: 420px;
  max-width: 100%;
  text-align: center;
}
.login-card:hover {
  transform: none;
}
.login-brand {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: var(--fx-space-3);
}
.brand-mark {
  width: 34px;
  height: 34px;
  color: var(--el-color-primary);
}
.brand-name {
  font-size: var(--fx-text-xl);
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.1;
}
.login-tagline {
  margin: var(--fx-space-2) 0 var(--fx-space-5);
  color: var(--fx-text-2);
  font-size: var(--fx-text-base);
  line-height: 1.5;
}
.login-hint {
  margin: 0 0 var(--fx-space-4);
  color: var(--fx-text-2);
  font-size: var(--fx-text-sm);
  line-height: 1.5;
}
.login-btn {
  width: 100%;
}
</style>
