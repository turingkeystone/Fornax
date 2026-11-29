import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { ElLoading } from 'element-plus'

import './plugins/element-styles'
import './styles/base.css'
import App from './App.vue'
import router from './router'
import { setUnauthorizedHandler } from './api'
import { useSessionStore } from './stores/session'
import { canDirective } from './directives/permission'

const app = createApp(App)
const pinia = createPinia()

app.use(pinia)
app.use(router)
app.directive('can', canDirective)
// v-loading 指令按需注册（Element Plus 按需引入文档口径）。
app.directive('loading', ElLoading.directive)

// 401 → 会话清理 + 登录重定向（F03 会话失效；避免 store ↔ router 循环依赖）。
setUnauthorizedHandler(() => {
  const session = useSessionStore()
  session.clearLocal()
  if (router.currentRoute.value.name !== 'login') {
    void router.replace({ name: 'login' })
  }
})

app.mount('#app')
