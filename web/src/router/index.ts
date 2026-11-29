// 路由：业务视图全部懒加载；全局守卫经 session store 引导会话（F03）。
// 门控只做展示层（设计 §2.2）：admin 路由无权限重定向首页，后端仍逐请求校验。

import { createRouter, createWebHistory } from 'vue-router'
import { useSessionStore } from '@/stores/session'

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: () => import('@/views/LoginView.vue'),
      meta: { public: true },
    },
    {
      path: '/',
      component: () => import('@/layouts/MainLayout.vue'),
      redirect: '/instances',
      children: [
        { path: 'nodes', name: 'nodes', component: () => import('@/views/NodesView.vue'), meta: { admin: true } },
        { path: 'nodes/:id', name: 'node-detail', component: () => import('@/views/NodeDetailView.vue'), meta: { admin: true } },
        { path: 'projects', name: 'projects', component: () => import('@/views/ProjectsView.vue'), meta: { admin: true } },
        { path: 'instances', name: 'instances', component: () => import('@/views/InstancesView.vue') },
        {
          path: 'instances/new',
          name: 'instance-create',
          component: () => import('@/views/InstanceCreateView.vue'),
          meta: { createInstance: true },
        },
        { path: 'instances/:id', name: 'instance-detail', component: () => import('@/views/InstanceDetailView.vue') },
        { path: 'volumes', name: 'volumes', component: () => import('@/views/VolumesView.vue') },
        { path: 'volumes/:id', name: 'volume-detail', component: () => import('@/views/VolumeDetailView.vue') },
        { path: 'gpus', name: 'gpus', component: () => import('@/views/GpusView.vue') },
        { path: 'ssh/keys', name: 'ssh-keys', component: () => import('@/views/SshKeysView.vue') },
        { path: 'ssh/grants', name: 'grants', component: () => import('@/views/GrantsView.vue'), meta: { admin: true } },
        { path: 'jobs', name: 'jobs', component: () => import('@/views/JobsView.vue') },
        { path: 'jobs/:id', name: 'job-detail', component: () => import('@/views/JobDetailView.vue') },
        { path: 'drift', name: 'drift', component: () => import('@/views/DriftView.vue') },
        { path: 'alerts', name: 'alerts', component: () => import('@/views/AlertsView.vue'), meta: { admin: true } },
        { path: 'audit', name: 'audit', component: () => import('@/views/AuditView.vue'), meta: { admin: true } },
      ],
    },
    {
      path: '/:pathMatch(.*)*',
      name: 'not-found',
      component: () => import('@/views/NotFoundView.vue'),
      meta: { public: true },
    },
  ],
})

router.beforeEach(async (to) => {
  if (to.meta.public) return true
  const session = useSessionStore()
  await session.bootstrap()
  if (!session.isAuthenticated) {
    return { name: 'login' }
  }
  if (to.meta.admin && !session.isAdmin) {
    return { name: 'instances' }
  }
  if (to.meta.createInstance && !session.isAdmin) {
    const allowed = session.permissions?.projects.some((p) => p.permissions.includes('instance_create')) ?? false
    if (!allowed) return { name: 'instances' }
  }
  return true
})

export default router
