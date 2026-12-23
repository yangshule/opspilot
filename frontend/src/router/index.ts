import { createRouter, createWebHistory, RouteRecordRaw } from 'vue-router';
import Layout from '@/layout/index.vue';

const routes: Array<RouteRecordRaw> = [
  {
    path: '/',
    component: Layout,
    redirect: '/dashboard',
    children: [
      {
        path: 'dashboard',
        name: 'Dashboard',
        component: () => import('@/views/dashboard/index.vue'),
        meta: { title: '综合态势大盘' }
      },
      {
        path: 'services',
        name: 'ServicesTopology',
        component: () => import('@/views/services/index.vue'),
        meta: { title: '微服务与拓扑' }
      },
      {
        path: 'hosts',
        name: 'LinuxHosts',
        component: () => import('@/views/hosts/index.vue'),
        meta: { title: 'Linux 主机接入' }
      },
      {
        path: 'workflow',
        name: 'Workflow',
        component: () => import('@/views/workflow/index.vue'),
        meta: { title: '多智能体推演工作台' }
      },
      {
        path: 'approvals',
        name: 'Approvals',
        component: () => import('@/views/approvals/index.vue'),
        meta: { title: '人机协同审批中心' }
      },
      {
        path: 'chaos',
        name: 'Chaos',
        component: () => import('@/views/chaos/index.vue'),
        meta: { title: '混沌工程靶场' }
      },
      {
        path: 'copilot',
        name: 'Copilot',
        component: () => import('@/views/copilot/index.vue'),
        meta: { title: 'AI SRE Copilot 终端' }
      },
      {
        path: 'runbooks',
        name: 'Runbooks',
        component: () => import('@/views/runbooks/index.vue'),
        meta: { title: 'SOP 预案知识库' }
      },
      {
        path: 'terminal',
        name: 'Terminal',
        component: () => import('@/views/terminal/index.vue'),
        meta: { title: '受控交互终端' }
      },
      {
        path: 'security',
        name: 'SecurityAnalytics',
        component: () => import('@/views/security/index.vue'),
        meta: { title: '安全画像与大盘' }
      },
      {
        path: 'logs',
        name: 'UnifiedLogs',
        component: () => import('@/views/logs/index.vue'),
        meta: { title: '全景日志中心' }
      }
    ]
  }
];

const router = createRouter({
  history: createWebHistory(),
  routes
});

export default router;
