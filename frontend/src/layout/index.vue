<template>
  <div class="panel-layout">
    <!-- 1Panel 经典左侧导航栏 -->
    <Sidebar
      :pending-approvals="systemStatus?.stats?.pending_approvals"
      :collapsed="isSidebarCollapsed"
      @toggle-sidebar="toggleSidebar"
    />

    <!-- 1Panel 右侧主视区 -->
    <div class="panel-body">
      <!-- 顶部全局态势栏 -->
      <Header 
        :cpu-usage="cpuUsage"
        :mem-usage="memUsage"
        :go-connected="systemStatus?.go_daemon?.connected"
        :llm-configured="systemStatus?.llm?.configured"
        :llm-model="systemStatus?.llm?.model"
        :sidebar-collapsed="isSidebarCollapsed"
        @toggle-sidebar="toggleSidebar"
      />

      <!-- 1Panel 主视窗容器 -->
      <main class="panel-main">
        <router-view v-slot="{ Component }">
          <transition name="fade" mode="out-in">
            <component :is="Component" />
          </transition>
        </router-view>
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue';
import Sidebar from './Sidebar.vue';
import Header from './Header.vue';
import { getSystemStatus, getMetrics, type SystemStatus } from '@/api/ops';

const systemStatus = ref<SystemStatus | null>(null);
const cpuUsage = ref(36);
const memUsage = ref(61);
const isSidebarCollapsed = ref(false);
let timer: any = null;

const toggleSidebar = () => {
  isSidebarCollapsed.value = !isSidebarCollapsed.value;
  try {
    localStorage.setItem('1panel_sidebar_collapsed', isSidebarCollapsed.value ? '1' : '0');
  } catch (e) {}
  setTimeout(() => window.dispatchEvent(new Event('resize')), 260);
};

const refreshGlobalState = async () => {
  try {
    const status = await getSystemStatus();
    if (status) systemStatus.value = status;

    const metrics = await getMetrics();
    if (metrics?.history && metrics.history.length > 0) {
      const latest = metrics.history[metrics.history.length - 1];
      if (latest.cpu !== undefined) cpuUsage.value = latest.cpu;
      if (latest.mem !== undefined) memUsage.value = latest.mem;
    }
  } catch (e) {
    // 静默降级
  }
};

onMounted(() => {
  try {
    isSidebarCollapsed.value = localStorage.getItem('1panel_sidebar_collapsed') === '1';
  } catch (e) {}
  refreshGlobalState();
  timer = setInterval(refreshGlobalState, 4000);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
});
</script>

<style scoped lang="scss">
.panel-layout {
  display: flex;
  width: 100vw;
  height: 100vh;
  overflow: hidden;
  background: var(--panel-bg);
}

.panel-body {
  flex: 1;
  display: flex;
  flex-direction: column;
  height: 100vh;
  overflow: hidden;
  min-width: 0;
}

.panel-main {
  flex: 1;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 20px 24px;
  background: var(--panel-bg);
}

.fade-enter-active,
.fade-leave-active {
  transition: opacity 0.2s ease, transform 0.2s ease;
}

.fade-enter-from {
  opacity: 0;
  transform: translateY(4px);
}

.fade-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
</style>
