<template>
  <aside class="panel-sidebar" :class="{ collapsed: isCollapsed }">
    <div class="sidebar-brand">
      <div class="brand-icon-wrapper">
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2">
          <rect x="2" y="3" width="20" height="14" rx="2" ry="2" />
          <line x1="8" y1="21" x2="16" y2="21" />
          <line x1="12" y1="17" x2="12" y2="21" />
        </svg>
      </div>
      <div class="brand-info" v-if="!isCollapsed">
        <div class="brand-name">OpsPilot</div>
        <div class="brand-badge">AIOps Enterprise</div>
      </div>
    </div>

    <!-- 导航菜单 -->
    <nav class="sidebar-menu">
      <div class="menu-group-header" v-if="!isCollapsed">观测感知</div>
      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/dashboard' }" 
        @click="navigate('/dashboard')"
        title="综合态势大盘"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" />
          <rect x="14" y="14" width="7" height="7" /><rect x="3" y="14" width="7" height="7" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">综合态势大盘</span>
      </button>

      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/hosts' }" 
        @click="navigate('/hosts')"
        title="Linux 主机接入"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/>
          <line x1="6" y1="7" x2="6.01" y2="7"/><line x1="6" y1="17" x2="6.01" y2="17"/>
        </svg>
        <span class="menu-title" v-if="!isCollapsed">Linux 主机接入</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(103,194,58,0.15); color: #529b2e;">SSH</span>
      </button>

      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/services' }" 
        @click="navigate('/services')"
        title="微服务与拓扑"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <rect x="2" y="2" width="6" height="6" rx="1"/>
          <rect x="16" y="2" width="6" height="6" rx="1"/>
          <rect x="9" y="16" width="6" height="6" rx="1"/>
          <path d="M5 8v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8"/>
          <line x1="12" y1="13" x2="12" y2="16"/>
        </svg>
        <span class="menu-title" v-if="!isCollapsed">微服务与拓扑</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(56,189,248,0.15); color: #005eeb;">DAG</span>
      </button>

      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/logs' }" 
        @click="navigate('/logs')"
        title="全景日志中心"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
          <polyline points="14 2 14 8 20 8"/>
          <line x1="16" y1="13" x2="8" y2="13"/>
          <line x1="16" y1="17" x2="8" y2="17"/>
          <polyline points="10 9 9 9 8 9"/>
        </svg>
        <span class="menu-title" v-if="!isCollapsed">全景日志中心</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(168,85,247,0.15); color: #005eeb;">DRAIN</span>
      </button>

      <div class="menu-group-header" v-if="!isCollapsed">智能诊断</div>
      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/copilot' }" 
        @click="navigate('/copilot')"
        title="AI SRE Copilot"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">AI SRE Copilot</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(139,92,246,0.15); color: #005eeb;">AI</span>
      </button>

      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/workflow' }" 
        @click="navigate('/workflow')"
        title="多智能体工作台"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">多智能体工作台</span>
      </button>

      <div class="menu-group-header" v-if="!isCollapsed">知识演练</div>
      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/runbooks' }" 
        @click="navigate('/runbooks')"
        title="SOP 预案知识库"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" />
          <path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">SOP 预案知识库</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(16,185,129,0.15); color: #67c23a;">RAG</span>
      </button>

      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/chaos' }" 
        @click="navigate('/chaos')"
        title="混沌工程靶场"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">混沌工程靶场</span>
      </button>

      <div class="menu-group-header" v-if="!isCollapsed">安全执行</div>
      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/approvals' }" 
        @click="navigate('/approvals')"
        title="人机审批中心"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">人机审批中心</span>
        <span class="menu-tag" v-if="!isCollapsed && (pendingApprovals ?? 0) > 0">{{ pendingApprovals }}</span>
      </button>
      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/security' }" 
        @click="navigate('/security')"
        title="安全画像与大盘"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
        <span class="menu-title" v-if="!isCollapsed">安全画像与大盘</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(239,68,68,0.15); color: #f56c6c;">SOC</span>
      </button>

      <button 
        class="menu-item" 
        :class="{ active: currentRoute === '/terminal' }" 
        @click="navigate('/terminal')"
        title="受控交互终端"
      >
        <svg class="menu-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" />
        </svg>
        <span class="menu-title" v-if="!isCollapsed">受控交互终端</span>
        <span class="menu-tag" v-if="!isCollapsed" style="background: rgba(34,197,94,0.15); color: #67c23a;">AST</span>
      </button>
    </nav>

    <!-- 底部折叠切换按钮 -->
    <div class="sidebar-footer">
      <button class="sidebar-collapse-btn" @click="toggleCollapse" title="收起侧边栏">
        <svg class="collapse-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="15 18 9 12 15 6"></polyline>
        </svg>
        <span v-if="!isCollapsed">收起侧边栏</span>
      </button>
    </div>
  </aside>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';

const props = defineProps<{
  pendingApprovals?: number;
  collapsed?: boolean;
}>();

const emit = defineEmits<{
  (e: 'toggle-sidebar'): void;
}>();

const router = useRouter();
const route = useRoute();

const localCollapsed = ref(false);
const isCollapsed = computed(() => (props.collapsed !== undefined ? props.collapsed : localCollapsed.value));
const currentRoute = computed(() => route.path);

const navigate = (path: string) => {
  router.push(path);
};

const toggleCollapse = () => {
  if (props.collapsed !== undefined) {
    emit('toggle-sidebar');
    return;
  }
  localCollapsed.value = !localCollapsed.value;
  try {
    localStorage.setItem('1panel_sidebar_collapsed', localCollapsed.value ? '1' : '0');
  } catch (e) {}
};

onMounted(() => {
  try {
    if (localStorage.getItem('1panel_sidebar_collapsed') === '1') {
      localCollapsed.value = true;
    }
  } catch (e) {}
});
</script>

<style scoped lang="scss">
.panel-sidebar {
  width: var(--sidebar-width);
  min-width: 0;
  height: 100vh;
  background: var(--panel-sidebar-bg);
  border-right: 1px solid var(--panel-border);
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
  transition: width 0.24s cubic-bezier(0.4, 0, 0.2, 1), opacity 0.2s ease;
  z-index: 100;
  user-select: none;
  overflow: hidden;

  &.collapsed {
    width: 0;
    min-width: 0;
    border-right-width: 0;
    opacity: 0;
    pointer-events: none;
  }
}

.sidebar-brand {
  height: var(--header-height);
  padding: 0 16px;
  display: flex;
  align-items: center;
  gap: 10px;
  border-bottom: 1px solid var(--panel-border);
  background: rgba(255, 255, 255, 0.45);
  overflow: hidden;
}

.brand-icon-wrapper {
  width: 30px;
  height: 30px;
  border-radius: 4px;
  background: var(--panel-primary);
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
  flex-shrink: 0;
}

.brand-info {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  white-space: nowrap;
}

.brand-name {
  font-size: 14px;
  font-weight: 700;
  color: #1f2329;
  letter-spacing: 0.3px;
  line-height: 1.2;
}

.brand-badge {
  font-size: 10px;
  color: #8f959e;
  font-family: var(--font-mono);
  line-height: 1.3;
}

.sidebar-menu {
  flex: 1;
  padding: 6px 7px;
  overflow-y: auto;
  overflow-x: hidden;
  display: flex;
  flex-direction: column;
  gap: 0;
}

.menu-group-header {
  font-size: 11px;
  color: #8f959e;
  padding: 12px 12px 4px 12px;
  letter-spacing: 0.4px;
  white-space: nowrap;
}

.menu-item {
  position: relative;
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 40px;
  margin: 3px 0;
  padding: 8px 12px;
  border-radius: 4px;
  background: var(--panel-menu-item-bg);
  border: 1px solid transparent;
  box-shadow: 0 0 4px rgba(0, 94, 235, 0.08);
  color: #646a73;
  font-size: 13px;
  font-weight: 400;
  cursor: pointer;
  transition: background 0.18s ease, color 0.18s ease, border-color 0.18s ease;
  white-space: nowrap;
  text-align: left;

  &:hover {
    background: #ffffff;
    color: var(--panel-primary);
  }

  &.active {
    background: #ffffff;
    border: 2px solid var(--panel-primary);
    color: var(--panel-primary);
    font-weight: 600;
    box-shadow: 0 0 4px rgba(0, 94, 235, 0.1);

    &::before {
      content: "";
      position: absolute;
      left: 10px;
      top: 50%;
      transform: translateY(-50%);
      width: 4px;
      height: 14px;
      border-radius: 4px;
      background: var(--panel-primary);
    }
  }
}

.menu-icon {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  color: #8f959e;
}

.menu-item:hover .menu-icon,
.menu-item.active .menu-icon {
  color: var(--panel-primary);
}

.menu-title {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
}

.menu-tag {
  background: #f56c6c;
  color: #fff;
  font-size: 10px;
  font-weight: 600;
  line-height: 16px;
  padding: 0 6px;
  border-radius: 8px;
  font-family: var(--font-mono);
}

.sidebar-footer {
  height: 44px;
  padding: 0 12px;
  display: flex;
  align-items: center;
  border-top: 1px solid var(--panel-border);
  background: rgba(255, 255, 255, 0.3);
}

.sidebar-collapse-btn {
  background: transparent;
  border: none;
  color: #8f959e;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  width: 100%;
  height: 30px;
  padding: 0 8px;
  font-size: 12px;
  white-space: nowrap;
  border-radius: 4px;
  transition: all 0.2s ease;

  &:hover {
    background: #ffffff;
    color: var(--panel-primary);
  }
}

.collapse-icon {
  width: 15px;
  height: 15px;
  transition: transform 0.24s ease;
}
</style>
