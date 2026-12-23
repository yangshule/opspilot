<template>
  <header class="panel-header">
    <div class="header-left">
      <button
        class="header-sidebar-toggle"
        :class="{ 'is-collapsed': sidebarCollapsed }"
        :title="sidebarCollapsed ? '展开侧边栏' : '收起侧边栏'"
        @click="$emit('toggle-sidebar')"
      >
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
          <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
          <line x1="9" y1="3" x2="9" y2="21" />
        </svg>
      </button>
      <div class="header-breadcrumb">
        <span class="breadcrumb-root">1Panel · OpsPilot</span>
        <span class="breadcrumb-separator">/</span>
        <span class="breadcrumb-active">{{ currentTabTitle }}</span>
      </div>
    </div>

    <div class="header-right">
      <!-- 实时主机水位监控 (CPU / 内存) -->
      <div class="header-gauge">
        <span class="gauge-label">CPU:</span>
        <span class="gauge-value">{{ Math.round(cpuUsage) }}%</span>
        <div class="gauge-bar-bg">
          <div class="gauge-bar-fill" :style="{ width: `${Math.min(100, Math.round(cpuUsage))}%` }"></div>
        </div>
      </div>

      <div class="header-gauge">
        <span class="gauge-label">MEM:</span>
        <span class="gauge-value">{{ Math.round(memUsage) }}%</span>
        <div class="gauge-bar-bg">
          <div class="gauge-bar-fill" :style="{ width: `${Math.min(100, Math.round(memUsage))}%` }"></div>
        </div>
      </div>

      <div class="header-divider header-divider-gauge"></div>

      <!-- 状态药丸 -->
      <div class="header-status-pill">
        <span class="status-dot" :class="{ active: goConnected }"></span>
        <span>{{ goConnected ? 'Go 沙箱在线 (:50051)' : 'Go 守护待命' }}</span>
      </div>

      <div class="header-status-pill header-pill-secondary">
        <span class="status-dot" :class="{ active: llmConfigured }"></span>
        <span>{{ llmConfigured ? `DeepSeek [${llmModel}]` : '内置规则引擎' }}</span>
      </div>

      <div class="header-divider header-divider-status"></div>

      <!-- 操作员 Profile 与身份下拉 (Module 16) -->
      <div class="header-user-wrapper" style="position: relative;">
        <div class="header-user" @click="toggleDropdown">
          <div class="user-avatar">{{ avatarText }}</div>
          <div class="user-meta">
            <span class="user-name">{{ currentUsername }}</span>
            <span class="user-role">{{ currentRole }}</span>
          </div>
        </div>

        <div v-if="showDropdown" class="user-dropdown-menu">
          <div class="dropdown-header">
            <div class="dropdown-name">{{ displayName }} ({{ currentUsername }})</div>
            <div class="dropdown-role">{{ currentRole }}</div>
            <div class="dropdown-credit">安全信用分: {{ creditScore.toFixed(1) }} / 100.0</div>
          </div>
          <div class="dropdown-divider"></div>
          <div class="dropdown-title">快速切换体验角色:</div>
          <button class="dropdown-item" @click="switchRole('admin')">
            <span class="role-pill role-admin">ADMIN</span>
            <span>admin (系统总管理员)</span>
          </button>
          <button class="dropdown-item" @click="switchRole('senior_sre')">
            <span class="role-pill role-senior">SENIOR</span>
            <span>senior_sre (资深 SRE 架构师)</span>
          </button>
          <button class="dropdown-item" @click="switchRole('sre_lead')">
            <span class="role-pill role-senior">SENIOR</span>
            <span>sre_lead (资深 SRE 二审)</span>
          </button>
          <button class="dropdown-item" @click="switchRole('junior_sre')">
            <span class="role-pill role-junior">JUNIOR</span>
            <span>junior_sre (初级 SRE 运维)</span>
          </button>
          <button class="dropdown-item" @click="switchRole('auditor')">
            <span class="role-pill role-auditor">AUDITOR</span>
            <span>auditor (安全审计员)</span>
          </button>
        </div>
      </div>
    </div>
  </header>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch } from 'vue';
import { useRoute } from 'vue-router';
import { ElMessage } from 'element-plus';
import { loginAuth, getCurrentUser } from '@/api/ops';

const props = withDefaults(
  defineProps<{
    cpuUsage?: number;
    memUsage?: number;
    goConnected?: boolean;
    llmConfigured?: boolean;
    llmModel?: string;
    sidebarCollapsed?: boolean;
  }>(),
  {
    cpuUsage: 36,
    memUsage: 61,
    goConnected: false,
    llmConfigured: false,
    llmModel: 'DeepSeek-V3',
    sidebarCollapsed: false
  }
);

defineEmits<{
  (e: 'toggle-sidebar'): void;
}>();

const route = useRoute();

const currentUsername = ref('admin');
const displayName = ref('系统总管理员');
const currentRole = ref('ROLE_ADMIN');
const creditScore = ref(100.0);
const showDropdown = ref(false);

const avatarText = computed(() => {
  const map: Record<string, string> = {
    admin: 'ADM',
    senior_sre: 'SRE',
    sre_lead: 'LEA',
    junior_sre: 'JUN',
    auditor: 'AUD',
  };
  return map[currentUsername.value] || currentUsername.value.slice(0, 3).toUpperCase();
});

const ROUTE_TITLE_MAP: Record<string, string> = {
  '/dashboard': '综合态势大盘',
  '/workflow': '多智能体推演工作台',
  '/approvals': '人机协同审批中心',
  '/chaos': '混沌工程靶场',
  '/copilot': 'AI SRE Copilot 终端',
  '/runbooks': 'SOP 预案知识库',
  '/terminal': '受控交互终端',
  '/security': '安全画像与大盘',
  '/services': '微服务精细化治理大盘',
  '/logs': '统一日志检索与分析',
};

const currentTabTitle = computed(() => {
  return ROUTE_TITLE_MAP[route.path] || (route.meta.title as string) || '控制台';
});

const fetchProfile = async () => {
  try {
    const res = await getCurrentUser();
    if (res?.success && res.data?.user) {
      creditScore.value = res.data.user.credit_score;
      displayName.value = res.data.user.display_name;
      currentRole.value = res.data.user.role;
      currentUsername.value = res.data.user.username;
    }
  } catch (e) {
    // 忽略未登录时的静默失败
  }
};

let headerTimer: any = null;
onMounted(() => {
  fetchProfile();
  headerTimer = setInterval(fetchProfile, 4000);
});

onUnmounted(() => {
  if (headerTimer) {
    clearInterval(headerTimer);
    headerTimer = null;
  }
});

watch(() => route.path, () => {
  fetchProfile();
});

const toggleDropdown = () => {
  showDropdown.value = !showDropdown.value;
};

const switchRole = async (username: string) => {
  const pwdMap: Record<string, string> = {
    admin: 'Admin@2026!',
    senior_sre: 'Senior@2026!',
    sre_lead: 'Senior@2026!',
    junior_sre: 'Junior@2026!',
    auditor: 'Auditor@2026!',
  };
  const roleNameMap: Record<string, { role: string; name: string }> = {
    admin: { role: 'ROLE_ADMIN', name: '系统总管理员' },
    senior_sre: { role: 'ROLE_SENIOR_SRE', name: '资深 SRE 架构师' },
    sre_lead: { role: 'ROLE_SENIOR_SRE', name: '资深 SRE 二审' },
    junior_sre: { role: 'ROLE_JUNIOR_SRE', name: '初级 SRE 运维' },
    auditor: { role: 'ROLE_AUDITOR', name: '安全审计员' },
  };

  try {
    const res = await loginAuth({ username, password: pwdMap[username] });
    if (res && res.success && res.data) {
      localStorage.setItem('opspilot_jwt_token', res.data.access_token);
      localStorage.setItem('opspilot_jwt_refresh', res.data.refresh_token);
      currentUsername.value = res.data.user.username;
      displayName.value = res.data.user.display_name;
      currentRole.value = res.data.user.role;
      creditScore.value = res.data.user.credit_score;
      ElMessage.success(`已切换当前操作员: ${displayName.value} (${currentRole.value})`);
    } else {
      currentUsername.value = username;
      displayName.value = roleNameMap[username].name;
      currentRole.value = roleNameMap[username].role;
      ElMessage.success(`切换身份为: ${displayName.value}`);
    }
  } catch (e) {
    currentUsername.value = username;
    displayName.value = roleNameMap[username].name;
    currentRole.value = roleNameMap[username].role;
    ElMessage.success(`切换身份为: ${displayName.value}`);
  } finally {
    showDropdown.value = false;
  }
};
</script>

<style scoped lang="scss">
.panel-header {
  height: var(--header-height);
  background: var(--panel-header-bg);
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: nowrap;
  gap: 12px;
  padding: 0 20px;
  flex-shrink: 0;
  z-index: 90;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1 1 auto;
  overflow: hidden;
}

.header-sidebar-toggle {
  width: 30px;
  height: 30px;
  flex-shrink: 0;
  border: 1px solid #ebeef5;
  background: #ffffff;
  color: #606266;
  border-radius: 4px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: all 0.18s ease;
}

.header-sidebar-toggle:hover,
.header-sidebar-toggle.is-collapsed {
  border-color: var(--panel-primary);
  color: var(--panel-primary);
  background: rgba(0, 94, 235, 0.06);
}

.header-breadcrumb {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  min-width: 0;
  white-space: nowrap;
}

.breadcrumb-root {
  color: #8f959e;
  font-weight: 500;
  flex-shrink: 0;
}

.breadcrumb-separator {
  color: #a8abb2;
  flex-shrink: 0;
}

.breadcrumb-active {
  color: #1f2329;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.header-right {
  display: flex;
  align-items: center;
  flex-wrap: nowrap;
  flex-shrink: 0;
  white-space: nowrap;
  gap: 14px;
}

.header-gauge {
  display: flex;
  align-items: center;
  flex-shrink: 0;
  gap: 6px;
  font-size: 11.5px;
  font-family: var(--font-mono);
}

.gauge-label {
  color: #646a73;
  font-weight: 600;
}

.gauge-value {
  color: #1f2329;
  min-width: 26px;
  font-weight: 700;
}

.gauge-bar-bg {
  width: 44px;
  height: 5px;
  background: #ebeef5;
  border-radius: 3px;
  overflow: hidden;
}

.gauge-bar-fill {
  height: 100%;
  background: var(--panel-primary);
  border-radius: 3px;
  transition: width 0.3s ease;
}

.header-divider {
  width: 1px;
  height: 18px;
  background: var(--panel-border);
}

.header-status-pill {
  display: flex;
  align-items: center;
  flex-shrink: 0;
  white-space: nowrap;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 4px;
  background: #fafafa;
  border: 1px solid var(--panel-border);
  font-size: 11px;
  color: #646a73;
}

.status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #a8abb2;

  &.active {
    background: #67c23a;
  }
}

.header-user {
  display: flex;
  align-items: center;
  flex-shrink: 0;
  white-space: nowrap;
  gap: 8px;
  cursor: pointer;
  padding: 4px 8px;
  border-radius: 4px;
  transition: background 0.15s ease;

  &:hover {
    background: var(--panel-color-primary-light-9);
  }
}

.user-meta {
  display: flex;
  flex-direction: column;
  line-height: 1.2;
}

.user-name {
  font-size: 12px;
  font-weight: 600;
  color: #1f2329;
}

.user-role {
  font-size: 10px;
  color: #646a73;
}

.user-dropdown-menu {
  position: absolute;
  top: calc(100% + 8px);
  right: 0;
  width: 250px;
  background: #ffffff;
  border: 1px solid var(--panel-border-light);
  border-radius: 4px;
  box-shadow: 0 6px 20px rgba(0, 0, 0, 0.1);
  z-index: 1000;
  padding: 10px;
}

.dropdown-header {
  padding: 6px 10px;
  background: #fafafa;
  border-radius: 4px;
}

.dropdown-name {
  font-weight: 600;
  font-size: 13px;
  color: #1f2329;
}

.dropdown-role {
  font-size: 11px;
  color: #005eeb;
  margin-top: 2px;
}

.dropdown-credit {
  font-size: 11px;
  color: #67c23a;
  margin-top: 4px;
}

.dropdown-divider {
  height: 1px;
  background: #e4e7ed;
  margin: 8px 0;
}

.dropdown-title {
  font-size: 11px;
  color: #8f959e;
  padding: 4px 10px;
  font-weight: 600;
}

.dropdown-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  background: transparent;
  border: none;
  border-radius: 6px;
  color: #606266;
  font-size: 12px;
  cursor: pointer;
  text-align: left;
  transition: background 0.15s ease, color 0.15s ease;

  &:hover {
    background: rgba(0, 94, 235, 0.15);
    color: #005eeb;
  }
}

.role-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 4px;
  font-family: var(--font-mono);

  &.role-admin { background: rgba(0, 94, 235, 0.2); color: #005eeb; border: 1px solid rgba(0, 94, 235, 0.3); }
  &.role-senior { background: rgba(0, 94, 235, 0.2); color: #005eeb; border: 1px solid rgba(0, 94, 235, 0.3); }
  &.role-junior { background: rgba(103, 194, 58, 0.2); color: #67c23a; border: 1px solid rgba(103, 194, 58, 0.3); }
  &.role-auditor { background: rgba(230, 162, 60, 0.2); color: #e6a23c; border: 1px solid rgba(230, 162, 60, 0.3); }
}

@media (max-width: 1360px) {
  .gauge-bar-bg { display: none; }
  .header-right { gap: 10px; }
}

@media (max-width: 1180px) {
  .header-gauge,
  .header-divider-gauge { display: none; }
}

@media (max-width: 960px) {
  .header-pill-secondary,
  .breadcrumb-root,
  .breadcrumb-separator { display: none; }
}

@media (max-width: 768px) {
  .panel-header { padding: 0 12px; gap: 8px; }
  .header-status-pill,
  .header-divider-status,
  .header-user .user-meta { display: none; }
}
</style>
