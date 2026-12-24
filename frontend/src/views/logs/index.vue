<template>
  <div class="logs-view">
    <!-- 顶部状态卡片 -->
    <div class="el-card status-card">
      <div class="status-header">
        <div class="title-group">
          <div class="title-text">
            <span>全景统一日志中心与 Drain 在线模板挖掘</span>
            <span class="el-tag el-tag--primary el-tag--small">Drain 3.0 前缀树</span>
            <span class="el-tag el-tag--warning el-tag--small">稀有异常模式检测</span>
          </div>
          <div class="desc-text">
            基于 Drain 3.0 算法在线解析非结构化日志，自动归约日志模板，提取高基数动态参数，并对稀有突发异常日志进行特征评分。
          </div>
        </div>
        <div class="actions-group">
          <button class="el-button el-button--default el-button--small" @click="fetchLogs()">
            刷新日志流
          </button>
        </div>
      </div>
    </div>

    <!-- 检索与过滤工具栏 -->
    <div class="el-card filter-card" style="flex-direction: column; align-items: stretch;">
      <div style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap;">
        <div class="filter-item">
          <span class="filter-label">微服务:</span>
          <select class="chat-input filter-select" v-model="filterService">
            <option value="">全部微服务</option>
            <option value="payment-gateway">payment-gateway</option>
            <option value="order-service">order-service</option>
            <option value="auth-service">auth-service</option>
            <option value="inventory-service">inventory-service</option>
            <option value="nginx-gateway">nginx-gateway</option>
            <option value="mysql-primary">mysql-primary</option>
            <option value="system-sandbox">system-sandbox</option>
          </select>
        </div>

        <div class="filter-item">
          <span class="filter-label">危险程度:</span>
          <div style="display: inline-flex; gap: 4px; background: #f2f4f8; padding: 2px; border-radius: 6px;">
            <button
              v-for="r in riskOptions"
              :key="r.key"
              class="el-button el-button--small"
              :class="filterLevel === r.key ? 'el-button--primary' : 'el-button--default'"
              @click="selectRiskLevel(r.key)"
            >
              {{ r.label }}
            </button>
          </div>
        </div>

        <div class="filter-item flex-1">
          <span class="filter-label">关键词:</span>
          <input type="text" class="chat-input" v-model="filterKeyword" placeholder="输入日志关键词或正则搜索..." @keydown.enter="fetchLogs()" />
        </div>

        <div class="filter-actions">
          <button class="el-button el-button--primary el-button--small" @click="fetchLogs()">查询检索</button>
          <button class="el-button el-button--default el-button--small" @click="resetFilters">重置条件</button>
        </div>
      </div>

      <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap; border-top: 1px dashed #ebeef5; padding-top: 8px;">
        <span class="filter-label">日期时段(精确到小时):</span>
        <input type="date" v-model="startDate" class="chat-input" style="width: 130px; padding: 3px 6px; font-size: 12px;" @change="fetchLogs()" />
        <select v-model="startHour" class="chat-input" style="width: 72px; padding: 3px 6px; font-size: 12px;" @change="fetchLogs()">
          <option v-for="h in hourOptions" :key="'s'+h" :value="h">{{ h }}时</option>
        </select>
        <span class="filter-label">至</span>
        <input type="date" v-model="endDate" class="chat-input" style="width: 130px; padding: 3px 6px; font-size: 12px;" @change="fetchLogs()" />
        <select v-model="endHour" class="chat-input" style="width: 72px; padding: 3px 6px; font-size: 12px;" @change="fetchLogs()">
          <option v-for="h in hourOptions" :key="'e'+h" :value="h">{{ h }}时</option>
        </select>
        <button class="el-button el-button--default el-button--small" @click="setQuickHours(1)">近1小时</button>
        <button class="el-button el-button--default el-button--small" @click="setQuickHours(6)">近6小时</button>
        <button class="el-button el-button--default el-button--small" @click="setQuickHours(24)">今日</button>
        <button class="el-button el-button--default el-button--small" @click="setQuickHours(0)">全部时段</button>
      </div>
    </div>

    <!-- 3 大核心指标卡片 -->
    <div class="metrics-grid">
      <div class="el-card metric-card">
        <div class="metric-label">命中检索日志数</div>
        <div class="metric-value primary">{{ totalLogs }} 条</div>
        <div class="metric-sub">全栈微服务日志流</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">Drain 归并模板数</div>
        <div class="metric-value info">{{ templates.length }} 个</div>
        <div class="metric-sub">在线前缀树语义聚类</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">模板归约压缩率</div>
        <div class="metric-value success">{{ (clusteringRatio * 100).toFixed(1) }}%</div>
        <div class="metric-sub">海量日志低维特征抽象</div>
      </div>
    </div>

    <!-- 双栏布局：左侧模板集，右侧日志流视窗 -->
    <div class="logs-grid">
      <!-- Drain 模式画像列表 -->
      <div class="el-card panel-card templates-panel">
        <div class="panel-header">
          <div class="panel-title">Drain 挖掘模板集 (Log Templates)</div>
          <span class="el-tag el-tag--primary el-tag--small">点击模板过滤</span>
        </div>
        <div v-if="templates.length === 0" class="empty-state">
          未匹配到任何 Drain 模式模板
        </div>
        <div v-else class="templates-list">
          <div 
            v-for="tpl in templates" 
            :key="tpl.template_id" 
            class="template-card"
            :class="{ active: selectedTemplateId === tpl.template_id }"
            @click="handleSelectTemplate(tpl.template_id)"
          >
            <div class="template-head">
              <span class="code-badge template-id">#{{ tpl.template_id }}</span>
              <span class="template-count">{{ tpl.count }} 命中</span>
            </div>
            <div class="template-pattern">{{ tpl.pattern }}</div>
            <div class="template-footer">
              <span class="template-services">覆盖: {{ tpl.services.join(', ') || 'all' }}</span>
              <span 
                class="anomaly-badge"
                :class="tpl.is_anomaly || tpl.anomaly_score >= 0.6 ? 'high' : 'low'"
              >
                {{ tpl.is_anomaly || tpl.anomaly_score >= 0.6 ? '异常模式' : '常规模式' }} ({{ (tpl.anomaly_score * 100).toFixed(0) }}%)
              </span>
            </div>
            <div class="template-actions">
              <button class="tpl-link-btn" @click.stop="linkTemplateToRunbooks(tpl)">匹配 SOP</button>
              <button class="tpl-link-btn primary" @click.stop="linkTemplateToCopilot(tpl)">Copilot 排查</button>
            </div>
          </div>
        </div>
      </div>

      <!-- 实时日志流水视窗 -->
      <div class="el-card panel-card stream-panel">
        <div class="panel-header">
          <div class="panel-title">实时结构化日志流 (Structured Log Stream)</div>
          <div 
            class="filter-badge-text" 
            :class="{ clickable: selectedTemplateId }"
            @click="selectedTemplateId ? resetFilters() : null"
          >
            {{ selectedTemplateId ? `已过滤模板: #${selectedTemplateId} (点击清除)` : `显示 ${logs.length} 条流水` }}
          </div>
        </div>
        <div class="stream-window">
          <div v-if="logs.length === 0" class="empty-state">
            无匹配日志记录，可调整过滤条件重试
          </div>
          <div v-else class="stream-rows">
            <div v-for="l in logs" :key="l.id" class="stream-row">
              <span class="log-time">{{ l.timestamp }}</span>
              <span class="log-svc">[{{ l.service }}]</span>
              <span class="log-lvl" :class="l.level">{{ l.level }}</span>
              <span class="log-msg">{{ l.message }}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue';
import { useRouter } from 'vue-router';
import { ElMessage } from 'element-plus';
import { 
  queryLogs, 
  getLogTemplates, 
  type LogEntryItem, 
  type LogTemplateItem 
} from '@/api/ops';

const router = useRouter();
const filterService = ref('');
const filterLevel = ref('');
const filterKeyword = ref('');
const startDate = ref('');
const startHour = ref('00');
const endDate = ref('');
const endHour = ref('23');
const selectedTemplateId = ref<string | null>(null);
const hourOptions = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, '0'));
const riskOptions = [
  { key: '', label: '全部' },
  { key: 'INFO', label: '低危 INFO' },
  { key: 'WARN', label: '中危 WARN' },
  { key: 'ERROR', label: '高危 ERROR' },
  { key: 'CRITICAL', label: '极危 CRITICAL' },
  { key: 'ERROR,CRITICAL', label: '高危+' },
];

const logs = ref<LogEntryItem[]>([]);
const templates = ref<LogTemplateItem[]>([]);
const totalLogs = ref(0);
const clusteringRatio = ref(0.0);

const selectRiskLevel = (lvl: string) => {
  filterLevel.value = lvl;
  fetchLogs();
};

const setQuickHours = (hours: number) => {
  if (!hours) {
    startDate.value = '';
    endDate.value = '';
    startHour.value = '00';
    endHour.value = '23';
  } else {
    const now = new Date();
    const s = hours === 24 ? new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0) : new Date(now.getTime() - hours * 3600000);
    const fmt = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    startDate.value = fmt(s);
    startHour.value = String(s.getHours()).padStart(2, '0');
    endDate.value = fmt(now);
    endHour.value = String(now.getHours()).padStart(2, '0');
  }
  fetchLogs();
};

const fetchLogs = async (templateId?: string) => {
  try {
    const tid = templateId !== undefined ? templateId : selectedTemplateId.value;
    const res = await queryLogs({
      service: filterService.value || undefined,
      level: filterLevel.value || undefined,
      keyword: filterKeyword.value || undefined,
      template_id: tid || undefined,
      start_time: startDate.value ? `${startDate.value} ${startHour.value}` : undefined,
      end_time: endDate.value ? `${endDate.value} ${endHour.value}` : undefined,
      limit: 100
    });

    if (res?.success && res.data) {
      logs.value = res.data.logs || [];
      templates.value = res.data.templates || [];
      totalLogs.value = res.data.total || 0;
      clusteringRatio.value = res.data.clustering_ratio || 0.0;
    }
  } catch (e) {
    ElMessage.error('查询日志数据失败');
  }
};

const handleSelectTemplate = (tid: string) => {
  if (selectedTemplateId.value === tid) {
    selectedTemplateId.value = null;
    fetchLogs('');
  } else {
    selectedTemplateId.value = tid;
    fetchLogs(tid);
  }
};

const extractTemplateKeyword = (tpl: LogTemplateItem): string => {
  const cleaned = tpl.pattern.replace(/<\*>/g, ' ').replace(/\s+/g, ' ').trim();
  const svc = tpl.services?.[0] || filterService.value || '';
  return svc || cleaned.split(' ').slice(0, 3).join(' ');
};

const linkTemplateToRunbooks = (tpl: LogTemplateItem) => {
  const q = extractTemplateKeyword(tpl);
  router.push({ path: '/runbooks', query: { q } });
};

const linkTemplateToCopilot = (tpl: LogTemplateItem) => {
  const service = tpl.services?.[0] || filterService.value || '';
  const q = tpl.pattern.slice(0, 120);
  router.push({ path: '/copilot', query: { service, q } });
};

const resetFilters = () => {
  filterService.value = '';
  filterLevel.value = '';
  filterKeyword.value = '';
  startDate.value = '';
  endDate.value = '';
  startHour.value = '00';
  endHour.value = '23';
  selectedTemplateId.value = null;
  fetchLogs('');
};

onMounted(() => {
  fetchLogs();
});
</script>

<style scoped>
.logs-view {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.status-card {
  padding: 16px;
}

.status-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
}

.title-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.title-text {
  font-size: 16px;
  font-weight: 600;
  color: #1f2329;
  display: flex;
  align-items: center;
  gap: 8px;
}

.desc-text {
  font-size: 12px;
  color: #646a73;
  max-width: 820px;
  line-height: 1.5;
}

.actions-group {
  display: flex;
  gap: 8px;
  align-items: center;
}

.filter-card {
  padding: 12px 16px;
  display: flex;
  flex-direction: row;
  gap: 12px;
  align-items: center;
  flex-wrap: wrap;
}

.filter-item {
  display: flex;
  align-items: center;
  gap: 6px;
}

.filter-item.flex-1 {
  flex: 1;
  min-width: 200px;
}

.filter-label {
  font-size: 12px;
  color: #646a73;
  white-space: nowrap;
}

.filter-select {
  padding: 4px 8px;
  font-size: 12px;
  min-width: 120px;
}

.filter-actions {
  display: flex;
  gap: 8px;
}

.metrics-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 16px;
}

.metric-card {
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.metric-label {
  font-size: 12px;
  color: #646a73;
}

.metric-value {
  font-size: 24px;
  font-weight: 700;
  font-family: var(--font-mono);
}

.metric-value.primary { color: #005eeb; }
.metric-value.info { color: #005eeb; }
.metric-value.success { color: #67c23a; }

.metric-sub {
  font-size: 11px;
  color: #8f959e;
}

.logs-grid {
  display: grid;
  grid-template-columns: 380px 1fr;
  gap: 16px;
}

@media (max-width: 960px) {
  .logs-grid {
    grid-template-columns: 1fr;
  }
}

.panel-card {
  padding: 16px;
  display: flex;
  flex-direction: column;
}

.panel-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
}

.panel-title {
  font-size: 14px;
  font-weight: 600;
  color: #1f2329;
}

.filter-badge-text {
  font-size: 11px;
  color: #005eeb;
}

.filter-badge-text.clickable {
  cursor: pointer;
  text-decoration: underline;
}

.empty-state {
  text-align: center;
  padding: 30px;
  color: #8f959e;
  font-size: 13px;
}

.templates-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 520px;
  overflow-y: auto;
}

.template-card {
  background: #fafafa;
  border: 1px solid #e4e7ed;
  border-radius: 6px;
  padding: 10px 12px;
  cursor: pointer;
  transition: all 0.2s ease;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.template-card:hover {
  background: var(--panel-color-primary-light-9);
  border-color: #005eeb;
}

.template-card.active {
  border-color: #005eeb;

  background: rgba(0, 94, 235, 0.05);
}

.template-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.template-id {
  color: #005eeb;
}

.template-count {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  color: #005eeb;
  background: rgba(0, 94, 235, 0.12);
  padding: 1px 6px;
  border-radius: 4px;
}

.template-pattern {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: #1f2329;
  word-break: break-all;
  line-height: 1.4;
}

.template-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 10px;
  color: #646a73;
  margin-top: 2px;
}

.anomaly-badge {
  font-weight: 700;
  padding: 1px 6px;
  border-radius: 4px;
}

.anomaly-badge.high {
  background: rgba(245, 108, 108, 0.2);
  color: #f56c6c;
}

.anomaly-badge.low {
  background: rgba(103, 194, 58, 0.15);
  color: #67c23a;
}

.template-actions {
  display: flex;
  gap: 6px;
  justify-content: flex-end;
  margin-top: 6px;
  padding-top: 6px;
  border-top: 1px dashed #ebeef5;
}

.tpl-link-btn {
  padding: 2px 8px;
  font-size: 11px;
  border-radius: 4px;
  border: 1px solid #dcdfe6;
  background: #ffffff;
  color: #606266;
  cursor: pointer;
  transition: all 0.15s ease;
}

.tpl-link-btn:hover {
  border-color: #005eeb;
  color: #005eeb;
}

.tpl-link-btn.primary {
  background: rgba(0, 94, 235, 0.1);
  border-color: rgba(0, 94, 235, 0.3);
  color: #005eeb;
}

.tpl-link-btn.primary:hover {
  background: #005eeb;
  color: #ffffff;
}

.stream-window {
  background: var(--terminal-bg);
  border: 1px solid var(--terminal-border);
  border-radius: 4px;
  padding: 10px;
  max-height: 520px;
  overflow-y: auto;
  font-family: var(--font-mono);
  font-size: 12px;
}

.stream-rows {
  display: flex;
  flex-direction: column;
}

.stream-row {
  display: flex;
  align-items: baseline;
  gap: 10px;
  padding: 5px 8px;
  border-bottom: 1px solid rgba(255, 255, 255, 0.06);
  line-height: 1.5;
  color: #d4d4d4;
}

.stream-row:hover {
  background: rgba(255, 255, 255, 0.05);
}

.log-time {
  color: #8c8c8c;
  font-size: 11px;
  white-space: nowrap;
}

.log-svc {
  color: #69b1ff;
  font-weight: 600;
  font-size: 11px;
  white-space: nowrap;
}

.log-lvl {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 5px;
  border-radius: 3px;
  white-space: nowrap;
}

.log-lvl.INFO { background: rgba(64, 158, 255, 0.18); color: #69b1ff; }
.log-lvl.WARN { background: rgba(230, 162, 60, 0.18); color: #ffd666; }
.log-lvl.ERROR { background: rgba(245, 108, 108, 0.2); color: #ff8a8a; }
.log-lvl.CRITICAL { background: #cf1322; color: #ffffff; }

.log-msg {
  color: #d4d4d4;
  word-break: break-all;
  flex: 1;
}
</style>
