<template>
  <div class="security-view">
    <!-- 顶部状态卡片 -->
    <div class="el-card status-card">
      <div class="status-header">
        <div class="title-group">
          <div class="title-text">
            <span>运维安全合规画像与高危审计大盘</span>
            <span class="el-tag el-tag--danger el-tag--small">SOC2 / ISO27001</span>
            <span class="el-tag el-tag--primary el-tag--small">Go AST 语法内核</span>
          </div>
          <div class="desc-text">
            基于操作员信用衰减模型与 Go AST 安全审计内核，全天候捕获高危违规、监控团队信用分，并为企业合规审计提供不可篡改的日志证据链。
          </div>
        </div>
        <div class="actions-group">
          <button class="el-button el-button--default el-button--small" @click="fetchData">
            刷新数据
          </button>
          <button class="el-button el-button--primary el-button--small" @click="handleExportReport">
            导出 SOC2 审计报告
          </button>
        </div>
      </div>
    </div>

    <!-- 4 大核心安全指标卡片 -->
    <div class="metrics-grid">
      <div class="el-card metric-card">
        <div class="metric-label">累计高危拦截数</div>
        <div class="metric-value danger">{{ summary.total_intercepted || 0 }} 次</div>
        <div class="metric-sub">实时阻断破坏性指令</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">高危拦截阻断率</div>
        <div class="metric-value primary">{{ (summary.block_rate ?? 100.0).toFixed(1) }}%</div>
        <div class="metric-sub">Go AST 物理沙箱防护</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">团队平均信用分</div>
        <div class="metric-value success">{{ (summary.avg_credit_score ?? 100.0).toFixed(1) }}</div>
        <div class="metric-sub">半衰期7天指数平滑恢复</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">当前熔断锁定人数</div>
        <div class="metric-value warning">{{ summary.circuit_breaker_count || 0 }} 人</div>
        <div class="metric-sub">分值低于60分自动锁死</div>
      </div>
    </div>

    <!-- 中部双栏：操作员信用画像榜 & 违规类型分布 -->
    <div class="panels-grid">
      <!-- 操作员画像榜 -->
      <div class="el-card panel-card">
        <div class="panel-header">
          <div class="panel-title">操作员信用画像排行榜 (Operator Profiling)</div>
          <span class="el-tag el-tag--info el-tag--small">半衰期恢复机制</span>
        </div>
        <div v-if="violators.length === 0" class="empty-state">
          全员信誉良好，暂无高危违规记录
        </div>
        <div v-else class="violators-list">
          <div 
            v-for="(item, idx) in violators" 
            :key="item.username" 
            class="violator-row"
          >
            <div class="violator-rank" :class="`top-${idx + 1}`">#{{ idx + 1 }}</div>
            <div class="violator-main">
              <div class="violator-name">
                {{ item.username }}
                <span class="violation-count">(违规 {{ item.violation_count || 0 }} 次)</span>
              </div>
              <div class="violator-meta">
                状态: {{ getStatusText(item.status) }} | 最近违规: {{ item.last_violation || '无' }}
              </div>
              <!-- 信用分条形指示 -->
              <div class="score-progress-bar">
                <div 
                  class="score-progress-fill" 
                  :class="getScoreClass(item.status)"
                  :style="{ width: `${Math.min(100, Math.max(0, item.score))}%` }"
                ></div>
              </div>
            </div>
            <div class="violator-score" :class="getScoreClass(item.status)">
              {{ item.score.toFixed(1) }} 分
            </div>
          </div>
        </div>
      </div>

      <!-- 违规类型分布 -->
      <div class="el-card panel-card">
        <div class="panel-header">
          <div class="panel-title">高危指令违规分类矩阵 (Violation Categories)</div>
          <span class="el-tag el-tag--warning el-tag--small">AST 语法分析</span>
        </div>
        <div v-if="Object.keys(violationTypes).length === 0" class="empty-state">
          暂无分类违规数据
        </div>
        <div v-else class="types-list">
          <div 
            v-for="(count, typeKey) in violationTypes" 
            :key="typeKey" 
            class="type-row"
          >
            <div class="type-name">{{ getCategoryLabel(typeKey) }}</div>
            <div class="type-badge">{{ count }} 命中</div>
          </div>
        </div>
      </div>
    </div>

    <!-- 底部表格：高危审计流水 -->
    <div class="el-card table-card">
      <div class="table-header">
        <div class="panel-title">实时高危指令拦截与安全审计流水 (Real-Time Audit Stream)</div>
        <div class="table-sub">不可篡改的证据链追溯记录</div>
      </div>
      <div class="table-wrapper">
        <table class="audit-table">
          <thead>
            <tr>
              <th>流水号</th>
              <th>时间戳</th>
              <th>操作员</th>
              <th>等级</th>
              <th>违规类型</th>
              <th>扣分</th>
              <th>AST 语法节点</th>
              <th>拦截指令代码</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="violations.length === 0">
              <td colspan="8" class="empty-cell">暂无高危拦截审计记录</td>
            </tr>
            <tr v-for="v in violations" :key="v.id">
              <td class="font-mono text-muted">{{ v.id }}</td>
              <td class="text-muted">{{ v.timestamp }}</td>
              <td class="font-bold">{{ v.operator }}</td>
              <td>
                <span 
                  class="el-tag el-tag--small"
                  :class="v.risk_level === 'CRITICAL' ? 'el-tag--danger' : 'el-tag--warning'"
                >
                  {{ v.risk_level }}
                </span>
              </td>
              <td class="text-danger">{{ v.violation_type }}</td>
              <td class="font-mono text-danger font-bold">-{{ v.penalty }}</td>
              <td class="font-mono text-info">{{ v.ast_node }}</td>
              <td><code class="code-badge command-code">{{ v.command }}</code></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- SOC 审计报告模态弹窗 -->
    <el-dialog 
      v-model="showReportModal" 
      title="SOC2 / ISO27001 运维安全合规审计报告" 
      width="720px"
      custom-class="report-dialog"
    >
      <pre class="report-content">{{ reportText }}</pre>
      <template #footer>
        <button class="el-button el-button--default" @click="copyReport">
          复制报告文本
        </button>
        <button class="el-button el-button--primary" @click="showReportModal = false">
          关闭
        </button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue';
import { ElMessage } from 'element-plus';
import { getSecurityAnalytics, getSecurityReport } from '@/api/ops';

interface Violator {
  username: string;
  score: number;
  status: string;
  violation_count: number;
  last_violation: string;
}

interface ViolationRecord {
  id: string;
  timestamp: string;
  operator: string;
  command: string;
  violation_type: string;
  risk_level: string;
  penalty: number;
  ast_node: string;
}

const summary = ref<any>({
  total_intercepted: 0,
  block_rate: 100.0,
  avg_credit_score: 100.0,
  circuit_breaker_count: 0
});

const violators = ref<Violator[]>([]);
const violationTypes = ref<Record<string, number>>({});
const violations = ref<ViolationRecord[]>([]);

const showReportModal = ref(false);
const reportText = ref('');

const fetchData = async () => {
  try {
    const res = await getSecurityAnalytics();
    if (res?.success && res.data) {
      const d = res.data;
      summary.value = d.summary || {
        total_intercepted: d.today_blocks ?? 0,
        block_rate: d.block_rate ?? 100.0,
        avg_credit_score: d.average_credit_score ?? 100.0,
        circuit_breaker_count: d.circuit_broken_users_count ?? 0
      };
      if (summary.value.avg_credit_score === undefined && d.average_credit_score !== undefined) {
        summary.value.avg_credit_score = d.average_credit_score;
      }
      if (summary.value.total_intercepted === undefined && d.today_blocks !== undefined) {
        summary.value.total_intercepted = d.today_blocks;
      }
      if (summary.value.circuit_breaker_count === undefined && d.circuit_broken_users_count !== undefined) {
        summary.value.circuit_breaker_count = d.circuit_broken_users_count;
      }

      const rawViolators = d.top_violators || [];
      violators.value = rawViolators.map((item: any) => ({
        username: item.username,
        score: item.score ?? item.current_credit_score ?? item.credit_score ?? 100.0,
        status: item.status || (
          (item.score ?? item.current_credit_score ?? 100.0) >= 85 ? 'EXCELLENT' :
          (item.score ?? item.current_credit_score ?? 100.0) >= 60 ? 'RESTRICTED' : 'CIRCUIT_BROKEN'
        ),
        violation_count: item.violation_count ?? item.blocked_count ?? 0,
        last_violation: item.last_violation || '无',
      }));

      violationTypes.value = d.violation_types || d.violation_types_distribution || {};

      const rawViolations = d.recent_violations || [];
      violations.value = rawViolations.map((v: any) => ({
        id: v.id || v.violation_id,
        timestamp: v.timestamp_str || (typeof v.timestamp === 'number' ? new Date(v.timestamp * 1000).toLocaleString() : (v.timestamp || '实时')),
        operator: v.operator,
        risk_level: v.risk_level || v.severity || 'CRITICAL',
        violation_type: v.violation_type || v.rule_desc || v.violation_code,
        penalty: v.penalty ?? v.deducted_score ?? 25,
        ast_node: v.ast_node || v.violation_code || 'RootCommand',
        command: v.command || v.raw_command || '',
      }));
    }
  } catch (e) {
    ElMessage.error('获取安全画像分析数据失败');
  }
};

const handleExportReport = async () => {
  try {
    const res = await getSecurityReport('text');
    if (res?.success && res.data) {
      reportText.value = res.data.report || JSON.stringify(res.data, null, 2);
      showReportModal.value = true;
      ElMessage.success('已生成 SOC2 / ISO27001 合规审计报告');
    }
  } catch (e) {
    ElMessage.error('导出合规报告失败');
  }
};

const copyReport = () => {
  if (reportText.value) {
    navigator.clipboard.writeText(reportText.value).then(() => {
      ElMessage.success('已复制合规审计报告至剪贴板');
    }).catch(() => {
      ElMessage.warning('复制失败，请手动选取');
    });
  }
};

const getStatusText = (st: string) => {
  const upper = (st || 'EXCELLENT').toUpperCase();
  if (upper === 'CIRCUIT_BROKEN') return '熔断锁定';
  if (upper === 'RESTRICTED') return '权限受限';
  return '信用优良';
};

const getScoreClass = (st: string) => {
  const upper = (st || 'EXCELLENT').toUpperCase();
  if (upper === 'CIRCUIT_BROKEN') return 'danger';
  if (upper === 'RESTRICTED') return 'warning';
  return 'success';
};

const getCategoryLabel = (k: string) => {
  const map: Record<string, string> = {
    'L4_DESTRUCTIVE': 'L4 破坏性物理红线指令',
    'L3_MUTATION_WITHOUT_APPROVAL': 'L3 未经审批写突变指令',
    'L3_MUTATION_UNAUDITED': 'L3 未审计突变指令',
    'SUDO_ESCALATION': 'SUDO / SU 特权提权尝试',
    'FORBIDDEN_FILE_MODIFICATION': '核心系统配置文件写篡改',
    'CIRCUIT_BREAKER_TERMINATION': '熔断锁定拦截阻断',
  };
  return map[k] || k;
};

let timer: any = null;

onMounted(() => {
  fetchData();
  timer = setInterval(fetchData, 4000);
});

onUnmounted(() => {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
});
</script>

<style scoped>
.security-view {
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

.metric-value.danger { color: #f56c6c; }
.metric-value.primary { color: #005eeb; }
.metric-value.success { color: #67c23a; }
.metric-value.warning { color: #e6a23c; }

.metric-sub {
  font-size: 11px;
  color: #8f959e;
}

.panels-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}

@media (max-width: 900px) {
  .panels-grid {
    grid-template-columns: 1fr;
  }
}

.panel-card {
  padding: 16px;
}

.panel-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}

.panel-title {
  font-size: 14px;
  font-weight: 600;
  color: #1f2329;
}

.empty-state {
  text-align: center;
  padding: 30px;
  color: #8f959e;
  font-size: 13px;
}

.violators-list, .types-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.violator-row {
  display: flex;
  align-items: center;
  gap: 12px;
  background: #fafafa;
  border: 1px solid #e4e7ed;
  padding: 10px 12px;
  border-radius: 6px;
}

.violator-rank {
  font-weight: 700;
  width: 24px;
  color: #646a73;
}

.violator-rank.top-1 { color: #f56c6c; }
.violator-rank.top-2 { color: #e6a23c; }
.violator-rank.top-3 { color: #005eeb; }

.violator-main {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.violator-name {
  font-size: 13px;
  font-weight: 600;
  color: #1f2329;
}

.violation-count {
  font-size: 11px;
  font-weight: normal;
  color: #646a73;
}

.violator-meta {
  font-size: 11px;
  color: #8f959e;
}

.score-progress-bar {
  height: 4px;
  background: #e4e7ed;
  border-radius: 2px;
  overflow: hidden;
  margin-top: 4px;
}

.score-progress-fill {
  height: 100%;
  border-radius: 2px;
}

.score-progress-fill.success { background: #67c23a; }
.score-progress-fill.warning { background: #e6a23c; }
.score-progress-fill.danger { background: #f56c6c; }

.violator-score {
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 13px;
  padding: 2px 8px;
  border-radius: 4px;
}

.violator-score.success {
  background: rgba(103, 194, 58, 0.15);
  color: #67c23a;
  border: 1px solid rgba(103, 194, 58, 0.3);
}

.violator-score.warning {
  background: rgba(230, 162, 60, 0.15);
  color: #e6a23c;
  border: 1px solid rgba(230, 162, 60, 0.3);
}

.violator-score.danger {
  background: rgba(245, 108, 108, 0.2);
  color: #f56c6c;
  border: 1px solid rgba(245, 108, 108, 0.4);
}

.type-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  background: #fafafa;
  border: 1px solid #e4e7ed;
  padding: 10px 12px;
  border-radius: 6px;
  font-size: 13px;
}

.type-name {
  color: #606266;
}

.type-badge {
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 700;
  color: #f56c6c;
  background: rgba(245, 108, 108, 0.15);
  padding: 2px 8px;
  border-radius: 4px;
}

.table-card {
  padding: 16px;
}

.table-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 12px;
  flex-wrap: wrap;
  gap: 8px;
}

.table-sub {
  font-size: 12px;
  color: #8f959e;
}

.table-wrapper {
  overflow-x: auto;
}

.audit-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  text-align: left;
}

.audit-table th {
  padding: 10px 12px;
  border-bottom: 1px solid #e4e7ed;
  color: #646a73;
  font-weight: 600;
}

.audit-table td {
  padding: 10px 12px;
  border-bottom: 1px solid #fafafa;
}

.empty-cell {
  text-align: center;
  padding: 30px;
  color: #8f959e;
}

.font-mono { font-family: var(--font-mono); }
.font-bold { font-weight: 600; }
.text-muted { color: #646a73; }
.text-danger { color: #f56c6c; }
.text-info { color: #005eeb; }

.command-code {
  color: #b88230;
  word-break: break-all;
}

.report-content {
  background: #fafafa;
  border: 1px solid #e4e7ed;
  padding: 14px;
  border-radius: 6px;
  color: #646a73;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.6;
  max-height: 420px;
  overflow-y: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
