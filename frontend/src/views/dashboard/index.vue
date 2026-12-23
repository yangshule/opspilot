<template>
  <div class="dashboard-container">
    <!-- 统计指标网格 -->
    <div class="stats-grid">
      <div class="stat-card el-card">
        <div class="stat-label">今日自主闭环自愈事件</div>
        <div class="stat-value">{{ systemStats.today_healed }}</div>
        <div class="stat-trend positive">↑ 100% 具备原子回滚原语保障</div>
      </div>
      <div class="stat-card el-card">
        <div class="stat-label">全流程自愈成功率</div>
        <div class="stat-value">{{ systemStats.success_rate }}%</div>
        <div class="stat-trend positive">↑ 达到金融级高可用 SLA</div>
      </div>
      <div class="stat-card el-card">
        <div class="stat-label">平均自愈收敛耗时 (MTTR)</div>
        <div class="stat-value">{{ systemStats.avg_recovery_seconds }}s</div>
        <div class="stat-trend positive">↓ 较传统人工排障提效 98%</div>
      </div>
      <div class="stat-card el-card">
        <div class="stat-label">Go AST 安全拦截高危指令</div>
        <div class="stat-value">{{ systemStats.security_blocks_count }}</div>
        <div class="stat-trend warning">严防 rm -rf / 删库等越权穿透</div>
      </div>
    </div>

    <!-- 实时指标走势波形 (Chart.js) -->
    <div class="charts-row">
      <div class="chart-card el-card">
        <div class="card-header-flex">
          <span>集群 QPS 与 P99 响应延迟实时走势</span>
          <div style="display: flex; align-items: center; gap: 6px;">
            <span class="el-tag el-tag--primary el-tag--small">QPS: {{ liveMetrics.qps }} req/s</span>
            <span class="el-tag el-tag--warning el-tag--small">P99: {{ liveMetrics.lat }}ms</span>
            <span class="code-badge el-tag--small" style="color: #67c23a;">实时 4s/采样</span>
          </div>
        </div>
        <div class="chart-wrapper">
          <canvas ref="qpsChartRef"></canvas>
        </div>
      </div>
      <div class="chart-card el-card">
        <div class="card-header-flex">
          <span>5xx 异常错误率与内存/CPU 负载波动</span>
          <div style="display: flex; align-items: center; gap: 6px;">
            <span class="el-tag el-tag--danger el-tag--small">5xx: {{ liveMetrics.err }}%</span>
            <span class="el-tag el-tag--success el-tag--small">MEM: {{ liveMetrics.mem }}%</span>
            <span class="el-tag el-tag--info el-tag--small">CPU: {{ liveMetrics.cpu }}%</span>
          </div>
        </div>
        <div class="chart-wrapper">
          <canvas ref="errorChartRef"></canvas>
        </div>
      </div>
    </div>

    <!-- 微服务链路矩阵 -->
    <div class="section-header">
      <div class="section-title">核心微服务链路拓扑与实时运行水线</div>
      <div class="section-sub">实时指标采集频次: 4s / 次</div>
    </div>

    <div class="service-grid">
      <div 
        v-for="s in services" 
        :key="s.name" 
        class="service-card el-card"
        :class="s.status"
      >
        <div class="service-head">
          <div>
            <div class="service-name">{{ s.name }}</div>
            <div class="service-tier">{{ s.tier }} • {{ s.replicas }}</div>
          </div>
          <span 
            class="el-tag el-tag--small"
            :class="{
              'el-tag--success': s.status === 'healthy',
              'el-tag--warning': s.status === 'warning',
              'el-tag--danger': s.status === 'critical'
            }"
          >
            {{ s.status.toUpperCase() }}
          </span>
        </div>
        <div class="service-metrics">
          <div class="metric-item">
            <span class="metric-label">QPS</span>
            <span class="metric-val">{{ s.qps }}</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">P99 延迟</span>
            <span class="metric-val">{{ s.latency_p99 }}ms</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">错误率</span>
            <span class="metric-val">{{ (s.error_rate * 100).toFixed(1) }}%</span>
          </div>
        </div>
      </div>
    </div>

    <!-- 实时告警信息流表格 -->
    <div class="section-header">
      <div class="section-title">实时告警遥测感知与智能分流事件簿</div>
      <div>
        <button class="el-button el-button--primary" @click="showModal = true">
          <span>模拟/注入生产故障告警</span>
        </button>
      </div>
    </div>

    <div class="table-container el-table el-table--striped">
      <table>
        <thead>
          <tr>
            <th>故障流水号</th>
            <th>目标服务</th>
            <th>告警规则名称</th>
            <th>严重等级</th>
            <th>自愈闭环状态</th>
            <th>产生时间</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="a in alerts" :key="a.id">
            <td><span class="code-badge">{{ a.id }}</span></td>
            <td><strong>{{ a.service_name }}</strong></td>
            <td>{{ a.alert_name }}</td>
            <td>
              <span 
                class="el-tag el-tag--small"
                :class="{
                  'el-tag--danger el-tag--dark': a.severity === 'P0',
                  'el-tag--danger': a.severity === 'P1',
                  'el-tag--warning': a.severity === 'P2',
                  'el-tag--info': a.severity === 'P3'
                }"
              >
                {{ a.severity }}
              </span>
            </td>
            <td>
              <span 
                class="el-tag el-tag--small"
                :class="{
                  'el-tag--warning': a.status === 'PENDING',
                  'el-tag--success': a.status === 'HEALED',
                  'el-tag--info': a.status === 'FILTERED_FALSE_ALARM',
                  'el-tag--danger': a.status === 'REQUIRES_APPROVAL'
                }"
              >
                {{ formatStatusText(a.status) }}
              </span>
            </td>
            <td style="color: var(--text-muted); font-size: 11px;">{{ a.timestamp }}</td>
            <td>
              <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
                <template v-if="a.status === 'PENDING'">
                  <button class="el-button el-button--primary el-button--small" @click="triggerSelfHealing(a.id)">
                    <span>智能自愈</span>
                  </button>
                </template>
                <template v-else-if="a.status === 'REQUIRES_APPROVAL'">
                  <button class="el-button el-button--danger el-button--small" @click="router.push('/approvals')">
                    <span>前往审批</span>
                  </button>
                  <button class="el-button el-button--success el-button--small" @click="quickApprove(a.id, a.service_name)">
                    <span>一键放行</span>
                  </button>
                </template>
                <template v-else>
                  <span class="el-tag el-tag--success el-tag--small">已闭环</span>
                </template>
                <button 
                  class="el-button el-button--default el-button--small" 
                  @click="router.push({ path: '/copilot', query: { service: a.service_name, alertId: a.id } })"
                  title="唤起 AI SRE Copilot 终端进行根因排查与预案推荐"
                >
                  <span>AI 诊断</span>
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- 告警注入模态框 -->
    <div v-if="showModal" class="modal-overlay">
      <div class="modal-card">
        <div class="modal-header">
          <h3 style="font-size: 15px; font-weight: 600; margin: 0;">模拟/注入生产故障遥测告警</h3>
          <button class="btn-close" @click="showModal = false">&times;</button>
        </div>
        <div class="modal-body">
          <div class="form-group">
            <label>快速预设故障模板:</label>
            <select class="chat-input" v-model="selectedPreset" @change="onPresetChange">
              <option value="oom">app-payment: JVM 内存泄漏 OOM-Killer (P1 严重)</option>
              <option value="5xx">payment-gateway: 上游超时 5xx 错误飙升 (P1 严重)</option>
              <option value="disk">app-storage: 磁盘空间耗尽 ENOSPC (P1 严重)</option>
              <option value="nginx">nginx-gateway: 语法配置损坏重载失败 (P2 异常)</option>
              <option value="jitter">user-service: 瞬时偶发网络微弱毛刺 (P3 误报过滤)</option>
            </select>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label>目标服务:</label>
              <input type="text" class="chat-input" v-model="formService" />
            </div>
            <div class="form-group">
              <label>严重等级:</label>
              <select class="chat-input" v-model="formSeverity">
                <option value="P0">P0 (核心业务瘫痪)</option>
                <option value="P1">P1 (功能严重受损)</option>
                <option value="P2">P2 (次要服务异常)</option>
                <option value="P3">P3 (轻微毛刺)</option>
              </select>
            </div>
          </div>
          <div class="form-group">
            <label>告警规则名称:</label>
            <input type="text" class="chat-input" v-model="formAlertName" />
          </div>
          <div class="form-group">
            <label>原始日志片段:</label>
            <textarea class="chat-input" rows="3" v-model="formLogs"></textarea>
          </div>
        </div>
        <div class="modal-footer">
          <button class="el-button el-button--default" @click="showModal = false">取消</button>
          <button class="el-button el-button--primary" @click="submitAlert">确认注入故障</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue';
import { useRouter } from 'vue-router';
import { Chart, registerables } from 'chart.js';
import { ElMessage } from 'element-plus';
import { 
  getSystemStatus, 
  getMetrics, 
  getAlerts, 
  triggerAlert, 
  submitApprovalDecision,
  type ServiceMetrics, 
  type AlertItem, 
  type MetricHistoryItem 
} from '@/api/ops';

Chart.register(...registerables);

const router = useRouter();
const qpsChartRef = ref<HTMLCanvasElement | null>(null);
const errorChartRef = ref<HTMLCanvasElement | null>(null);
let qpsChart: Chart | null = null;
let errorChart: Chart | null = null;
let timer: any = null;

const systemStats = ref({
  today_healed: 24,
  success_rate: 99.4,
  avg_recovery_seconds: 1.85,
  security_blocks_count: 47
});

const services = ref<ServiceMetrics[]>([]);
const alerts = ref<AlertItem[]>([]);
const showModal = ref(false);

const liveMetrics = ref({
  qps: 2400,
  lat: 120,
  err: '0.0',
  mem: 61,
  cpu: 36
});

const selectedPreset = ref('5xx');
const formService = ref('payment-gateway');
const formSeverity = ref('P1');
const formAlertName = ref('HighHttp5xxRateAndLatencySpike');
const formLogs = ref('Connection refused to upstream trade-svc on 10.200.4.15:8080');

const onPresetChange = () => {
  if (selectedPreset.value === '5xx') {
    formService.value = 'payment-gateway';
    formSeverity.value = 'P1';
    formAlertName.value = 'HighHttp5xxRateAndLatencySpike';
    formLogs.value = 'Connection refused to upstream trade-svc on 10.200.4.15:8080';
  } else if (selectedPreset.value === 'oom') {
    formService.value = 'app-payment';
    formSeverity.value = 'P1';
    formAlertName.value = 'ContainerMemoryUsageCritical';
    formLogs.value = 'kernel: Out of memory: Kill process 14201';
  } else if (selectedPreset.value === 'disk') {
    formService.value = 'app-storage';
    formSeverity.value = 'P1';
    formAlertName.value = 'DiskSpaceExhaustionENOSPC';
    formLogs.value = 'write /var/log/app.log: no space left on device';
  } else if (selectedPreset.value === 'nginx') {
    formService.value = 'nginx-gateway';
    formSeverity.value = 'P2';
    formAlertName.value = 'ServiceReloadFailure';
    formLogs.value = 'nginx: [emerg] unknown directive in /etc/nginx/nginx.conf';
  } else if (selectedPreset.value === 'jitter') {
    formService.value = 'user-service';
    formSeverity.value = 'P3';
    formAlertName.value = 'NetworkJitterP3';
    formLogs.value = 'ping timeout (1/50 packets dropped); jitter duration 120ms';
  }
};

const formatStatusText = (st: string) => {
  if (st === 'PENDING') return '待处置';
  if (st === 'HEALED') return '已自愈';
  if (st === 'FILTERED_FALSE_ALARM') return '误报抑制';
  if (st === 'REQUIRES_APPROVAL') return '等待审批';
  return st;
};

const initCharts = () => {
  if (!qpsChartRef.value || !errorChartRef.value) return;

  qpsChart = new Chart(qpsChartRef.value, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: '集群 QPS (req/s) [左轴]',
          data: [],
          borderColor: '#005eeb',
          backgroundColor: 'rgba(0, 94, 235, 0.12)',
          fill: true,
          tension: 0.35,
          yAxisID: 'yQps',
          borderWidth: 2,
          pointRadius: 0
        },
        {
          label: 'P99 延迟 (ms) [右轴]',
          data: [],
          borderColor: '#e6a23c',
          backgroundColor: 'transparent',
          borderDash: [4, 4],
          tension: 0.35,
          yAxisID: 'yLat',
          borderWidth: 2,
          pointRadius: 0
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: '#646a73', font: { size: 11 } } } },
      scales: {
        x: { ticks: { color: '#646a73', font: { size: 10 } }, grid: { color: '#ebeef5' } },
        yQps: {
          type: 'linear',
          position: 'left',
          title: {
            display: true,
            text: 'QPS (req/s)',
            color: '#005eeb',
            font: { size: 10, weight: 'bold' }
          },
          ticks: { color: '#005eeb', font: { size: 10 } },
          grid: { color: '#ebeef5' },
          suggestedMin: 1800,
          suggestedMax: 5000
        },
        yLat: {
          type: 'linear',
          position: 'right',
          title: {
            display: true,
            text: 'P99 (ms)',
            color: '#e6a23c',
            font: { size: 10, weight: 'bold' }
          },
          ticks: {
            color: '#e6a23c',
            font: { size: 10 },
            callback: (val: any) => `${val}ms`
          },
          grid: { drawOnChartArea: false },
          suggestedMin: 0,
          suggestedMax: 1600
        }
      }
    }
  });

  errorChart = new Chart(errorChartRef.value, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: '5xx 错误率 (%) [左轴]',
          data: [],
          borderColor: '#f56c6c',
          backgroundColor: 'rgba(245, 108, 108, 0.15)',
          fill: true,
          tension: 0.35,
          yAxisID: 'yErr',
          borderWidth: 2,
          pointRadius: 0
        },
        {
          label: '内存水位 (%) [右轴]',
          data: [],
          borderColor: '#67c23a',
          backgroundColor: 'transparent',
          tension: 0.35,
          yAxisID: 'yLoad',
          borderWidth: 2,
          pointRadius: 0
        },
        {
          label: 'CPU 负载 (%) [右轴]',
          data: [],
          borderColor: '#909399',
          backgroundColor: 'transparent',
          borderDash: [3, 3],
          tension: 0.35,
          yAxisID: 'yLoad',
          borderWidth: 1.5,
          pointRadius: 0
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: '#646a73', font: { size: 11 } } } },
      scales: {
        x: { ticks: { color: '#646a73', font: { size: 10 } }, grid: { color: '#ebeef5' } },
        yErr: {
          type: 'linear',
          position: 'left',
          title: {
            display: true,
            text: '5xx 错误率 (%)',
            color: '#f56c6c',
            font: { size: 10, weight: 'bold' }
          },
          ticks: {
            color: '#f56c6c',
            font: { size: 10 },
            callback: (val: any) => `${val}%`
          },
          grid: { color: '#ebeef5' },
          suggestedMin: 0,
          suggestedMax: 40
        },
        yLoad: {
          type: 'linear',
          position: 'right',
          title: {
            display: true,
            text: '内存 / CPU 水位 (%)',
            color: '#67c23a',
            font: { size: 10, weight: 'bold' }
          },
          ticks: {
            color: '#67c23a',
            font: { size: 10 },
            callback: (val: any) => `${val}%`
          },
          grid: { drawOnChartArea: false },
          suggestedMin: 0,
          suggestedMax: 100
        }
      }
    }
  });
};

const updateChartData = (history: MetricHistoryItem[]) => {
  if (!history || history.length === 0 || !qpsChart || !errorChart) return;
  const labels = history.map(h => h.time);
  qpsChart.data.labels = labels;
  qpsChart.data.datasets[0].data = history.map(h => h.qps);
  qpsChart.data.datasets[1].data = history.map(h => h.latency);
  qpsChart.update('none');

  errorChart.data.labels = labels;
  errorChart.data.datasets[0].data = history.map(h => h.error_rate);
  errorChart.data.datasets[1].data = history.map(h => h.mem);
  errorChart.data.datasets[2].data = history.map(h => h.cpu);
  errorChart.update('none');

  const latest = history[history.length - 1];
  if (latest) {
    if (latest.qps !== undefined) liveMetrics.value.qps = Math.round(latest.qps);
    if (latest.latency !== undefined) liveMetrics.value.lat = Math.round(latest.latency);
    if (latest.error_rate !== undefined) liveMetrics.value.err = (latest.error_rate * 100).toFixed(1);
    if (latest.mem !== undefined) liveMetrics.value.mem = Math.round(latest.mem);
    if (latest.cpu !== undefined) liveMetrics.value.cpu = Math.round(latest.cpu);
  }
};

const refreshData = async () => {
  try {
    const [statusRes, metricsRes, alertsRes] = await Promise.all([
      getSystemStatus(),
      getMetrics(),
      getAlerts()
    ]);

    if (statusRes?.stats) {
      systemStats.value = statusRes.stats;
    }
    if (metricsRes?.services) {
      services.value = metricsRes.services;
    }
    if (metricsRes?.history) {
      updateChartData(metricsRes.history);
    }
    if (alertsRes?.alerts) {
      alerts.value = alertsRes.alerts;
    }
  } catch (e) {}
};

const triggerSelfHealing = (alertId: string) => {
  router.push(`/workflow?alert_id=${encodeURIComponent(alertId)}`);
};

const quickApprove = async (alertId: string, serviceName: string) => {
  try {
    await submitApprovalDecision({
      ticket_id: `TICKET-${alertId.toUpperCase()}`,
      action: 'APPROVE',
      reason: 'SRE 运维团队快捷核准放行'
    });
    ElMessage.success('已核准放行，自愈指令正在执行！');
    refreshData();
  } catch (e) {}
};

const submitAlert = async () => {
  try {
    await triggerAlert({
      service_name: formService.value,
      severity: formSeverity.value,
      alert_name: formAlertName.value,
      raw_logs: formLogs.value
    });
    showModal.value = false;
    ElMessage.success('生产故障告警注入成功！');
    refreshData();
  } catch (e) {}
};

onMounted(() => {
  initCharts();
  refreshData();
  timer = setInterval(refreshData, 4000);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
});
</script>

<style scoped lang="scss">
.dashboard-container {
  display: flex;
  flex-direction: column;
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}

.stat-card {
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.stat-label {
  font-size: 12px;
  color: #646a73;
}

.stat-value {
  font-size: 26px;
  font-weight: 700;
  color: #1f2329;
  font-family: var(--font-mono);
}

.stat-trend {
  font-size: 11.5px;
  &.positive { color: #67c23a; }
  &.warning { color: #e6a23c; }
}

.charts-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}

.chart-card {
  padding: 16px;
}

.card-header-flex {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-size: 12.5px;
  font-weight: 600;
  color: #1f2329;
  margin-bottom: 12px;
}

.chart-wrapper {
  height: 190px;
  position: relative;
}

.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}

.section-title {
  font-size: 14.5px;
  font-weight: 600;
  color: #1f2329;
}

.section-sub {
  font-size: 12px;
  color: #646a73;
}

.service-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 16px;
  margin-bottom: 28px;
}

.service-card {
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;

  &.healthy { border-left: 3px solid #67c23a; }
  &.warning { border-left: 3px solid #e6a23c; }
  &.critical { border-left: 3px solid #f56c6c; }
}

.service-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}

.service-name {
  font-weight: 600;
  font-size: 14.5px;
  color: #1f2329;
}

.service-tier {
  font-size: 11px;
  color: #646a73;
  margin-top: 2px;
}

.service-metrics {
  display: grid;
  grid-template-columns: 1fr 1fr 1fr;
  gap: 8px;
  background: #fafafa;
  border: 1px solid var(--panel-border);
  padding: 8px 10px;
  border-radius: 4px;
  font-size: 11px;
}

.metric-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.metric-label { color: #646a73; }
.metric-val { font-weight: 600; font-family: var(--font-mono); color: #1f2329; }

.modal-overlay {
  position: fixed;
  top: 0;
  left: 0;
  width: 100vw;
  height: 100vh;
  background: rgba(0, 0, 0, 0.45);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}

.modal-card {
  background: var(--panel-card-bg);
  border: 1px solid var(--panel-border);
  border-radius: 6px;
  width: 90%;
  max-width: 560px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.modal-header {
  padding: 14px 18px;
  background: #fafafa;
  border-bottom: 1px solid var(--panel-border);
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.btn-close {
  background: transparent;
  border: none;
  color: #646a73;
  font-size: 18px;
  cursor: pointer;
  &:hover { color: #1f2329; }
}

.modal-body {
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
  label { font-size: 12px; color: #646a73; }
}

.form-row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.modal-footer {
  padding: 12px 18px;
  background: #fafafa;
  border-top: 1px solid var(--panel-border);
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}
</style>
