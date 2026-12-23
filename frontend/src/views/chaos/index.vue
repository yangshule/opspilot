<template>
  <div class="chaos-lab-container">
    <div class="section-header">
      <div class="section-title">
        Docker 混沌工程故障注入与自愈演练靶场 (Chaos Engineering Lab)
      </div>
      <div class="chaos-toolbar-actions">
        <span class="el-tag el-tag--info el-tag--small">双轨运行: Docker / 本地沙箱隔离</span>
        <button class="el-button el-button--default el-button--small" @click="probeAll">
          <span>全量探针巡检</span>
        </button>
      </div>
    </div>
    <p class="section-desc">
      在受控物理隔离容器与沙箱环境中注入高破坏性生产故障，实时观察健康探针双向波形状态迁移 (200 OK -> 503 CRITICAL -> 200 OK) 与多智能体闭环自愈：
    </p>

    <!-- 靶场巡检统计栏 -->
    <div class="chaos-summary-bar el-card">
      <div class="summary-metric-item">
        <span class="summary-label">靶场场景总数:</span>
        <span class="summary-value">{{ totalCount }}</span>
      </div>
      <div class="summary-metric-item">
        <span class="summary-label">当前异常故障:</span>
        <span class="summary-value" :style="{ color: faultCount === 0 ? '#67c23a' : '#f56c6c' }">
          {{ faultCount }} 项
        </span>
      </div>
      <div class="summary-metric-item">
        <span class="summary-label">探针健康完好率:</span>
        <span class="summary-value" :style="{ color: faultCount === 0 ? '#67c23a' : '#f56c6c' }">
          {{ healthRate }}%
        </span>
      </div>
      <div class="summary-metric-item">
        <span class="summary-label">探针平均巡检耗时:</span>
        <span class="summary-value">{{ avgLatency }}ms</span>
      </div>
    </div>

    <!-- Linux 虚拟机参数化混沌实验室 -->
    <div class="el-card" style="padding: 16px; margin-bottom: 18px; border: 1px solid #b3d1ff;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
        <div>
          <div style="font-size: 14px; font-weight: 600; color: #1f2329;">Linux 虚拟机参数化混沌实验室 (支持 TTL 自动恢复与一键止损)</div>
          <div style="font-size: 12px; color: #909399;">强制经 AST 审计门禁且禁止停止 sshd/systemd 等保命服务。</div>
        </div>
        <div style="display: flex; gap: 8px;">
          <button class="el-button el-button--default el-button--small" @click="refreshLinuxChaos">刷新实验</button>
          <button class="el-button el-button--danger el-button--small" @click="handleStopLinuxChaos(undefined, true)">紧急一键止损</button>
        </div>
      </div>

      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; align-items: end; margin-bottom: 12px;">
        <div>
          <label style="font-size: 11px; color: #646a73; display: block; margin-bottom: 4px;">目标 Linux 主机:</label>
          <select v-model="vmForm.host_id" class="chat-input" style="width: 100%; font-size: 12px;">
            <option v-if="!linuxHosts.length" value="">请先接入 Linux 虚拟机</option>
            <option v-for="h in linuxHosts" :key="h.host_id" :value="h.host_id">{{ h.name }} ({{ h.ip }})</option>
          </select>
        </div>
        <div>
          <label style="font-size: 11px; color: #646a73; display: block; margin-bottom: 4px;">混沌故障类型:</label>
          <select v-model="vmForm.fault_type" class="chat-input" style="width: 100%; font-size: 12px;">
            <option value="cpu_stress">CPU 负载压测</option>
            <option value="mem_pressure">内存水位演练 (安全上限75%)</option>
            <option value="combo_stress">CPU + 内存组合重压</option>
            <option value="disk_fill">/tmp 临时磁盘占位</option>
            <option value="service_stop">非核心服务停止</option>
          </select>
        </div>
        <div v-if="vmForm.fault_type === 'cpu_stress' || vmForm.fault_type === 'combo_stress'">
          <label style="font-size: 11px; color: #646a73; display: block; margin-bottom: 4px;">压测并发核数 (1-16):</label>
          <input v-model.number="vmForm.workers" type="number" min="1" max="16" class="chat-input" style="width: 100%; font-size: 12px;" />
        </div>
        <div v-if="vmForm.fault_type === 'mem_pressure' || vmForm.fault_type === 'disk_fill' || vmForm.fault_type === 'combo_stress'">
          <label style="font-size: 11px; color: #646a73; display: block; margin-bottom: 4px;">占用大小 MB (最高8192):</label>
          <input v-model.number="vmForm.size_mb" type="number" min="16" max="8192" class="chat-input" style="width: 100%; font-size: 12px;" />
        </div>
        <div v-if="vmForm.fault_type === 'service_stop'">
          <label style="font-size: 11px; color: #646a73; display: block; margin-bottom: 4px;">服务名:</label>
          <input v-model="vmForm.target_unit" placeholder="如 nginx.service" class="chat-input" style="width: 100%; font-size: 12px;" />
        </div>
        <div>
          <label style="font-size: 11px; color: #646a73; display: block; margin-bottom: 4px;">TTL 秒 (10-300):</label>
          <input v-model.number="vmForm.duration_sec" type="number" min="10" max="300" class="chat-input" style="width: 100%; font-size: 12px;" />
        </div>
        <div style="display: flex; flex-direction: column; gap: 6px;">
          <div style="display: flex; align-items: center; gap: 4px; flex-wrap: wrap;">
            <span style="font-size: 11px; color: #646a73;">压力:</span>
            <button class="el-button el-button--default el-button--small" @click="applyIntensity('medium')">中压</button>
            <button class="el-button el-button--warning el-button--small" @click="applyIntensity('high')">高压</button>
            <button class="el-button el-button--danger el-button--small" @click="applyIntensity('extreme')">极限重压</button>
          </div>
          <label style="font-size: 11px; display: flex; align-items: center; gap: 4px; cursor: pointer;">
            <input v-model="vmForm.trigger_alert" type="checkbox" /> 同步告警大盘
          </label>
          <div style="display: flex; gap: 6px;">
            <button class="el-button el-button--warning el-button--small" style="flex: 1;" @click="handleInjectLinuxChaos">注入实验</button>
            <button class="el-button el-button--default el-button--small" @click="handleSaveVmTemplate">存剧本</button>
          </div>
        </div>
      </div>

      <div v-if="vmTemplates.length" style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 10px;">
        <span style="font-size: 11px; color: #909399;">演练剧本:</span>
        <span v-for="t in vmTemplates" :key="t.id" class="el-tag el-tag--info el-tag--small" style="cursor: pointer;">
          <span @click="applyVmTemplate(t)">{{ t.name }}</span>
          <span style="margin-left: 6px; font-weight: 700;" @click="handleDeleteVmTemplate(t.id)">&times;</span>
        </span>
      </div>

      <div v-for="exp in vmExperiments.slice(0, 6)" :key="exp.exp_id" style="display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 8px 10px; background: #f8fafc; border: 1px solid #ebeef5; border-radius: 6px; font-size: 12px; margin-top: 6px;">
        <div>
          <span class="el-tag el-tag--small" :class="exp.status === 'RUNNING' ? 'el-tag--danger' : 'el-tag--success'">{{ exp.status }}</span>
          <strong style="margin-left: 6px;">{{ exp.fault_type }}</strong>
          <span style="margin-left: 6px; color: #606266;">{{ exp.host_name || exp.host_ip }}</span>
          <span style="margin-left: 6px; color: #909399;">{{ exp.status === 'RUNNING' ? `剩余 ${exp.remaining_sec}s` : exp.note }}</span>
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="el-button el-button--primary el-button--small" @click="sendToWorkflow(exp.host_id, exp.params?.target_unit)">送入工作台诊断</button>
          <button v-if="exp.status === 'RUNNING'" class="el-button el-button--danger el-button--small" @click="handleStopLinuxChaos(exp.exp_id, false)">立即止损</button>
        </div>
      </div>
    </div>

    <!-- 靶场场景卡片网格 -->
    <div class="chaos-grid">
      <div 
        v-for="(sc, id) in scenarios" 
        :key="id" 
        class="chaos-card el-card"
        :class="sc.probe?.status === 'HEALTHY' && sc.probe?.http_code === 200 ? 'healthy' : 'critical'"
      >
        <div class="chaos-head">
          <div>
            <div class="chaos-title">{{ sc.name }}</div>
            <div class="chaos-sub">
              目标服务: <span style="color: #005eeb;">{{ sc.service }}</span> (端口: {{ sc.port }})
            </div>
          </div>
          <span 
            class="el-tag el-tag--small"
            :class="sc.probe?.status === 'HEALTHY' && sc.probe?.http_code === 200 ? 'el-tag--success' : 'el-tag--danger'"
          >
            {{ sc.probe?.http_code === 200 ? '200 OK | 正常运行' : `${sc.probe?.http_code || 503} CRITICAL | 异常中断` }}
          </span>
        </div>

        <div class="chaos-desc">{{ sc.description }}</div>

        <!-- 探针实时指标与时序波形 -->
        <div class="probe-track-container">
          <div>
            <span style="color: #646a73; font-size: 11px;">探针波形时序:</span>
            <div class="probe-track-dots">
              <span 
                v-for="(code, idx) in (sc.probe?.history || [200])" 
                :key="idx" 
                class="probe-dot"
                :class="code === 200 ? 'code-200' : 'code-fault'"
              >
                {{ code }}
              </span>
            </div>
          </div>
          <div style="text-align: right; font-family: var(--font-mono); font-size: 11px;">
            <div style="color: #606266;">
              延迟: <span :style="{ color: sc.probe?.http_code === 200 ? '#67c23a' : '#f56c6c', fontWeight: 600 }">
                {{ sc.probe?.latency_ms || 12 }}ms
              </span>
            </div>
            <div style="color: #646a73; font-size: 10px;">时间: {{ sc.probe?.last_probe_time || '--' }}</div>
          </div>
        </div>

        <div style="font-size: 11px; color: #646a73; font-family: var(--font-mono);">
          关联 SOP: <span style="color: #005eeb;">{{ sc.sop_id }}</span> | 预案指令: <code style="color: #b88230;">{{ sc.remediation_cmd }}</code>
        </div>

        <!-- 场景控制台日志回显 -->
        <div class="chaos-console">
          [PROBE]: {{ sc.probe?.message || '服务基线探测正常' }} (RTT: {{ sc.probe?.latency_ms || 12 }}ms)
        </div>

        <div class="chaos-actions">
          <button class="el-button el-button--danger el-button--small" @click="handleInject(id as string)">
            <span>注入混沌故障</span>
          </button>
          <button class="el-button el-button--success el-button--small" @click="handleHeal(id as string)">
            <span>自愈与探针复测</span>
          </button>
          <button class="el-button el-button--default el-button--small" @click="handleProbeSingle(id as string)">
            <span>探针巡检</span>
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted } from 'vue';
import { useRouter } from 'vue-router';
import { ElMessage } from 'element-plus';
import { 
  getChaosScenarios, 
  probeChaos, 
  injectChaos, 
  healChaos,
  getLinuxHosts,
  getLinuxChaosState,
  injectLinuxChaos,
  stopLinuxChaos,
  saveLinuxChaosTemplate,
  deleteLinuxChaosTemplate,
  type ChaosScenario,
  type LinuxHostItem,
} from '@/api/ops';

const router = useRouter();
const scenarios = ref<Record<string, ChaosScenario>>({});
const linuxHosts = ref<LinuxHostItem[]>([]);
const vmExperiments = ref<any[]>([]);
const vmTemplates = ref<any[]>([]);
const vmForm = ref({ host_id: '', fault_type: 'cpu_stress', workers: 4, size_mb: 1536, target_unit: '', duration_sec: 45, trigger_alert: true });
const applyIntensity = (lvl: 'medium' | 'high' | 'extreme') => {
  const map = { medium: { workers: 2, size_mb: 512, duration_sec: 30 }, high: { workers: 4, size_mb: 2048, duration_sec: 60 }, extreme: { workers: 8, size_mb: 4096, duration_sec: 90 } };
  Object.assign(vmForm.value, map[lvl]);
};

const totalCount = computed(() => Object.keys(scenarios.value).length);
const faultCount = computed(() => {
  return Object.values(scenarios.value).filter(
    sc => sc.probe?.status !== 'HEALTHY' || sc.probe?.http_code !== 200
  ).length;
});
const healthRate = computed(() => {
  if (totalCount.value === 0) return '100.0';
  return (((totalCount.value - faultCount.value) / totalCount.value) * 100).toFixed(1);
});
const avgLatency = computed(() => {
  const vals = Object.values(scenarios.value);
  if (vals.length === 0) return 14;
  const sum = vals.reduce((acc, sc) => acc + (sc.probe?.latency_ms || 14), 0);
  return Math.round(sum / vals.length);
});

const refreshScenarios = async () => {
  try {
    const res = await getChaosScenarios();
    if (res?.scenarios) scenarios.value = res.scenarios;
  } catch (e) {}
};

const handleInject = async (scenarioId: string) => {
  try {
    await injectChaos(scenarioId);
    ElMessage.warning(`混沌故障 [${scenarioId}] 注入成功，探针转为 503 异常态！`);
    refreshScenarios();
  } catch (e) {}
};

const handleHeal = async (scenarioId: string) => {
  try {
    await healChaos(scenarioId);
    ElMessage.success(`场景 [${scenarioId}] 闭环自愈完成，探针复测通过 (200 OK)！`);
    refreshScenarios();
  } catch (e) {}
};

const handleProbeSingle = async (scenarioId: string) => {
  try {
    const res = await probeChaos(scenarioId);
    if (res?.probe) {
      ElMessage.info(`场景 [${scenarioId}] 探针巡检: ${res.probe.http_code} ${res.probe.status}`);
      refreshScenarios();
    }
  } catch (e) {}
};

const probeAll = async () => {
  try {
    await probeChaos();
    ElMessage.success('全量靶场探针巡检完成！');
    refreshScenarios();
  } catch (e) {}
};

const refreshLinuxChaos = async () => {
  try {
    const [hRes, sRes] = await Promise.all([getLinuxHosts(), getLinuxChaosState()]);
    linuxHosts.value = hRes.hosts || [];
    if (!vmForm.value.host_id) {
      vmForm.value.host_id = hRes.active_host_id || linuxHosts.value[0]?.host_id || '';
    }
    if (sRes?.success) {
      vmExperiments.value = sRes.experiments || [];
      vmTemplates.value = sRes.templates || [];
    }
  } catch (e) {}
};

const handleInjectLinuxChaos = async () => {
  if (!vmForm.value.host_id) return ElMessage.warning('请先接入并选择 Linux 主机');
  const res = await injectLinuxChaos({
    host_id: vmForm.value.host_id,
    fault_type: vmForm.value.fault_type,
    params: { workers: vmForm.value.workers, size_mb: vmForm.value.size_mb, target_unit: vmForm.value.target_unit, duration_sec: vmForm.value.duration_sec },
    trigger_alert: vmForm.value.trigger_alert,
  });
  if (res?.success) {
    ElMessage.warning('虚拟机混沌实验已注入');
    refreshLinuxChaos();
  }
};

const handleStopLinuxChaos = async (expId?: string, all = false) => {
  const res = await stopLinuxChaos(all ? { all: true } : { exp_id: expId });
  if (res?.success) {
    ElMessage.success('已止损恢复');
    refreshLinuxChaos();
  }
};

const handleSaveVmTemplate = async () => {
  const res = await saveLinuxChaosTemplate({
    name: `${vmForm.value.fault_type} (${vmForm.value.duration_sec}s)`,
    fault_type: vmForm.value.fault_type,
    params: { workers: vmForm.value.workers, size_mb: vmForm.value.size_mb, target_unit: vmForm.value.target_unit, duration_sec: vmForm.value.duration_sec },
  });
  if (res?.success) {
    vmTemplates.value = res.templates || [];
    ElMessage.success('剧本已保存');
  }
};

const applyVmTemplate = (t: any) => {
  vmForm.value.fault_type = t.fault_type;
  Object.assign(vmForm.value, t.params || {});
};

const handleDeleteVmTemplate = async (id: string) => {
  await deleteLinuxChaosTemplate(id);
  vmTemplates.value = vmTemplates.value.filter(t => t.id !== id);
};

const sendToWorkflow = (hostId: string, unit?: string) => {
  router.push({ path: '/workflow', query: { mode: 'linux_host', host_id: hostId, unit: unit || '' } });
};

onMounted(() => {
  refreshScenarios();
  refreshLinuxChaos();
});
</script>

<style scoped lang="scss">
.chaos-lab-container {
  display: flex;
  flex-direction: column;
}

.section-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
}

.section-title {
  font-size: 14.5px;
  font-weight: 600;
  color: #1f2329;
}

.chaos-toolbar-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}

.section-desc {
  font-size: 12.5px;
  color: #646a73;
  margin-bottom: 16px;
  line-height: 1.5;
}

.chaos-summary-bar {
  display: flex;
  flex-direction: row;
  align-items: center;
  gap: 22px;
  padding: 12px 18px;
  margin-bottom: 20px;
  flex-wrap: wrap;
}

.summary-metric-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}

.summary-label {
  color: #646a73;
}

.summary-value {
  font-family: var(--font-mono);
  font-weight: 700;
  color: #1f2329;
}

.chaos-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
  gap: 18px;
}

.chaos-card {
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;

  &.healthy {
    border-color: rgba(103, 194, 58, 0.3);
  }

  &.critical {
    border-color: rgba(245, 108, 108, 0.8);

  }
}

.chaos-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}

.chaos-title {
  font-size: 14.5px;
  font-weight: 600;
  color: #1f2329;
}

.chaos-sub {
  font-size: 11px;
  color: #646a73;
  font-family: var(--font-mono);
  margin-top: 2px;
}

.chaos-desc {
  font-size: 12px;
  color: #606266;
  line-height: 1.5;
}

.probe-track-container {
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: #fafafa;
  border: 1px solid var(--panel-border);
  border-radius: 4px;
  padding: 8px 12px;
  font-size: 11.5px;
}

.probe-track-dots {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 3px;
}

.probe-dot {
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 600;
  padding: 2px 6px;
  border-radius: 3px;

  &.code-200 {
    background: rgba(103, 194, 58, 0.2);
    color: #67c23a;
  }

  &.code-fault {
    background: rgba(245, 108, 108, 0.25);
    color: #f56c6c;
  }
}

.chaos-console {
  background: var(--terminal-bg);
  border: 1px solid var(--terminal-border);
  border-radius: 4px;
  padding: 8px 10px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: #b8b8b8;
  max-height: 110px;
  overflow-y: auto;
  white-space: pre-wrap;
  word-break: break-all;
}

.chaos-actions {
  display: flex;
  gap: 10px;
  margin-top: auto;
  flex-wrap: wrap;
}
</style>
