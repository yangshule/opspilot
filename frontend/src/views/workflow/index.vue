<template>
  <div class="workflow-studio">
    <!-- 左侧推演控制台 -->
    <div class="incident-selector-panel el-card">
      <div class="section-title">自主诊断控制台</div>
      <p style="font-size: 12px; color: var(--text-sub); line-height: 1.5;">
        支持对真实 Linux 虚拟机一键健康体检或针对异常告警执行 7 步 LangGraph 协同诊断：
      </p>

      <div>
        <label style="font-size: 12px; color: #646a73; display: block; margin-bottom: 4px;">诊断目标类型:</label>
        <select v-model="diagMode" class="chat-input" style="width: 100%;">
          <option value="linux_host">真实 Linux 主机体检 / 排障</option>
          <option value="alert">模拟 / 告警事件推演</option>
        </select>
      </div>

      <template v-if="diagMode === 'linux_host'">
        <div>
          <label style="font-size: 12px; color: #646a73; display: block; margin-bottom: 4px;">选择 Linux 虚拟机:</label>
          <select v-model="selectedHostId" class="chat-input" style="width: 100%;">
            <option v-if="!linuxHosts.length" value="">暂无已接入主机</option>
            <option v-for="h in linuxHosts" :key="h.host_id" :value="h.host_id">{{ h.name }} ({{ h.ip }}) [{{ h.status }}]</option>
          </select>
        </div>
        <div>
          <label style="font-size: 12px; color: #646a73; display: block; margin-bottom: 4px;">聚焦服务 (可选):</label>
          <input v-model="targetUnit" class="chat-input" style="width: 100%;" placeholder="如 nginx.service (留空全机巡检)" />
        </div>
      </template>

      <div v-else>
        <label style="font-size: 12px; color: #646a73; display: block; margin-bottom: 6px;">选择排查告警:</label>
        <select v-model="selectedAlertId" class="chat-input" style="width: 100%;">
          <option v-for="a in alerts" :key="a.id" :value="a.id">
            [{{ a.severity }}] {{ a.service_name }} - {{ a.alert_name }}
          </option>
        </select>
      </div>

      <div>
        <label style="font-size: 12px; color: #646a73; display: block; margin-bottom: 4px;">处置执行策略:</label>
        <select v-model="execPolicy" class="chat-input" style="width: 100%;">
          <option value="dry_run">Dry-Run (仅诊断给方案，零写操作)</option>
          <option value="approval">提交人机协同审批工单</option>
          <option value="execute">通过 AST 后直接安全执行</option>
        </select>
      </div>

      <button 
        class="el-button el-button--primary" 
        :disabled="isRunning" 
        @click="startPipeline" 
        style="justify-content: center; padding: 10px; width: 100%;"
      >
        <span>{{ isRunning ? '多智能体流水线诊断中...' : '启动多智能体全链路诊断' }}</span>
      </button>
      <button
        class="el-button el-button--default"
        :disabled="!postmortemMd"
        @click="exportPostmortem"
        style="justify-content: center; width: 100%;"
      >
        <span>导出复盘报告 (.md)</span>
      </button>
    </div>

    <!-- 右侧画布与推演终端 -->
    <div class="pipeline-view-panel el-card">
      <div class="section-title">LangGraph 协同推演流水线状态画布</div>

      <!-- 流水线节点点亮序列 (可点击查看证据) -->
      <div class="pipeline-nodes">
        <div 
          v-for="(n, idx) in nodes" 
          :key="n.id" 
          class="pipeline-node"
          :class="n.status"
          style="cursor: pointer;"
          @click="inspectedStep = stepDataMap[n.id] || { name: n.name, summary: '暂无数据，请先启动诊断。' }"
        >
          <div class="pipeline-step-badge">0{{ idx + 1 }}</div>
          <div class="pipeline-node-name">{{ n.name }}</div>
          <div class="pipeline-node-status">{{ n.sub }}</div>
        </div>
      </div>

      <div v-if="inspectedStep" style="margin-bottom: 12px; padding: 10px 12px; background: #f8fafc; border: 1px solid #dcdfe6; border-radius: 6px; font-size: 12px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
          <strong style="color: #005eeb;">{{ inspectedStep.name }}</strong>
          <button class="btn-close" @click="inspectedStep = null">&times;</button>
        </div>
        <div>{{ inspectedStep.summary }}</div>
        <div v-if="inspectedStep.explanation" style="margin-top: 6px;"><b>RCA:</b> {{ inspectedStep.explanation }}</div>
        <div v-if="inspectedStep.command" style="margin-top: 6px;"><b>指令:</b> <code>{{ inspectedStep.command }}</code></div>
      </div>

      <!-- 终端详细日志输出窗口 -->
      <div class="terminal-window">
        <div class="terminal-header">
          <div class="terminal-dots">
            <span class="terminal-dot red"></span>
            <span class="terminal-dot yellow"></span>
            <span class="terminal-dot green"></span>
          </div>
          <span class="terminal-title">OpsPilot Multi-Agent Reasoning Execution Engine</span>
          <span></span>
        </div>
        <div class="terminal-body" ref="terminalRef">
          <div v-for="(log, idx) in logs" :key="idx" class="log-entry" :class="log.type">
            <div v-html="log.html"></div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, nextTick } from 'vue';
import { useRoute } from 'vue-router';
import { getAlerts, getLinuxHosts, type AlertItem, type LinuxHostItem } from '@/api/ops';

interface NodeItem {
  id: string;
  name: string;
  sub: string;
  status: 'idle' | 'running' | 'completed' | 'error';
}

interface LogItem {
  type: string;
  html: string;
}

const route = useRoute();
const alerts = ref<AlertItem[]>([]);
const linuxHosts = ref<LinuxHostItem[]>([]);
const diagMode = ref<'linux_host' | 'alert'>('linux_host');
const selectedHostId = ref('');
const targetUnit = ref('');
const execPolicy = ref<'dry_run' | 'approval' | 'execute'>('dry_run');
const selectedAlertId = ref('');
const isRunning = ref(false);
const stepDataMap = ref<Record<string, any>>({});
const inspectedStep = ref<any>(null);
const postmortemMd = ref('');
const terminalRef = ref<HTMLDivElement | null>(null);
let eventSource: EventSource | null = null;

const nodes = ref<NodeItem[]>([
  { id: 'sanitizer', name: '1. 脱敏器', sub: 'Sanitizer', status: 'idle' },
  { id: 'triage', name: '2. 智能初筛', sub: 'LLM Triage', status: 'idle' },
  { id: 'workers', name: '3. 证据采集', sub: 'Metric & Log', status: 'idle' },
  { id: 'supervisor', name: '4. 根因因果链', sub: 'DeepSeek RCA', status: 'idle' },
  { id: 'planner', name: '5. 成对规划', sub: 'Planner & Rollback', status: 'idle' },
  { id: 'guardrail', name: '6. AST 执行', sub: 'Go AST Sandbox', status: 'idle' },
  { id: 'verifier', name: '7. 闭环复测', sub: 'Verifier', status: 'idle' }
]);

const logs = ref<LogItem[]>([
  { type: 'highlight', html: '[*] 推演引擎就绪，请在左侧选择事件并点击『启动多智能体全链路推演』...' }
]);

const scrollToBottom = () => {
  nextTick(() => {
    if (terminalRef.value) {
      terminalRef.value.scrollTop = terminalRef.value.scrollHeight;
    }
  });
};

const resetNodes = () => {
  nodes.value.forEach(n => (n.status = 'idle'));
};

const setNodeStatus = (nodeKey: string, status: 'idle' | 'running' | 'completed' | 'error') => {
  const map: Record<string, string> = {
    sanitizer: 'sanitizer',
    triage: 'triage',
    evidence_collection: 'workers',
    workers: 'workers',
    supervisor: 'supervisor',
    planner: 'planner',
    guardrail_and_sandbox: 'guardrail',
    guardrail: 'guardrail',
    verifier: 'verifier'
  };
  const targetId = map[nodeKey] || nodeKey;
  const target = nodes.value.find(n => n.id === targetId);
  if (target) target.status = status;
};

const startPipeline = () => {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }

  isRunning.value = true;
  stepDataMap.value = {};
  inspectedStep.value = null;
  postmortemMd.value = '';
  resetNodes();
  logs.value = [
    { type: 'highlight', html: `[*] 正在向诊断引擎注册 SSE 会话 (模式: ${diagMode.value} | 策略: ${execPolicy.value})...` }
  ];
  scrollToBottom();

  const qs = new URLSearchParams({ mode: diagMode.value, exec_policy: execPolicy.value });
  if (diagMode.value === 'linux_host') {
    if (selectedHostId.value) qs.set('host_id', selectedHostId.value);
    if (targetUnit.value.trim()) qs.set('unit', targetUnit.value.trim());
  } else if (selectedAlertId.value) {
    qs.set('alert_id', selectedAlertId.value);
  }
  const es = new EventSource(`/api/workflow/diagnose/stream?${qs.toString()}`);
  eventSource = es;

  es.addEventListener('pipeline_start', (e: any) => {
    const data = JSON.parse(e.data);
    logs.value.push({
      type: '',
      html: `[+] <strong>流水线已拉起:</strong> 事件号 <span class="code-badge">${data.incident_id}</span> | 服务: <strong>${data.service_name}</strong> | 告警: ${data.alert_name}`
    });
    scrollToBottom();
  });

  es.addEventListener('step_start', (e: any) => {
    const data = JSON.parse(e.data);
    setNodeStatus(data.node, 'running');
    logs.value.push({
      type: 'highlight',
      html: `[>] <strong>步骤 ${data.step}:</strong> 正在调度 <span class="code-badge">${data.name}</span>...`
    });
    scrollToBottom();
  });

  es.addEventListener('step_data', (e: any) => {
    const data = JSON.parse(e.data);
    stepDataMap.value[data.node] = data;
    if (data.node === 'evidence_collection') stepDataMap.value.workers = data;
    if (data.node === 'guardrail_and_sandbox') stepDataMap.value.guardrail = data;
    let extra = '';
    if (data.masked_sample) extra += `<div style="font-size: 11px; color: #9a9a9a;">[会话级脱敏样本]: <code class="code-badge">${data.masked_sample}</code></div>`;
    if (data.explanation) extra += `<div style="font-size: 11px; color: #f2d178;">[诊断结论]: ${data.explanation}</div>`;
    if (data.command) extra += `<div class="log-entry command">[自愈指令]: ${data.command}</div>`;

    logs.value.push({
      type: 'success',
      html: `<strong>[DONE] ${data.name}</strong> - ${data.summary}${extra}`
    });
    scrollToBottom();
  });

  es.addEventListener('step_done', (e: any) => {
    const data = JSON.parse(e.data);
    setNodeStatus(data.node, 'completed');
  });

  es.addEventListener('pipeline_finished', (e: any) => {
    const data = JSON.parse(e.data);
    postmortemMd.value = data.postmortem_markdown || '';
    const isApproval = data.status === 'REQUIRES_APPROVAL';
    logs.value.push({
      type: 'highlight',
      html: `<strong>${isApproval ? '[推演完成 - 等待审批]' : '[全链路自愈闭环完成]'}</strong> 故障流水号: ${data.incident_id} | 根因: ${data.root_cause} | 状态: <span class="el-tag el-tag--small ${isApproval ? 'el-tag--danger' : 'el-tag--success'}">${data.status}</span>`
    });
    scrollToBottom();
    es.close();
    eventSource = null;
    isRunning.value = false;
  });

  es.addEventListener('error', (e: any) => {
    logs.value.push({
      type: '',
      html: `<span style="color: #ff7875;">[-] 推演连接异常或结束</span>`
    });
    scrollToBottom();
    es.close();
    eventSource = null;
    isRunning.value = false;
  });
};

const exportPostmortem = () => {
  if (!postmortemMd.value) return;
  const blob = new Blob([postmortemMd.value], { type: 'text/markdown;charset=utf-8' });
  const u = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = u;
  a.download = `opspilot-postmortem-${Date.now()}.md`;
  a.click();
  URL.revokeObjectURL(u);
};

onMounted(async () => {
  try {
    const hRes = await getLinuxHosts();
    linuxHosts.value = hRes.hosts || [];
    if (hRes.active_host_id) selectedHostId.value = hRes.active_host_id;
    else if (linuxHosts.value.length) selectedHostId.value = linuxHosts.value[0].host_id;
  } catch (e) {}
  if (route.query.mode === 'linux_host') {
    diagMode.value = 'linux_host';
    if (route.query.host_id) selectedHostId.value = String(route.query.host_id);
    if (route.query.unit) targetUnit.value = String(route.query.unit);
  }
  const res = await getAlerts();
  if (res?.alerts && res.alerts.length > 0) {
    alerts.value = res.alerts;
    const queryId = route.query.alert_id as string;
    if (queryId && alerts.value.some(a => a.id === queryId)) {
      diagMode.value = 'alert';
      selectedAlertId.value = queryId;
      startPipeline();
    } else {
      selectedAlertId.value = alerts.value[0].id;
    }
  }
});

onUnmounted(() => {
  if (eventSource) eventSource.close();
});
</script>

<style scoped lang="scss">
.workflow-studio {
  display: grid;
  grid-template-columns: 340px 1fr;
  gap: 20px;
}

.incident-selector-panel {
  padding: 18px;
  display: flex;
  flex-direction: column;
  gap: 16px;
  height: fit-content;
}

.section-title {
  font-size: 14.5px;
  font-weight: 600;
  color: #1f2329;
}

.pipeline-view-panel {
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.pipeline-nodes {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  justify-content: space-between;
}

.pipeline-node {
  flex: 1;
  min-width: 100px;
  background: #fafafa;
  border: 1px solid var(--panel-border);
  border-radius: 4px;
  padding: 12px 10px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  text-align: center;
  transition: all 0.3s ease;

  &.running {
    border-color: #e6a23c;
    background: rgba(230, 162, 60, 0.12);

  }

  &.completed {
    border-color: #67c23a;
    background: rgba(103, 194, 58, 0.1);
  }
}

.pipeline-step-badge {
  width: 24px;
  height: 24px;
  border-radius: 50%;
  background: #ebeef5;
  border: 1px solid var(--panel-border);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 11px;
  font-weight: 700;
  font-family: var(--font-mono);
  color: #646a73;
}

.pipeline-node-name {
  font-size: 11px;
  font-weight: 600;
  color: #1f2329;
}

.pipeline-node-status {
  font-size: 10px;
  color: #646a73;
}

.terminal-window {
  background: var(--terminal-bg);
  border: 1px solid var(--terminal-border);
  border-radius: 4px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.terminal-header {
  background: var(--terminal-header-bg);
  padding: 8px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--terminal-border);
}

.terminal-dots {
  display: flex;
  gap: 6px;
}

.terminal-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  &.red { background: #f56c6c; }
  &.yellow { background: #e6a23c; }
  &.green { background: #67c23a; }
}

.terminal-title {
  font-size: 11px;
  color: #9a9a9a;
  font-family: var(--font-mono);
}

.terminal-body {
  padding: 16px;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.6;
  max-height: 480px;
  overflow-y: auto;
  color: var(--terminal-text);
}

.log-entry {
  margin-bottom: 10px;
  position: relative;
  &.success { color: #95de64; }
  &.highlight { color: #69b1ff; }
  &.command { color: #f2d178; background: rgba(254, 240, 138, 0.08); padding: 4px 8px; border-radius: 4px; }
}
</style>
