<template>
  <div class="services-view">
    <!-- 顶部状态卡片 -->
    <div class="el-card status-card">
      <div class="status-header">
        <div class="title-group">
          <div class="title-text">
            <span>微服务精细化状态与拓扑治理大盘</span>
            <span class="el-tag el-tag--primary el-tag--small">DAG 依赖编排</span>
            <span class="el-tag el-tag--success el-tag--small">受控平滑治理</span>
            <span 
              class="el-tag el-tag--small"
              :class="runtimeStatus.mode === 'linux_live' || (runtimeStatus.live_count || 0) > 0 ? 'el-tag--success' : (runtimeStatus.docker_available ? 'el-tag--primary' : 'el-tag--warning')"
            >
              {{ runtimeStatus.mode === 'linux_live' ? `Linux 实时同步: ${runtimeStatus.hostname || ''} (${runtimeStatus.host_ip || ''})` : ((runtimeStatus.live_count || 0) > 0 ? `实时探针: ${runtimeStatus.live_count} 活跃 (${runtimeStatus.avg_latency_ms}ms)` : (runtimeStatus.docker_available ? 'Docker 守护进程就绪' : '混合仿真模式')) }}
            </span>
          </div>
          <div class="desc-text">
            基于容器生命周期状态机与服务调用有向无环图 (DAG)，支持沙箱集群与 Linux 虚拟机双模式拓扑全景与受控治理。
          </div>
        </div>
        <div class="actions-group">
          <button
            v-if="runtimeStatus.mode === 'linux_live'"
            class="el-button el-button--primary el-button--small"
            @click="$router.push('/hosts')"
          >
            管理 Linux 主机
          </button>
          <button 
            v-else
            class="el-button el-button--small" 
            :class="(runtimeStatus.live_count || 0) > 0 ? 'el-button--danger' : 'el-button--success'"
            :disabled="isLaunching"
            @click="toggleLiveCluster"
          >
            {{ (runtimeStatus.live_count || 0) > 0 ? '停止实时微服务集群' : '一键拉起实时微服务集群' }}
          </button>
          <button class="el-button el-button--default el-button--small" @click="fetchData">
            刷新拓扑与状态
          </button>
        </div>
      </div>
    </div>

    <!-- 4 大核心指标卡片 -->
    <div class="metrics-grid">
      <div class="el-card metric-card">
        <div class="metric-label">服务节点总数</div>
        <div class="metric-value primary">{{ nodes.length }} 个</div>
        <div class="metric-sub">全栈拓扑纳管服务</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">拓扑调用边数</div>
        <div class="metric-value info">{{ edges.length }} 条</div>
        <div class="metric-sub">HTTP / gRPC / DB 链路</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">异常/降级节点</div>
        <div class="metric-value" :class="abnormalCount > 0 ? 'danger' : 'success'">
          {{ abnormalCount }} 个
        </div>
        <div class="metric-sub">状态异常自动预警</div>
      </div>
      <div class="el-card metric-card">
        <div class="metric-label">集群副本完好率</div>
        <div class="metric-value success">{{ replicaHealthRate.toFixed(1) }}%</div>
        <div class="metric-sub">Desired vs Ready 水位</div>
      </div>
    </div>

    <!-- SVG 交互式拓扑与右侧节点检查器 -->
    <div class="el-card topology-card">
      <div class="card-header" style="flex-wrap: wrap; gap: 10px;">
        <div style="display: flex; align-items: center; gap: 8px;">
          <div class="card-title">服务调用拓扑图与级联波及面 (Service Topology Graph)</div>
          <span class="el-tag el-tag--info el-tag--small">BFS 级联分析</span>
        </div>
        <div class="topo-toolbar">
          <div class="topo-filter-group">
            <button v-for="opt in filterOptions" :key="opt.key" class="topo-filter-btn" :class="{ active: topoFilter === opt.key }" @click="topoFilter = opt.key">{{ opt.label }}</button>
          </div>
          <button class="el-button el-button--default el-button--small" @click="zoomGraph(1.15)">+</button>
          <button class="el-button el-button--default el-button--small" @click="zoomGraph(0.87)">-</button>
          <button class="el-button el-button--default el-button--small" @click="resetViewport">居中</button>
          <button class="el-button el-button--primary el-button--small" @click="viewMode = viewMode === 'graph' ? 'cards' : 'graph'">{{ viewMode === 'graph' ? '卡片视图' : '拓扑图视图' }}</button>
        </div>
      </div>

      <div v-if="viewMode === 'graph'" class="topo-workspace">
        <div class="topo-canvas-shell" @mousedown="onCanvasMouseDown" @wheel.prevent="onCanvasWheel">
          <svg width="100%" height="100%">
            <defs>
              <marker id="vue-topo-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" /></marker>
              <marker id="vue-topo-arrow-act" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#005eeb" /></marker>
            </defs>
            <g :transform="`translate(${panX}, ${panY}) scale(${scale})`">
              <text v-for="h in layoutData.headers" :key="h.text" :x="h.x" :y="h.y" fill="#646a73" font-size="11" font-weight="600">{{ h.text }}</text>
              <g v-for="e in renderedEdges" :key="`${e.source}-${e.target}`">
                <path :d="e.d" class="topo-edge" :class="{ active: e.active, danger: e.danger, 'topo-dimmed': e.dimmed }" :marker-end="e.active ? 'url(#vue-topo-arrow-act)' : 'url(#vue-topo-arrow)'" />
                <text v-if="e.label" :x="e.mx" :y="e.my" text-anchor="middle" fill="#646a73" font-size="10" :class="{ 'topo-dimmed': e.dimmed }">{{ e.label }}</text>
              </g>
              <g v-for="n in renderedNodes" :key="n.name" class="topo-node" :class="{ selected: selectedNodeName === n.name, 'topo-dimmed': n.dimmed }" :transform="`translate(${n.x}, ${n.y})`" @click.stop="toggleSelectNode(n.name)">
                <rect class="topo-card-bg" :width="n.w" :height="n.h" rx="8" ry="8" fill="#ffffff" stroke="#dcdfe6" stroke-width="1.2" />
                <rect x="0" y="0" width="5" :height="n.h" rx="3" :fill="n.color" />
                <circle :cx="n.w - 14" cy="16" r="4.5" :fill="n.color" />
                <rect x="14" y="10" width="52" height="15" rx="4" :fill="n.kindBg" />
                <text x="40" y="21" text-anchor="middle" :fill="n.kindFg" font-size="9.5" font-weight="700">{{ n.kindLabel }}</text>
                <text x="14" y="40" fill="#1f2329" font-size="12.5" font-weight="600">{{ n.dispName }}</text>
                <text x="14" y="56" fill="#646a73" font-size="10.5" font-family="monospace">{{ n.subLine }}</text>
              </g>
            </g>
          </svg>
          <div class="topo-legend">
            <span><i class="legend-dot running"></i>正常</span>
            <span><i class="legend-dot degraded"></i>降级</span>
            <span><i class="legend-dot stopped"></i>异常/停止</span>
            <span class="legend-tip">滚轮缩放 / 拖拽平移 / 点击节点聚焦</span>
          </div>
        </div>
        <aside class="topo-inspector">
          <template v-if="inspectedNode">
            <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #ebeef5; padding-bottom: 8px;">
              <strong style="font-size: 14px; word-break: break-all;">{{ inspectedNode.name }}</strong>
              <span class="status-pill" :class="inspectedNode.status.toLowerCase()">{{ inspectedNode.status }}</span>
            </div>
            <div style="font-size: 12px; color: #606266; line-height: 1.7;">
              <div>模式: <code>{{ inspectedNode.runtime_mode || 'virtual' }}</code> ({{ inspectedNode.tier }})</div>
              <div>宿主: <code>{{ inspectedNode.node_name }}</code></div>
              <div>端点: <code>{{ inspectedNode.endpoint || '无暴露端口' }}</code></div>
              <div>水位: CPU <b>{{ inspectedNode.cpu_usage_pct }}%</b> | 内存 <b>{{ inspectedNode.memory_usage_mb }} MB</b></div>
              <div>上游: {{ getCallers(inspectedNode.name).join(', ') || '入口节点' }}</div>
              <div>下游: {{ getCallees(inspectedNode.name).join(', ') || '终端节点' }}</div>
              <div>BFS 波及: <b>{{ getBlastImpact(inspectedNode.name).length }}</b> 个节点</div>
            </div>
            <div style="font-size: 11px; color: #646a73; background: #f8fafc; padding: 8px; border-radius: 6px;">{{ inspectedNode.last_event }}</div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap;">
              <button v-if="inspectedNode.runtime_mode === 'linux_host'" class="el-button el-button--primary el-button--small" @click="$router.push('/hosts')">主机详情</button>
              <template v-else>
                <button class="el-button el-button--primary el-button--small" @click="handleRestart(inspectedNode.name)">重启</button>
                <button v-if="!isLinuxRuntime(inspectedNode)" class="el-button el-button--default el-button--small" @click="openScaleModal(inspectedNode.name, inspectedNode.desired_replicas)">伸缩</button>
              </template>
              <button class="el-button el-button--default el-button--small" @click="$router.push('/logs')">查日志</button>
              <button class="el-button el-button--default el-button--small" @click="$router.push('/terminal')">进终端</button>
            </div>
          </template>
          <div v-else style="color: #909399; font-size: 12px; text-align: center; padding: 40px 10px;">点击左侧节点查看详情</div>
        </aside>
      </div>

      <div v-else class="topology-grid">
        <div v-for="n in nodes" :key="n.name" class="topo-node-card">
          <div class="topo-head">
            <span class="topo-name">{{ n.name }}</span>
            <span class="status-pill" :class="n.status.toLowerCase()">{{ n.status }}</span>
          </div>
          <div class="topo-links">
            <div class="link-row">
              <span class="link-label">上游调用:</span>
              <span class="link-vals">
                <template v-if="getCallers(n.name).length > 0">
                  <span v-for="c in getCallers(n.name)" :key="c" class="code-badge upstream-badge">{{ c }}</span>
                </template>
                <span v-else class="text-muted">无 (入口网关)</span>
              </span>
            </div>
            <div class="link-row">
              <span class="link-label">下游依赖:</span>
              <span class="link-vals">
                <template v-if="getCallees(n.name).length > 0">
                  <span v-for="c in getCallees(n.name)" :key="c" class="code-badge downstream-badge">{{ c }}</span>
                </template>
                <span v-else class="text-muted">无 (终端存储)</span>
              </span>
            </div>
          </div>
          <div class="topo-impact" :class="{ safe: getBlastImpact(n.name).length === 0 }">
            级联影响波及: 
            <template v-if="getBlastImpact(n.name).length > 0">
              <strong>{{ getBlastImpact(n.name).length }}</strong> 个服务 ({{ getBlastImpact(n.name).join(', ') }})
            </template>
            <template v-else>
              叶子节点，无下游波及
            </template>
          </div>
        </div>
      </div>
    </div>

    <!-- 容器粒度生命周期管理表格 -->
    <div class="el-card table-card">
      <div class="card-header" style="flex-wrap: wrap; gap: 8px;">
        <div class="card-title">容器粒度生命周期与资源水位监控表 (Container Lifecycle & Resource Table)</div>
        <div style="display: flex; align-items: center; gap: 10px;">
          <input v-model="tableSearch" class="chat-input" style="width: 190px; padding: 4px 8px; font-size: 12px;" placeholder="搜索服务名/宿主/事件..." />
          <span class="text-muted" style="font-size: 12px;">实时状态机监测</span>
        </div>
      </div>
      <div class="table-wrapper">
        <table class="services-table">
          <thead>
            <tr>
              <th>微服务</th>
              <th>层级</th>
              <th>容器状态</th>
              <th>副本 (Ready/Des)</th>
              <th>重启数</th>
              <th>CPU 水位</th>
              <th>内存占用 (MB)</th>
              <th>运行宿主</th>
              <th>最新事件</th>
              <th style="text-align: right;">治理动作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in tableFilteredNodes" :key="s.name" style="cursor: pointer;" @click="selectedNodeName = s.name">
              <td class="font-bold text-main">
                {{ s.name }}
                <span v-if="s.endpoint" class="el-tag el-tag--info el-tag--small" style="margin-left: 4px; font-size: 10px;">{{ s.endpoint.replace(/^(tcp|http):\/\/[^:]+:/, ':') }}</span>
                <span v-else-if="s.is_live" class="el-tag el-tag--success el-tag--small" style="margin-left: 6px; font-size: 10px;">Live {{ s.latency_ms }}ms</span>
              </td>
              <td><span class="el-tag el-tag--info el-tag--small">{{ s.tier }}</span></td>
              <td>
                <span class="status-pill" :class="s.status.toLowerCase()">{{ s.status }}</span>
              </td>
              <td class="font-mono text-primary">{{ s.replicas_str }}</td>
              <td class="font-mono" :class="s.restart_count > 0 ? 'text-danger' : 'text-muted'">
                {{ s.restart_count }}
              </td>
              <td class="font-mono">{{ s.cpu_usage_pct }}%</td>
              <td>
                <div class="mem-cell">
                  <span class="font-mono">{{ s.memory_usage_mb }} MB</span>
                  <div class="mem-bar-bg">
                    <div 
                      class="mem-bar-fill" 
                      :class="s.memory_pct > 80 ? 'danger' : 'safe'"
                      :style="{ width: `${Math.min(100, s.memory_pct)}%` }"
                    ></div>
                  </div>
                </div>
              </td>
              <td class="font-mono text-muted">{{ s.node_name }}</td>
              <td class="text-muted event-cell" :title="s.last_event">{{ s.last_event }}</td>
              <td style="text-align: right;" @click.stop>
                <div class="actions-cell">
                  <button v-if="s.runtime_mode === 'linux_host'" class="el-button el-button--primary el-button--small" @click="$router.push('/hosts')">主机详情</button>
                  <template v-else-if="isLinuxRuntime(s)">
                    <button class="el-button el-button--default el-button--small" @click="handleRestart(s.name)">重启</button>
                    <button
                      class="el-button el-button--small"
                      :class="(s.status === 'STOPPED' || s.status === 'CRASH_LOOP_BACKOFF') ? 'el-button--success' : 'el-button--danger'"
                      @click="handleToggleIsolate(s.name, (s.status === 'STOPPED' || s.status === 'CRASH_LOOP_BACKOFF') ? 'DEGRADED' : 'RUNNING')"
                    >
                      {{ (s.status === 'STOPPED' || s.status === 'CRASH_LOOP_BACKOFF') ? '启动' : '停止' }}
                    </button>
                  </template>
                  <template v-else>
                    <button class="el-button el-button--default el-button--small" @click="handleRestart(s.name)">重启</button>
                    <button class="el-button el-button--primary el-button--small" @click="openScaleModal(s.name, s.desired_replicas)">伸缩</button>
                    <button
                      class="el-button el-button--small"
                      :class="s.status === 'DEGRADED' ? 'el-button--success' : 'el-button--danger'"
                      @click="handleToggleIsolate(s.name, s.status)"
                    >
                      {{ s.status === 'DEGRADED' ? '恢复切流' : '切流隔离' }}
                    </button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 弹性伸缩副本弹窗 -->
    <el-dialog v-model="showScaleModal" title="微服务副本弹性伸缩" width="440px">
      <div style="font-size: 13px; color: #646a73; margin-bottom: 14px;">
        为微服务 <strong style="color: #005eeb;">{{ scalingService }}</strong> 调整目标容器副本数 (1 - 10)。
      </div>
      <div class="form-group">
        <label>目标副本数 (Replicas):</label>
        <el-input-number v-model="targetReplicas" :min="1" :max="10" />
      </div>
      <template #footer>
        <button class="el-button el-button--default" @click="showScaleModal = false">取消</button>
        <button class="el-button el-button--primary" @click="confirmScale">确认调整</button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue';
import { ElMessage } from 'element-plus';
import { 
  getServicesTopology, 
  getServicesStatus, 
  executeServiceAction,
  manageRuntimeCluster,
  type MicroserviceDetail,
  type TopologyEdgeItem
} from '@/api/ops';

const nodes = ref<MicroserviceDetail[]>([]);
const edges = ref<TopologyEdgeItem[]>([]);
const blastSummary = ref<Record<string, any>>({});
const runtimeStatus = ref<any>({
  mode: 'hybrid_standby',
  docker_available: false,
  live_count: 0,
  total_count: 7,
  avg_latency_ms: 0.0,
  synced_at: ''
});
const isLaunching = ref(false);
let pollTimer: any = null;

const toggleLiveCluster = async () => {
  isLaunching.value = true;
  try {
    const isRunning = (runtimeStatus.value?.live_count || 0) > 0;
    const action = isRunning ? 'stop' : 'start';
    const res = await manageRuntimeCluster(action);
    if (res?.success) {
      ElMessage.success(isRunning ? '已停止底层微服务集群' : '底层微服务集群已成功拉起就绪');
      await fetchData();
    } else {
      ElMessage.error(res?.error || '集群调度操作失败');
    }
  } catch (e: any) {
    ElMessage.error(e?.message || '集群调度失败');
  } finally {
    isLaunching.value = false;
  }
};

const showScaleModal = ref(false);
const scalingService = ref('');
const targetReplicas = ref(2);
const tableSearch = ref('');
const topoFilter = ref<'all' | 'ports' | 'docker' | 'abnormal'>('all');
const viewMode = ref<'graph' | 'cards'>('graph');
const selectedNodeName = ref<string | null>(null);
const scale = ref(1.0);
const panX = ref(20);
const panY = ref(20);
const filterOptions: Array<{ key: 'all' | 'ports' | 'docker' | 'abnormal'; label: string }> = [
  { key: 'all', label: '全部' },
  { key: 'ports', label: '仅监听端口' },
  { key: 'docker', label: 'Docker' },
  { key: 'abnormal', label: '异常' },
];

const isLinuxRuntime = (n: MicroserviceDetail) =>
  n.runtime_mode === 'linux_host' || n.runtime_mode === 'linux_systemd' || n.runtime_mode === 'linux_docker';

const tableFilteredNodes = computed(() => {
  const kw = tableSearch.value.trim().toLowerCase();
  if (!kw) return nodes.value;
  return nodes.value.filter(n =>
    n.name.toLowerCase().includes(kw) || (n.node_name || '').toLowerCase().includes(kw) || (n.last_event || '').toLowerCase().includes(kw)
  );
});

const filteredTopoNodes = computed(() => {
  const f = topoFilter.value;
  if (f === 'all') return nodes.value;
  if (f === 'ports') return nodes.value.filter(n => n.runtime_mode === 'linux_host' || Boolean(n.endpoint));
  if (f === 'docker') return nodes.value.filter(n => n.runtime_mode === 'linux_host' || n.runtime_mode === 'linux_docker');
  return nodes.value.filter(n => n.runtime_mode === 'linux_host' || n.status.toUpperCase() !== 'RUNNING');
});

const inspectedNode = computed(() =>
  nodes.value.find(n => n.name === selectedNodeName.value) || nodes.value[0] || null
);

const layoutData = computed(() => {
  const vis = filteredTopoNodes.value;
  const pos: Record<string, { x: number; y: number; w: number; h: number }> = {};
  const headers: Array<{ x: number; y: number; text: string }> = [];
  const nodeW = 192, nodeH = 66, colGap = 250, rowGap = 86;

  if (runtimeStatus.value?.mode === 'linux_live') {
    const col0 = vis.filter(n => n.runtime_mode === 'linux_host');
    const col1 = vis.filter(n => n.runtime_mode === 'linux_docker' || (n.runtime_mode === 'linux_systemd' && n.endpoint));
    const rest = vis.filter(n => !col0.includes(n) && !col1.includes(n));
    const cols = [
      { title: 'Linux 宿主节点', items: col0 },
      { title: 'Docker / 监听端口服务', items: col1 },
      { title: 'Systemd 系统服务', items: rest.slice(0, 5) },
    ];
    if (rest.length > 5) cols.push({ title: '更多守护服务', items: rest.slice(5, 11) });
    cols.forEach((col, ci) => {
      if (!col.items.length) return;
      const x = ci * colGap + 20;
      headers.push({ x, y: 14, text: col.title });
      const offsetY = Math.max(36, Math.round((390 - col.items.length * rowGap) / 2) + 28);
      col.items.forEach((n, ri) => { pos[n.name] = { x, y: offsetY + ri * rowGap, w: nodeW, h: nodeH }; });
    });
    return { pos, headers };
  }

  const indeg: Record<string, number> = {};
  const adj: Record<string, string[]> = {};
  vis.forEach(n => { indeg[n.name] = 0; adj[n.name] = []; });
  edges.value.forEach(e => {
    if (indeg[e.target] !== undefined && adj[e.source]) { indeg[e.target]++; adj[e.source].push(e.target); }
  });
  const layer: Record<string, number> = {};
  const q = vis.filter(n => indeg[n.name] === 0).map(n => n.name);
  q.forEach(k => { layer[k] = 0; });
  while (q.length) {
    const cur = q.shift()!;
    (adj[cur] || []).forEach(nxt => { layer[nxt] = Math.max(layer[nxt] || 0, (layer[cur] || 0) + 1); q.push(nxt); });
  }
  const buckets: Record<number, MicroserviceDetail[]> = {};
  vis.forEach(n => { const lv = layer[n.name] || 0; (buckets[lv] = buckets[lv] || []).push(n); });
  const names = ['接入网关层', '核心业务层', '数据/缓存层', '扩展依赖层'];
  Object.keys(buckets).map(Number).sort((a, b) => a - b).forEach((lv, ci) => {
    const items = buckets[lv];
    const x = ci * colGap + 24;
    headers.push({ x, y: 14, text: names[ci] || `Tier ${ci + 1}` });
    const offsetY = Math.max(36, Math.round((390 - items.length * rowGap) / 2) + 28);
    items.forEach((n, ri) => { pos[n.name] = { x, y: offsetY + ri * rowGap, w: nodeW, h: nodeH }; });
  });
  return { pos, headers };
});

const toggleSelectNode = (name: string) => {
  selectedNodeName.value = selectedNodeName.value === name ? null : name;
};

const zoomGraph = (factor: number) => {
  scale.value = Math.max(0.45, Math.min(2.2, Number((scale.value * factor).toFixed(2))));
};

const resetViewport = () => {
  scale.value = 1.0;
  panX.value = 20;
  panY.value = 20;
  selectedNodeName.value = null;
};

const onCanvasMouseDown = (e: MouseEvent) => {
  if ((e.target as HTMLElement)?.closest('.topo-node')) return;
  const sx = e.clientX - panX.value;
  const sy = e.clientY - panY.value;
  const onMove = (ev: MouseEvent) => { panX.value = ev.clientX - sx; panY.value = ev.clientY - sy; };
  const onUp = () => { window.removeEventListener('mousemove', onMove); window.removeEventListener('mouseup', onUp); };
  window.addEventListener('mousemove', onMove);
  window.addEventListener('mouseup', onUp);
};

const onCanvasWheel = (e: WheelEvent) => { zoomGraph(e.deltaY < 0 ? 1.1 : 0.9); };

const renderedEdges = computed(() => {
  const pos = layoutData.value.pos;
  const sel = selectedNodeName.value;
  return edges.value.filter(e => pos[e.source] && pos[e.target]).map(e => {
    const p1 = pos[e.source], p2 = pos[e.target];
    const x1 = p1.x + p1.w, y1 = p1.y + p1.h / 2, x2 = p2.x, y2 = p2.y + p2.h / 2;
    const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
    const active = !sel || !pos[sel] || e.source === sel || e.target === sel;
    return {
      ...e,
      d: `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`,
      active: Boolean(sel && active),
      danger: (e.error_rate || 0) > 0,
      dimmed: Boolean(sel && pos[sel] && !active),
      label: e.qps > 0 ? `${Math.round(e.qps)} rps` : (e.call_type === 'SYNC_HTTP' ? 'PORT' : ''),
      mx: (x1 + x2) / 2,
      my: (y1 + y2) / 2 - 4,
    };
  });
});

const renderedNodes = computed(() => {
  const pos = layoutData.value.pos;
  const sel = selectedNodeName.value;
  const neigh = new Set<string>();
  if (sel && pos[sel]) {
    neigh.add(sel);
    edges.value.forEach(e => { if (e.source === sel) neigh.add(e.target); if (e.target === sel) neigh.add(e.source); });
  }
  return filteredTopoNodes.value.filter(n => pos[n.name]).map(n => {
    const b = pos[n.name];
    const st = n.status.toUpperCase();
    const color = st === 'RUNNING' ? '#67c23a' : (st === 'DEGRADED' ? '#e6a23c' : '#f56c6c');
    const isDocker = n.runtime_mode === 'linux_docker';
    const isHost = n.runtime_mode === 'linux_host';
    const isSys = n.runtime_mode === 'linux_systemd';
    const kindLabel = isHost ? 'HOST' : (isDocker ? 'DOCKER' : (isSys ? (n.endpoint ? 'PORT' : 'SYSTEMD') : 'SVC'));
    const kindBg = isHost ? '#e8f2ff' : (isDocker ? '#ecf5ff' : '#f0f9eb');
    const kindFg = isHost ? '#005eeb' : (isDocker ? '#409eff' : '#529b2e');
    const subLine = n.endpoint ? n.endpoint.replace(/^(tcp|http):\/\/[^:]+:/, 'Port :') : `CPU ${n.cpu_usage_pct}% | MEM ${n.memory_pct}%`;
    return {
      ...n, ...b, color, kindLabel, kindBg, kindFg, subLine,
      dispName: n.name.length > 18 ? `${n.name.slice(0, 17)}...` : n.name,
      dimmed: Boolean(sel && pos[sel] && !neigh.has(n.name)),
    };
  });
});

const abnormalCount = computed(() => {
  return nodes.value.filter(n => n.status.toUpperCase() !== 'RUNNING').length;
});

const replicaHealthRate = computed(() => {
  let ready = 0;
  let desired = 0;
  nodes.value.forEach(n => {
    ready += n.ready_replicas || 1;
    desired += n.desired_replicas || 1;
  });
  return desired > 0 ? (ready / desired) * 100 : 100.0;
});

const getCallers = (svcName: string) => {
  return edges.value.filter(e => e.target === svcName).map(e => e.source);
};

const getCallees = (svcName: string) => {
  return edges.value.filter(e => e.source === svcName).map(e => e.target);
};

const getBlastImpact = (svcName: string) => {
  return blastSummary.value[svcName]?.impacted_services || [];
};

const fetchData = async () => {
  try {
    const [topoRes, statusRes] = await Promise.all([
      getServicesTopology(),
      getServicesStatus(),
    ]);

    if (topoRes?.success && topoRes.data) {
      nodes.value = topoRes.data.nodes || [];
      edges.value = topoRes.data.edges || [];
      blastSummary.value = topoRes.data.blast_radius_summary || {};
      if (topoRes.data.runtime_status) {
        runtimeStatus.value = topoRes.data.runtime_status;
      }
    } else if (statusRes?.success && statusRes.services) {
      nodes.value = statusRes.services;
      if (statusRes.runtime_status) {
        runtimeStatus.value = statusRes.runtime_status;
      }
    }
  } catch (e) {
    ElMessage.error('获取微服务拓扑状态失败');
  }
};

const handleRestart = async (svcName: string) => {
  try {
    const res = await executeServiceAction({
      action: 'restart',
      service: svcName,
      mode: 'rolling'
    });
    if (res?.success) {
      ElMessage.success(res.message || `微服务 ${svcName} 平滑重启成功`);
      fetchData();
    } else {
      ElMessage.error(res?.error || '服务重启失败');
    }
  } catch (e: any) {
    ElMessage.error(e?.message || '重启请求异常');
  }
};

const openScaleModal = (svcName: string, curReplicas: number) => {
  scalingService.value = svcName;
  targetReplicas.value = curReplicas || 2;
  showScaleModal.value = true;
};

const confirmScale = async () => {
  try {
    const res = await executeServiceAction({
      action: 'scale',
      service: scalingService.value,
      replicas: targetReplicas.value
    });
    if (res?.success) {
      ElMessage.success(res.message || `副本数调整成功`);
      showScaleModal.value = false;
      fetchData();
    } else {
      ElMessage.error(res?.error || '伸缩调整失败');
    }
  } catch (e: any) {
    ElMessage.error(e?.message || '伸缩请求异常');
  }
};

const handleToggleIsolate = async (svcName: string, currentStatus: string) => {
  const willIsolate = currentStatus !== 'DEGRADED';
  try {
    const res = await executeServiceAction({
      action: 'isolate',
      service: svcName,
      enable: willIsolate
    });
    if (res?.success) {
      ElMessage.success(res.message || (willIsolate ? '服务已切流隔离' : '服务流量已恢复'));
      fetchData();
    } else {
      ElMessage.error(res?.error || '切流操作失败');
    }
  } catch (e: any) {
    ElMessage.error(e?.message || '切流请求异常');
  }
};

onMounted(() => {
  fetchData();
  pollTimer = setInterval(fetchData, 4000);
});

onUnmounted(() => {
  if (pollTimer) clearInterval(pollTimer);
});
</script>

<style scoped>
.services-view {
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

.metric-value.primary { color: #005eeb; }
.metric-value.info { color: #005eeb; }
.metric-value.success { color: #67c23a; }
.metric-value.danger { color: #f56c6c; }

.metric-sub {
  font-size: 11px;
  color: #8f959e;
}

.topology-card, .table-card {
  padding: 16px;
}

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
}

.card-title {
  font-size: 14px;
  font-weight: 600;
  color: #1f2329;
}

.topology-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}

.topo-node-card {
  background: #fafafa;
  border: 1px solid #e4e7ed;
  border-radius: 6px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  transition: all 0.2s ease;
}

.topo-node-card:hover {
  border-color: #005eeb;

}

.topo-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.topo-name {
  font-size: 13px;
  font-weight: 600;
  color: #1f2329;
}

.status-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 6px;
  border-radius: 4px;
}

.status-pill.running {
  background: rgba(103, 194, 58, 0.2);
  color: #67c23a;
  border: 1px solid rgba(103, 194, 58, 0.4);
}

.status-pill.degraded, .status-pill.crash_loop_backoff {
  background: rgba(245, 108, 108, 0.2);
  color: #f56c6c;
  border: 1px solid rgba(245, 108, 108, 0.4);
}

.topo-links {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 11px;
}

.link-row {
  display: flex;
  gap: 6px;
  align-items: center;
}

.link-label {
  color: #8f959e;
  white-space: nowrap;
}

.link-vals {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}

.upstream-badge { color: #005eeb; }
.downstream-badge { color: #67c23a; }

.topo-impact {
  font-size: 11px;
  padding: 4px 8px;
  border-radius: 4px;
  background: rgba(245, 108, 108, 0.1);
  border: 1px solid rgba(245, 108, 108, 0.25);
  color: #f56c6c;
  margin-top: 2px;
}

.topo-impact.safe {
  background: rgba(103, 194, 58, 0.1);
  border-color: rgba(103, 194, 58, 0.25);
  color: #67c23a;
}

.table-wrapper {
  overflow-x: auto;
}

.services-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  text-align: left;
}

.services-table th {
  padding: 10px 12px;
  border-bottom: 1px solid #e4e7ed;
  color: #646a73;
  font-weight: 600;
  white-space: nowrap;
}

.services-table td {
  padding: 10px 12px;
  border-bottom: 1px solid #fafafa;
}

.text-main { color: #1f2329; }
.text-primary { color: #005eeb; }
.text-danger { color: #f56c6c; }
.text-muted { color: #646a73; }
.font-bold { font-weight: 600; }
.font-mono { font-family: var(--font-mono); }

.event-cell {
  max-width: 160px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.mem-cell {
  display: flex;
  align-items: center;
  gap: 8px;
}

.mem-bar-bg {
  width: 50px;
  height: 4px;
  background: #e4e7ed;
  border-radius: 2px;
  overflow: hidden;
}

.mem-bar-fill {
  height: 100%;
}

.mem-bar-fill.safe { background: #67c23a; }
.mem-bar-fill.danger { background: #f56c6c; }

.actions-cell {
  display: flex;
  gap: 6px;
  justify-content: flex-end;
}

.topo-toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.topo-filter-group { display: inline-flex; background: #f2f4f8; padding: 2px; border-radius: 6px; border: 1px solid #e4e7ed; }
.topo-filter-btn { border: none; background: transparent; padding: 4px 10px; font-size: 12px; color: #606266; border-radius: 4px; cursor: pointer; }
.topo-filter-btn.active { background: #fff; color: #005eeb; font-weight: 600; box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08); }
.topo-workspace { display: grid; grid-template-columns: minmax(0, 1fr) 310px; gap: 14px; }
@media (max-width: 1100px) { .topo-workspace { grid-template-columns: 1fr; } }
.topo-canvas-shell {
  position: relative; height: 460px; background-color: #f8fafc;
  background-image: radial-gradient(#d5dce6 1px, transparent 1px); background-size: 18px 18px;
  border: 1px solid #dcdfe6; border-radius: 8px; overflow: hidden; cursor: grab; user-select: none;
}
.topo-legend {
  position: absolute; left: 12px; bottom: 10px; display: flex; align-items: center; gap: 12px;
  background: rgba(255,255,255,0.92); border: 1px solid #ebeef5; border-radius: 6px; padding: 5px 10px; font-size: 11px; color: #606266; pointer-events: none;
}
.topo-legend .legend-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 4px; }
.topo-legend .legend-dot.running { background: #67c23a; }
.topo-legend .legend-dot.degraded { background: #e6a23c; }
.topo-legend .legend-dot.stopped { background: #f56c6c; }
.topo-legend .legend-tip { color: #909399; border-left: 1px solid #dcdfe6; padding-left: 10px; }
@keyframes topoFlow { to { stroke-dashoffset: -24; } }
.topo-edge { fill: none; stroke: #94a3b8; stroke-width: 1.8; stroke-dasharray: 6 4; animation: topoFlow 1.4s linear infinite; transition: opacity 0.2s ease; }
.topo-edge.active { stroke: #005eeb; stroke-width: 2.4; }
.topo-edge.danger { stroke: #f56c6c; stroke-width: 2.2; }
.topo-node { cursor: pointer; transition: opacity 0.2s ease; }
.topo-node.selected rect.topo-card-bg { stroke: #005eeb; stroke-width: 2.4; }
.topo-dimmed { opacity: 0.16; }
.topo-inspector { background: #fff; border: 1px solid #dcdfe6; border-radius: 8px; padding: 14px; display: flex; flex-direction: column; gap: 10px; max-height: 460px; overflow-y: auto; }
</style>
