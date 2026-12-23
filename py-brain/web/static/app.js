/**
 * OpsPilot AIOps 智能运维管理平台 - 前端交互核心控制脚本
 */

const API_BASE = window.location.origin;

let currentTab = "dashboard";
let statusPollTimer = null;
let qpsLatencyChart = null;
let errorLoadChart = null;
let currentEventSource = null;

// Module 16 & 17 用户态与受控终端状态
let jwtAccessToken = localStorage.getItem("opspilot_jwt_token") || null;
let jwtRefreshToken = localStorage.getItem("opspilot_jwt_refresh") || null;
let currentOperator = {
  username: "admin",
  display_name: "系统总管理员",
  role: "ROLE_ADMIN",
  credit_score: 100.0,
};
let terminalHistory = [];
let terminalHistoryIndex = -1;

// 初始化
document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  initCharts();
  initEventListeners();
  initAuthSession();
  loadAllData();
  startPolling();
});

// 1. 1Panel 导航菜单切换与面包屑联动 (Phase 1)
const TAB_NAME_MAP = {
  dashboard: "综合态势大盘",
  workflow: "多智能体推演工作台",
  approvals: "人机协同审批中心",
  chaos: "混沌工程靶场",
  copilot: "AI SRE Copilot 终端",
  runbooks: "SOP 预案知识库",
  terminal: "受控交互终端",
  "security-analytics": "安全画像与大盘",
  services: "微服务与拓扑",
  logs: "全景日志中心",
  hosts: "Linux 主机接入",
};

function initTabs() {
  const navBtns = document.querySelectorAll(".tab-btn, .menu-item");
  navBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      if (target) switchTab(target);
    });
  });
  initSidebarState();
}

function switchTab(tabId) {
  currentTab = tabId;
  document.querySelectorAll(".tab-btn, .menu-item").forEach(b => {
    b.classList.toggle("active", b.dataset.tab === tabId);
  });
  document.querySelectorAll(".tab-content").forEach(c => {
    c.classList.toggle("active", c.id === `tab-${tabId}`);
  });

  // 更新 1Panel 顶部面包屑导航
  const breadcrumbEl = document.getElementById("breadcrumb-current-tab");
  if (breadcrumbEl && TAB_NAME_MAP[tabId]) {
    breadcrumbEl.innerText = TAB_NAME_MAP[tabId];
  }

  if (tabId === "dashboard") {
    loadStatus();
    loadAlerts();
    loadMetrics();
  } else if (tabId === "workflow") {
    syncWorkflowHostOptions();
  } else if (tabId === "approvals") {
    loadApprovals();
  } else if (tabId === "chaos") {
    loadChaosScenarios();
  } else if (tabId === "copilot") {
    scrollChatToBottom();
  } else if (tabId === "terminal") {
    syncTerminalHostOptions();
    focusTerminalInput();
  } else if (tabId === "hosts") {
    loadLinuxHosts(false);
  } else if (tabId === "security-analytics") {
    loadSecurityAnalytics();
  } else if (tabId === "services") {
    loadServicesGovernance();
  } else if (tabId === "logs") {
    loadUnifiedLogs();
  }
}

function _syncSidebarToggleUI(isCollapsed) {
  const toggleBtn = document.getElementById("header-sidebar-toggle");
  if (toggleBtn) {
    toggleBtn.classList.toggle("is-collapsed", isCollapsed);
    toggleBtn.title = isCollapsed ? "展开侧边栏" : "收起侧边栏";
  }
}

function toggleSidebarCollapse() {
  const sidebar = document.getElementById("panel-sidebar");
  if (!sidebar) return;
  sidebar.classList.toggle("collapsed");
  const isCollapsed = sidebar.classList.contains("collapsed");
  _syncSidebarToggleUI(isCollapsed);
  try {
    localStorage.setItem("1panel_sidebar_collapsed", isCollapsed ? "1" : "0");
  } catch (e) {}
  setTimeout(() => window.dispatchEvent(new Event("resize")), 260);
}

function initSidebarState() {
  try {
    const collapsed = localStorage.getItem("1panel_sidebar_collapsed") === "1";
    const sidebar = document.getElementById("panel-sidebar");
    if (sidebar && collapsed) sidebar.classList.add("collapsed");
    _syncSidebarToggleUI(collapsed);
  } catch (e) {}
}

// 2. 轮询与数据加载
function startPolling() {
  if (statusPollTimer) clearInterval(statusPollTimer);
  statusPollTimer = setInterval(() => {
    loadStatus();
    loadMetrics();
    loadAlerts();
    loadApprovals();
    if (currentTab === "services") {
      loadServicesGovernance();
    }
  }, 4000);
}

async function loadAllData() {
  await Promise.all([
    loadStatus(),
    loadMetrics(),
    loadAlerts(),
    loadApprovals(),
    loadChaosScenarios(),
    loadRunbooks(),
    loadCopilotHistory(),
    loadSecurityAnalytics(),
    loadLinuxHosts(false),
  ]);
}

// 3. API 请求封装 (支持 JWT 自动注入)
async function fetchAPI(endpoint, options = {}) {
  try {
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    if (jwtAccessToken) {
      headers["Authorization"] = `Bearer ${jwtAccessToken}`;
    }
    const res = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { success: false, error: data.error || `HTTP ${res.status}` };
    }
    return data;
  } catch (e) {
    console.error(`API Error on ${endpoint}:`, e);
    return { success: false, error: e.message || "网络请求异常" };
  }
}

// 4. 加载系统状态
async function loadStatus() {
  const data = await fetchAPI("/api/status");
  if (!data) return;

  // Linux 主机状态指示灯
  const lhDot = document.getElementById("linux-host-dot");
  const lhText = document.getElementById("linux-host-text");
  if (lhDot && lhText) {
    const lh = data.linux_host;
    if (lh && lh.active_host_id) {
      lhDot.className = lh.connected ? "status-dot active" : "status-dot";
      lhText.innerText = lh.connected ? `Linux 在线: ${lh.name || lh.hostname} (${lh.ip})` : `Linux ${lh.status}: ${lh.ip}`;
    } else {
      lhDot.className = "status-dot";
      lhText.innerText = "沙箱演示模式";
    }
  }

  // Go Daemon 指示灯
  const goDot = document.getElementById("go-daemon-dot");
  const goText = document.getElementById("go-daemon-text");
  if (data.go_daemon && data.go_daemon.connected) {
    goDot.className = "status-dot active";
    goText.innerText = "Go 沙箱在线 (:50051)";
  } else {
    goDot.className = "status-dot";
    goText.innerText = "Go 守护待命";
  }

  // LLM 指示灯
  const llmDot = document.getElementById("llm-dot");
  const llmText = document.getElementById("llm-text");
  if (data.llm && data.llm.configured) {
    llmDot.className = "status-dot active";
    llmText.innerText = `DeepSeek [${data.llm.model}]`;
  } else {
    llmDot.className = "status-dot";
    llmText.innerText = "大模型离线 (内置规则引擎)";
  }

  // 顶部关键指标
  if (data.stats) {
    document.getElementById("stat-today-healed").innerText = data.stats.today_healed || "24";
    document.getElementById("stat-success-rate").innerText = `${data.stats.success_rate || 99.4}%`;
    document.getElementById("stat-avg-recovery").innerText = `${data.stats.avg_recovery_seconds || 1.85}s`;
    document.getElementById("stat-security-blocks").innerText = data.stats.security_blocks_count || "47";
    
    // 审批徽标更新
    const badge = document.getElementById("approval-badge");
    if (badge) {
      badge.innerText = data.stats.pending_approvals || "0";
      badge.style.display = data.stats.pending_approvals > 0 ? "inline-block" : "none";
    }
  }
}

// 4.1 初始化 Chart.js 动态时序走势图
function initCharts() {
  const ctx1 = document.getElementById("qpsLatencyChart");
  const ctx2 = document.getElementById("errorLoadChart");
  if (!ctx1 || !ctx2 || typeof Chart === "undefined") return;

  const chartTheme = {
    color: '#646a73',
    gridColor: '#ebeef5',
  };

  qpsLatencyChart = new Chart(ctx1, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: '集群 QPS (req/s) [左轴]',
          data: [],
          borderColor: '#005eeb',
          backgroundColor: 'rgba(0, 94, 235, 0.10)',
          fill: true,
          tension: 0.35,
          yAxisID: 'yQps',
          borderWidth: 2,
          pointRadius: 0,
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
          pointRadius: 0,
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 300 },
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { labels: { color: chartTheme.color, boxWidth: 12, font: { size: 11 } } }
      },
      scales: {
        x: {
          ticks: { color: chartTheme.color, font: { size: 10 }, maxTicksLimit: 8 },
          grid: { color: chartTheme.gridColor }
        },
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
          grid: { color: chartTheme.gridColor },
          suggestedMin: 1800,
          suggestedMax: 5000,
        },
        yLat: {
          type: 'linear',
          position: 'right',
          title: {
            display: true,
            text: 'P99 (ms)',
            color: '#b88230',
            font: { size: 10, weight: 'bold' }
          },
          ticks: {
            color: '#b88230',
            font: { size: 10 },
            callback: (val) => `${val}ms`
          },
          grid: { drawOnChartArea: false },
          suggestedMin: 0,
          suggestedMax: 1600,
        }
      }
    }
  });

  errorLoadChart = new Chart(ctx2, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: '5xx 错误率 (%) [左轴]',
          data: [],
          borderColor: '#f56c6c',
          backgroundColor: 'rgba(245, 108, 108, 0.10)',
          fill: true,
          tension: 0.35,
          yAxisID: 'yErr',
          borderWidth: 2,
          pointRadius: 0,
        },
        {
          label: '内存水位 (%) [右轴]',
          data: [],
          borderColor: '#67c23a',
          backgroundColor: 'transparent',
          tension: 0.35,
          yAxisID: 'yLoad',
          borderWidth: 2,
          pointRadius: 0,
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
          pointRadius: 0,
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 300 },
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { labels: { color: chartTheme.color, boxWidth: 12, font: { size: 11 } } }
      },
      scales: {
        x: {
          ticks: { color: chartTheme.color, font: { size: 10 }, maxTicksLimit: 8 },
          grid: { color: chartTheme.gridColor }
        },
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
            callback: (val) => `${val}%`
          },
          grid: { color: chartTheme.gridColor },
          suggestedMin: 0,
          suggestedMax: 40,
        },
        yLoad: {
          type: 'linear',
          position: 'right',
          title: {
            display: true,
            text: '内存 / CPU 水位 (%)',
            color: '#529b2e',
            font: { size: 10, weight: 'bold' }
          },
          ticks: {
            color: '#529b2e',
            font: { size: 10 },
            callback: (val) => `${val}%`
          },
          grid: { drawOnChartArea: false },
          suggestedMin: 0,
          suggestedMax: 100,
        }
      }
    }
  });
}

function updateCharts(history) {
  if (!history || !Array.isArray(history) || history.length === 0) return;
  if (!qpsLatencyChart || !errorLoadChart) {
    initCharts();
    if (!qpsLatencyChart || !errorLoadChart) return;
  }

  const labels = history.map(h => h.time);
  const qpsData = history.map(h => h.qps);
  const latData = history.map(h => h.latency);
  const errData = history.map(h => h.error_rate);
  const memData = history.map(h => h.mem);
  const cpuData = history.map(h => h.cpu);

  qpsLatencyChart.data.labels = labels;
  qpsLatencyChart.data.datasets[0].data = qpsData;
  qpsLatencyChart.data.datasets[1].data = latData;
  qpsLatencyChart.update('none');

  errorLoadChart.data.labels = labels;
  errorLoadChart.data.datasets[0].data = errData;
  errorLoadChart.data.datasets[1].data = memData;
  errorLoadChart.data.datasets[2].data = cpuData;
  errorLoadChart.update('none');

  // 实时更新图表卡片顶部的数值徽标，无需悬停即可一目了然
  const latest = history[history.length - 1];
  if (latest) {
    const qpsBadge = document.getElementById("badge-live-qps");
    const latBadge = document.getElementById("badge-live-lat");
    const errBadge = document.getElementById("badge-live-err");
    const memBadge = document.getElementById("badge-live-mem");
    const cpuBadge = document.getElementById("badge-live-cpu");

    if (qpsBadge && latest.qps !== undefined) {
      qpsBadge.innerText = `QPS: ${Math.round(latest.qps)} req/s`;
    }
    if (latBadge && latest.latency !== undefined) {
      latBadge.innerText = `P99: ${Math.round(latest.latency)}ms`;
    }
    if (errBadge && latest.error_rate !== undefined) {
      const errPct = (latest.error_rate * 100).toFixed(1);
      errBadge.innerText = `5xx: ${errPct}%`;
    }
    if (memBadge && latest.mem !== undefined) {
      memBadge.innerText = `MEM: ${Math.round(latest.mem)}%`;
    }
    if (cpuBadge && latest.cpu !== undefined) {
      cpuBadge.innerText = `CPU: ${Math.round(latest.cpu)}%`;
    }
  }
}

// 5. 加载微服务指标
async function loadMetrics() {
  const data = await fetchAPI("/api/metrics");
  if (!data) return;
  window.currentApprovalsTickets = data.tickets || [];

  if (data.history && data.history.length > 0) {
    updateCharts(data.history);
    const latest = data.history[data.history.length - 1];
    if (latest) {
      const cpuValEl = document.getElementById("header-cpu-val");
      const cpuBarEl = document.getElementById("header-cpu-bar");
      if (cpuValEl && latest.cpu !== undefined) cpuValEl.innerText = `${Math.round(latest.cpu)}%`;
      if (cpuBarEl && latest.cpu !== undefined) cpuBarEl.style.width = `${Math.min(100, Math.round(latest.cpu))}%`;

      const memValEl = document.getElementById("header-mem-val");
      const memBarEl = document.getElementById("header-mem-bar");
      if (memValEl && latest.mem !== undefined) memValEl.innerText = `${Math.round(latest.mem)}%`;
      if (memBarEl && latest.mem !== undefined) memBarEl.style.width = `${Math.min(100, Math.round(latest.mem))}%`;
    }
  }

  if (!data.services) return;

  const container = document.getElementById("service-grid-container");
  if (!container) return;

  container.innerHTML = data.services.map(s => {
    const statusTag = s.status === 'healthy' 
      ? '<span class="el-tag el-tag--success el-tag--small">HEALTHY</span>'
      : s.status === 'warning'
      ? '<span class="el-tag el-tag--warning el-tag--small">WARNING</span>'
      : '<span class="el-tag el-tag--danger el-tag--small">CRITICAL</span>';

    return `
      <div class="service-card el-card ${s.status}">
        <div class="service-head">
          <div>
            <div class="service-name">${escapeHtml(s.name)}</div>
            <div class="service-tier">${escapeHtml(s.tier)} • ${escapeHtml(s.replicas)}</div>
          </div>
          ${statusTag}
        </div>
        <div class="service-metrics">
          <div class="metric-item">
            <span class="metric-label">QPS</span>
            <span class="metric-val">${s.qps}</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">P99 延迟</span>
            <span class="metric-val">${s.latency_p99}ms</span>
          </div>
          <div class="metric-item">
            <span class="metric-label">错误率</span>
            <span class="metric-val">${(s.error_rate * 100).toFixed(1)}%</span>
          </div>
        </div>
      </div>
    `;
  }).join("");
}

// 6. 加载告警列表 (1Panel / Element Plus 规范)
async function loadAlerts() {
  const data = await fetchAPI("/api/alerts");
  if (!data || !data.alerts) return;

  const tbody = document.getElementById("alert-table-body");
  if (!tbody) return;

  tbody.innerHTML = data.alerts.map(a => `
    <tr>
      <td><span class="code-badge">${escapeHtml(a.id)}</span></td>
      <td><strong>${escapeHtml(a.service_name)}</strong></td>
      <td>${escapeHtml(a.alert_name)}</td>
      <td>${formatSeverity(a.severity)}</td>
      <td>${formatStatus(a.status)}</td>
      <td style="color: var(--text-muted); font-size: 11px;">${escapeHtml(a.timestamp)}</td>
      <td>
        <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
          ${a.status === "PENDING" ? `
            <button class="el-button el-button--primary el-button--small" onclick="triggerDiagnosis('${escapeJs(a.id)}')">
              <span>智能自愈</span>
            </button>
          ` : a.status === "REQUIRES_APPROVAL" ? `
            <button class="el-button el-button--danger el-button--small" onclick="goToApproval('${escapeJs(a.id)}')">
              <span>前往审批</span>
            </button>
            <button class="el-button el-button--success el-button--small" onclick="quickApproveAlert('${escapeJs(a.id)}', '${escapeJs(a.service_name)}')">
              <span>一键放行</span>
            </button>
          ` : `
            <span class="el-tag el-tag--success el-tag--small">已闭环</span>
          `}
          <button class="el-button el-button--default el-button--small" onclick="linkAlertToCopilot('${escapeJs(a.service_name)}', '${escapeJs(a.id)}')" title="唤起 AI SRE Copilot 终端开展排查">
            <span>AI 诊断</span>
          </button>
        </div>
      </td>
    </tr>
  `).join("");

  // 渲染诊断工作台的选择下拉框
  const select = document.getElementById("workflow-incident-select");
  if (select) {
    const curVal = select.value;
    select.innerHTML = data.alerts.map(a => `
      <option value="${a.id}" ${a.id === curVal ? "selected" : ""}>[${a.severity}] ${a.service_name} - ${a.alert_name}</option>
    `).join("");
  }
}

function linkAlertToCopilot(service, alertId) {
  switchTab("copilot");
  const input = document.getElementById("copilot-input");
  if (input) {
    input.value = `全面诊断微服务 @${service} (关联告警 ${alertId}) 的指标、日志与告警根因`;
    input.focus();
  }
}

function formatStatus(status) {
  if (status === "PENDING") return `<span class="el-tag el-tag--warning el-tag--small">待处置</span>`;
  if (status === "HEALED") return `<span class="el-tag el-tag--success el-tag--small">已自愈</span>`;
  if (status === "FILTERED_FALSE_ALARM") return `<span class="el-tag el-tag--info el-tag--small">误报抑制</span>`;
  if (status === "REQUIRES_APPROVAL") return `<span class="el-tag el-tag--danger el-tag--small">等待审批</span>`;
  return `<span class="el-tag el-tag--info el-tag--small">${escapeHtml(status)}</span>`;
}

function formatSeverity(severity) {
  if (severity === "P0") return `<span class="el-tag el-tag--danger el-tag--dark el-tag--small">P0</span>`;
  if (severity === "P1") return `<span class="el-tag el-tag--danger el-tag--small">P1</span>`;
  if (severity === "P2") return `<span class="el-tag el-tag--warning el-tag--small">P2</span>`;
  if (severity === "P3") return `<span class="el-tag el-tag--info el-tag--small">P3</span>`;
  return `<span class="el-tag el-tag--small">${escapeHtml(severity)}</span>`;
}

// 7. 多智能体工作台：触发自愈推演
async function triggerDiagnosis(alertId) {
  switchTab("workflow");
  const modeEl = document.getElementById("workflow-mode-select");
  if (modeEl) {
    modeEl.value = "alert";
    onWorkflowModeChange();
  }
  if (alertId) {
    const sel = document.getElementById("workflow-incident-select");
    if (sel) sel.value = alertId;
  }
  startPipelineRun();
}

function goToApproval(incidentId) {
  switchTab("approvals");
  setTimeout(() => {
    const cards = document.querySelectorAll("#approval-tickets-container .service-card");
    let found = false;
    cards.forEach(c => {
      const text = c.innerText.toLowerCase();
      if (incidentId && text.includes(incidentId.toLowerCase())) {
        c.scrollIntoView({ behavior: "smooth", block: "center" });
        c.style.transition = "all 0.3s ease";
        c.style.boxShadow = "0 0 25px rgba(239, 68, 68, 0.7)";
        c.style.borderColor = "var(--color-danger)";
        setTimeout(() => {
          c.style.boxShadow = "";
          c.style.borderColor = "";
        }, 3000);
        found = true;
      }
    });
    if (!found && cards.length > 0) {
      cards[0].scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }, 120);
}

async function quickApproveAlert(alertId, serviceName) {
  const data = await fetchAPI("/api/approvals");
  let targetTicketId = null;
  if (data && data.tickets) {
    const matched = data.tickets.find(t => 
      (t.status || "").toLowerCase() === "pending" && 
      (t.incident_id === alertId || t.service_name === serviceName)
    );
    if (matched) targetTicketId = matched.ticket_id;
  }

  if (targetTicketId) {
    await submitApproval(targetTicketId, "APPROVE");
  } else {
    await submitApproval(`TICKET-${alertId.toUpperCase()}`, "APPROVE");
  }
}

function getNodeElement(nodeKey) {
  const map = {
    "sanitizer": "node-sanitizer",
    "triage": "node-triage",
    "evidence_collection": "node-workers",
    "workers": "node-workers",
    "supervisor": "node-supervisor",
    "planner": "node-planner",
    "guardrail_and_sandbox": "node-guardrail",
    "guardrail": "node-guardrail",
    "verifier": "node-verifier",
  };
  const id = map[nodeKey] || `node-${nodeKey}`;
  return document.getElementById(id);
}

function resetPipelineNodes() {
  document.querySelectorAll(".pipeline-node").forEach(n => {
    n.className = "pipeline-node";
  });
}

let workflowStepDataMap = {};
let lastPostmortemMarkdown = "";

function startPipelineRun() {
  const modeEl = document.getElementById("workflow-mode-select");
  const mode = modeEl ? modeEl.value : "alert";
  const hostSel = document.getElementById("workflow-host-select");
  const hostId = hostSel ? hostSel.value : "";
  const unitEl = document.getElementById("workflow-unit-input");
  const unit = unitEl ? unitEl.value.trim() : "";
  const sel = document.getElementById("workflow-incident-select");
  const alertId = sel ? sel.value : "";
  const policyEl = document.getElementById("workflow-exec-policy");
  const execPolicy = policyEl ? policyEl.value : "dry_run";
  const terminal = document.getElementById("terminal-output");
  const btn = document.getElementById("btn-run-pipeline");
  const exportBtn = document.getElementById("btn-export-postmortem");
  const inspector = document.getElementById("workflow-step-inspector");

  if (currentEventSource) {
    currentEventSource.close();
    currentEventSource = null;
  }
  workflowStepDataMap = {};
  lastPostmortemMarkdown = "";
  if (exportBtn) exportBtn.disabled = true;
  if (inspector) inspector.style.display = "none";
  if (btn) btn.disabled = true;
  resetPipelineNodes();

  const targetDesc = mode === "linux_host" ? `Linux 主机 (${hostId || "默认活跃主机"})` : (alertId || "最新待处置告警");
  terminal.innerHTML = `<div class="log-entry highlight">[*] 正在向诊断引擎注册 SSE 会话 (目标: ${escapeHtml(targetDesc)} | 策略: ${escapeHtml(execPolicy)})...</div>`;

  const qs = new URLSearchParams({ mode, exec_policy: execPolicy });
  if (mode === "linux_host") {
    if (hostId) qs.set("host_id", hostId);
    if (unit) qs.set("unit", unit);
  } else if (alertId) {
    qs.set("alert_id", alertId);
  }
  const es = new EventSource(`${API_BASE}/api/workflow/diagnose/stream?${qs.toString()}`);
  currentEventSource = es;

  es.addEventListener("pipeline_start", (e) => {
    const data = JSON.parse(e.data);
    terminal.innerHTML += `
      <div class="log-entry">
        [+] <strong>流水线已拉起:</strong> 事件号 <span class="code-badge">${data.incident_id}</span> | 服务: <strong>${data.service_name}</strong> | 告警: ${data.alert_name} (<span class="severity-pill ${data.severity}">${data.severity}</span>)
      </div>
    `;
    terminal.scrollTop = terminal.scrollHeight;
  });

  es.addEventListener("step_start", (e) => {
    const data = JSON.parse(e.data);
    const nodeEl = getNodeElement(data.node);
    if (nodeEl) {
      nodeEl.className = "pipeline-node running";
    }
    terminal.innerHTML += `
      <div class="log-entry" style="color: #93c5fd;">
        [>] <strong>步骤 ${data.step}:</strong> 正在调度 <span class="code-badge">${data.name}</span>...
      </div>
    `;
    terminal.scrollTop = terminal.scrollHeight;
  });

  es.addEventListener("step_data", (e) => {
    const data = JSON.parse(e.data);
    workflowStepDataMap[data.node] = data;
    if (data.node === "evidence_collection") workflowStepDataMap["workers"] = data;
    let detailsHtml = "";

    if (data.masked_sample) {
      detailsHtml += `<div class="log-entry" style="color: var(--text-muted); font-size: 11px;">[会话级脱敏样本]: <code class="code-badge">${escapeHtml(data.masked_sample)}</code></div>`;
    }
    if (data.explanation) {
      detailsHtml += `<div class="log-entry" style="color: #fef08a; font-size: 11px;">[诊断结论]: ${escapeHtml(data.explanation)}</div>`;
    }
    if (data.command) {
      detailsHtml += `
        <div class="log-entry command">[正向自愈指令]: ${escapeHtml(data.command)}</div>
        <div class="log-entry command">[配对回滚指令]: ${escapeHtml(data.rollback_command || '无')}</div>
      `;
    }

    terminal.innerHTML += `
      <div class="log-entry success">
        <strong>[DONE] ${data.name}</strong> - ${data.summary}
      </div>
      ${detailsHtml}
    `;
    terminal.scrollTop = terminal.scrollHeight;
  });

  es.addEventListener("step_done", (e) => {
    const data = JSON.parse(e.data);
    const nodeEl = getNodeElement(data.node);
    if (nodeEl) {
      nodeEl.className = "pipeline-node completed";
    }
  });

  es.addEventListener("pipeline_finished", (e) => {
    const data = JSON.parse(e.data);
    lastPostmortemMarkdown = data.postmortem_markdown || "";
    const exportBtn = document.getElementById("btn-export-postmortem");
    if (exportBtn && lastPostmortemMarkdown) exportBtn.disabled = false;
    const isApproval = data.status === "REQUIRES_APPROVAL";
    terminal.innerHTML += `
      <div class="log-entry highlight" style="background: ${isApproval ? 'rgba(239, 68, 68, 0.15)' : 'rgba(16, 185, 129, 0.15)'}; border-left-color: ${isApproval ? '#ef4444' : '#10b981'};">
        <strong>${isApproval ? '[推演完成 - 等待审批]' : '[全链路自愈闭环完成]'}</strong> 故障流水号: ${data.incident_id} | 根因: ${escapeHtml(data.root_cause)} | 状态: <span class="status-badge ${isApproval ? 'critical' : 'healthy'}">${data.status}</span>
        ${isApproval ? '<div style="margin-top: 6px; font-size: 11px; color: #fca5a5;">提示: 本次自愈方案包含高危变更指令，已自动生成审批工单，请前往「人机协同审批中心」审核放行！</div>' : ''}
      </div>
    `;
    terminal.scrollTop = terminal.scrollHeight;

    es.close();
    currentEventSource = null;
    if (btn) btn.disabled = false;

    // 刷新告警与时序指标波形及审批单
    loadAlerts();
    loadMetrics();
    loadApprovals();
    loadStatus();
  });

  es.addEventListener("error", (e) => {
    let msg = "SSE 流式推演连接中断或发生异常";
    try {
      if (e.data) {
        const d = JSON.parse(e.data);
        msg = d.message || msg;
      }
    } catch (_) {}
    terminal.innerHTML += `<div class="log-entry" style="color: var(--color-danger);">[-] 推演告警: ${msg}</div>`;
    terminal.scrollTop = terminal.scrollHeight;

    es.close();
    currentEventSource = null;
    if (btn) btn.disabled = false;
  });
}

// 8. 人机协同审批中心 (1Panel / Element Plus 规范)
async function loadApprovals() {
  const data = await fetchAPI("/api/approvals");
  if (!data) return;
  window.currentApprovalsTickets = data.tickets || [];

  const container = document.getElementById("approval-tickets-container");
  if (!container) return;

  if (!data.tickets || data.tickets.length === 0) {
    container.innerHTML = `
      <div class="el-card" style="text-align: center; padding: 48px; color: var(--text-muted);">
        <h3 style="color: #cbd5e1; font-size: 15px; font-weight: 600;">当前暂无挂起的高危审批工单</h3>
        <p style="margin-top: 8px; font-size: 13px;">低风险自愈动作已由系统全自主完成闭环，无需人工干预。</p>
      </div>
    `;
    return;
  }

  container.innerHTML = data.tickets.map(t => {
    const st = (t.status || "").toLowerCase();
    const isPending = st === "pending" || st === "pending_review_1" || st === "pending_review_2";
    const isApproved = st === "approved" || st === "modified";
    const isCompleted = st === "completed";
    const isRejected = st === "rejected";
    const isBreakGlass = st === "break_glass_approved";

    let statusDisplay = `<span class="el-tag el-tag--warning el-tag--small">待审批</span>`;
    if (st === "pending_review_2") {
      statusDisplay = `<span class="el-tag el-tag--warning el-tag--small">一审已签 · 等待二审复核</span>`;
    } else if (isApproved) {
      statusDisplay = `<span class="el-tag el-tag--success el-tag--small">已核准放行 (执行人: ${escapeHtml(t.decision?.operator || t.reviewer_id || 'SRE')})</span>`;
    } else if (isBreakGlass) {
      statusDisplay = `<span class="el-tag el-tag--danger el-tag--dark el-tag--small">已紧急破窗放行 (操作员: ${escapeHtml(t.break_glass_info?.operator || 'admin')})</span>`;
    } else if (isCompleted) {
      statusDisplay = `<span class="el-tag el-tag--primary el-tag--small">已逆向回滚闭环</span>`;
    } else if (isRejected) {
      statusDisplay = `<span class="el-tag el-tag--danger el-tag--small">已阻断驳回</span>`;
    }

    // 爆炸半径标签
    let blastBadgeHtml = "";
    if (t.blast_radius) {
      const br = t.blast_radius;
      const lvl = (br.level || "low").toLowerCase();
      const lvlText = br.level || "LOW";
      blastBadgeHtml = `<span class="blast-badge blast-level-${lvl}" title="影响组件: ${(br.affected_components || []).join(', ') || '当前容器'}">爆炸半径: ${lvlText} (${br.score}分)</span>`;
    }

    // 双人会签进度横条
    let twoPersonHtml = "";
    const reqTwoPerson = t.blast_radius?.requires_two_person || (t.signatures && t.signatures.length > 0);
    const sigs = t.signatures || [];
    const stage1Sig = sigs.find(s => s.stage === 1) || (sigs.length > 0 ? sigs[0] : null);
    const stage2Sig = sigs.find(s => s.stage === 2) || (sigs.length > 1 ? sigs[1] : null);

    if (reqTwoPerson) {
      const step1Class = stage1Sig ? "step-done" : (isPending ? "step-active" : "step-pending");
      const step2Class = stage2Sig ? "step-done" : (stage1Sig && isPending ? "step-active" : "step-pending");

      twoPersonHtml = `
        <div class="two-person-step-bar">
          <div class="step-node ${step1Class}">
            <div class="step-circle">${stage1Sig ? "OK" : "1"}</div>
            <div class="step-label">阶段一: 初审签字 ${stage1Sig ? `(${escapeHtml(stage1Sig.operator)})` : ''}</div>
          </div>
          <div class="step-arrow">&rarr;</div>
          <div class="step-node ${step2Class}">
            <div class="step-circle">${stage2Sig ? "OK" : "2"}</div>
            <div class="step-label">阶段二: 复核会签 ${stage2Sig ? `(${escapeHtml(stage2Sig.operator)})` : ''}</div>
          </div>
        </div>
      `;
    }

    const exec = t.execution;
    const stdout = exec?.stdout || t.stdout;
    const execBox = stdout ? `
      <div class="terminal-box">
        <div class="terminal-header">
          <span>[沙箱受控容器执行回显] (引擎: ${escapeHtml(exec?.sandbox_env || 'opspilot-isolated-sandbox')})</span>
          <span>耗时: ${exec?.duration_ms || 180}ms | 退出码: <span style="color: ${(exec?.exit_code ?? 0) === 0 ? 'var(--color-success)' : 'var(--color-danger)'}; font-weight: 700;">${exec?.exit_code ?? 0}</span></span>
        </div>
        <pre class="terminal-stdout">${escapeHtml(stdout)}</pre>
      </div>
    ` : "";

    const rbExec = t.rollback_execution;
    const rbBox = rbExec ? `
      <div class="terminal-box" style="border-color: rgba(99, 102, 241, 0.4);">
        <div class="terminal-header">
          <span style="color: #a5b4fc;">[逆向回滚容器执行回显]</span>
          <span>耗时: ${rbExec.duration_ms || 160}ms | 退出码: <span style="color: var(--color-success); font-weight: 700;">${rbExec.exit_code ?? 0}</span></span>
        </div>
        <pre class="terminal-stdout" style="color: #93c5fd;">${escapeHtml(rbExec.stdout)}</pre>
      </div>
    ` : "";

    const riskTag = (t.risk_level === 'CRITICAL' || t.severity === 'P0')
      ? `<span class="el-tag el-tag--danger el-tag--dark el-tag--small">风险: ${escapeHtml(t.risk_level || 'CRITICAL')}</span>`
      : `<span class="el-tag el-tag--danger el-tag--small">风险: ${escapeHtml(t.risk_level || '高')}</span>`;

    // 审批动作按钮构建
    let actionButtonsHtml = "";
    if (isPending) {
      if (reqTwoPerson) {
        if (!stage1Sig) {
          actionButtonsHtml += `
            <button class="el-button el-button--primary el-button--small" onclick="openTwoPersonSignModal('${escapeJs(t.ticket_id)}', 1, '${escapeJs(t.service_name)}', '${escapeJs(t.proposed_command)}')">
              <span>一审签名放行</span>
            </button>
          `;
        } else if (stage1Sig && !stage2Sig) {
          actionButtonsHtml += `
            <button class="el-button el-button--warning el-button--small" onclick="openTwoPersonSignModal('${escapeJs(t.ticket_id)}', 2, '${escapeJs(t.service_name)}', '${escapeJs(t.proposed_command)}')">
              <span>二审复核会签</span>
            </button>
          `;
        }
      } else {
        actionButtonsHtml += `
          <button class="el-button el-button--success el-button--small" onclick="submitApproval('${escapeJs(t.ticket_id)}', 'APPROVE')">
            <span>一键核准放行</span>
          </button>
        `;
      }

      actionButtonsHtml += `
        <button class="el-button el-button--break-glass el-button--small" onclick="openBreakGlassModal('${escapeJs(t.ticket_id)}')">
          <span>破窗执行</span>
        </button>
        <button class="el-button el-button--danger el-button--small" onclick="submitApproval('${escapeJs(t.ticket_id)}', 'REJECT')">
          <span>阻断驳回</span>
        </button>
        <button class="el-button el-button--default el-button--small" onclick="openModifyModal('${escapeJs(t.ticket_id)}', '${escapeJs(t.proposed_command)}', '${escapeJs(t.service_name)}')">
          <span>修改指令 (二次 AST 安检)</span>
        </button>
      `;
    } else {
      actionButtonsHtml += statusDisplay;
      if ((isApproved || isBreakGlass) && t.rollback_command && !rbExec) {
        actionButtonsHtml += `
          <button class="el-button el-button--primary el-button--small" onclick="submitApproval('${escapeJs(t.ticket_id)}', 'ROLLBACK')">
            <span>执行逆向回滚演练</span>
          </button>
        `;
      }
    }

    return `
      <div class="service-card el-card" style="margin-bottom: 16px; border-left: 3px solid ${isPending ? '#e6a23c' : isApproved ? '#67c23a' : isBreakGlass ? '#f56c6c' : 'var(--panel-primary)'}">
        <div class="service-head">
          <div>
            <div class="service-name">工单 #${escapeHtml(t.ticket_id)} • 针对服务: <span class="code-badge">${escapeHtml(t.service_name)}</span></div>
            <div class="service-tier">触发事件: ${escapeHtml(t.alert_name)} | 关联故障号: <span class="code-badge" style="color: #005eeb;">${escapeHtml(t.incident_id || '-')}</span> | 提交时间: ${escapeHtml(t.alert_trigger_time || t.created_at)}</div>
          </div>
          <div style="display: flex; gap: 6px; align-items: center;">
            ${blastBadgeHtml}
            ${riskTag}
          </div>
        </div>

        ${twoPersonHtml}

        <div style="background: #fafafa; border: 1px solid var(--panel-border); padding: 12px; border-radius: 4px; font-size: 13px; margin: 10px 0;">
          <div style="margin-bottom: 6px;"><strong>[拟执行高危指令]:</strong> <code class="code-badge" style="color: #b88230; word-break: break-all;">${escapeHtml(t.proposed_command)}</code></div>
          <div><strong>[配对逆向回滚原语]:</strong> <code class="code-badge" style="color: #529b2e; word-break: break-all;">${escapeHtml(t.rollback_command || '无')}</code></div>
          <div style="margin-top: 6px; color: var(--text-sub); font-size: 12px;"><strong>[诊断因果推导]:</strong> ${escapeHtml(t.root_cause_summary || t.rationale || '大模型结合 SOP 预案规划')}</div>
        </div>

        ${execBox}
        ${rbBox}

        <div style="display: flex; gap: 8px; justify-content: flex-end; align-items: center; margin-top: 12px; flex-wrap: wrap;">
          ${actionButtonsHtml}
        </div>
      </div>
    `;
  }).join("");
}

async function submitApproval(ticketId, action, modifiedCmd = null, customReason = null) {
  let defaultReason = "SRE 运维团队手动核准放行";
  if (action === "REJECT") defaultReason = "SRE 运维团队人工阻断高危操作";
  else if (action === "ROLLBACK") defaultReason = "SRE 生产逆向回滚演练";
  else if (action === "MODIFY_COMMAND") defaultReason = "SRE 团队手动调整执行参数并放行";

  const reason = customReason || defaultReason;

  const res = await fetchAPI("/api/approvals/decision", {
    method: "POST",
    body: JSON.stringify({
      ticket_id: ticketId,
      action: action,
      reason: reason,
      modified_command: modifiedCmd,
    }),
  });

  if (res && res.success) {
    showToast(res.message, "success");
    await loadApprovals();
    await loadStatus();
    await loadAlerts();
    await loadMetrics();
  } else {
    showToast(`审批处理失败: ${res?.error || '未知错误'}`, "danger");
  }
}

// 模态框与 AST 实时安全审查
let currentModifyingTicketId = null;
let astDebounceTimer = null;

function openModifyModal(ticketId, origCmd, serviceName) {
  currentModifyingTicketId = ticketId;
  const modal = document.getElementById("modal-modify-command");
  const ticketSpan = document.getElementById("modal-modify-ticket-id");
  const serviceSpan = document.getElementById("modal-modify-service");
  const cmdInput = document.getElementById("modal-modify-command-input");

  if (ticketSpan) ticketSpan.innerText = ticketId;
  if (serviceSpan) serviceSpan.innerText = serviceName || "kubernetes-pod";
  if (cmdInput) {
    cmdInput.value = origCmd;
    onModifyCommandInput(origCmd);
  }

  if (modal) modal.style.display = "flex";
}

function closeModifyModal() {
  const modal = document.getElementById("modal-modify-command");
  if (modal) modal.style.display = "none";
  currentModifyingTicketId = null;
}

function onModifyCommandInput(cmd) {
  clearTimeout(astDebounceTimer);
  const badge = document.getElementById("modal-ast-badge");
  const msg = document.getElementById("modal-ast-msg");
  const banner = document.getElementById("modal-ast-feedback");
  const submitBtn = document.getElementById("btn-submit-modified-cmd");

  if (!cmd || !cmd.trim()) {
    if (banner) banner.className = "ast-feedback-banner";
    if (badge) {
      badge.className = "ast-badge idle";
      badge.innerText = "等待输入";
    }
    if (msg) msg.innerText = "请输入指令以触发后端 Shell AST 语法与破坏性规则实时安检...";
    if (submitBtn) submitBtn.disabled = true;
    return;
  }

  if (badge) {
    badge.className = "ast-badge idle";
    badge.innerText = "审查中...";
  }
  if (msg) msg.innerText = "正在调用 Go AST 安全内核进行深度词法分析与白名单比对...";

  astDebounceTimer = setTimeout(async () => {
    try {
      const res = await fetchAPI("/api/security/ast_validate", {
        method: "POST",
        body: JSON.stringify({ command: cmd })
      });
      if (!res) return;

      if (res.valid) {
        if (banner) banner.className = "ast-feedback-banner safe";
        if (badge) {
          badge.className = "ast-badge safe";
          badge.innerText = "AST 审查通过";
        }
        if (msg) msg.innerText = res.message || "指令安全白名单校验通过，允许受控沙箱执行";
        if (submitBtn) submitBtn.disabled = false;
      } else if (res.level === "BLOCKED_HIGH_RISK") {
        if (banner) banner.className = "ast-feedback-banner blocked";
        if (badge) {
          badge.className = "ast-badge blocked";
          badge.innerText = "高危拦截阻断";
        }
        if (msg) msg.innerText = res.message || "命中高危破坏性指令红线，严禁在沙箱中执行！";
        if (submitBtn) submitBtn.disabled = true;
      } else if (res.level === "SYNTAX_ERROR") {
        if (banner) banner.className = "ast-feedback-banner syntax-error";
        if (badge) {
          badge.className = "ast-badge syntax-error";
          badge.innerText = "语法错误";
        }
        if (msg) msg.innerText = res.message || "存在未闭合的单双引号或不合法的 Shell 语法结构";
        if (submitBtn) submitBtn.disabled = true;
      } else {
        if (banner) banner.className = "ast-feedback-banner blocked";
        if (badge) {
          badge.className = "ast-badge blocked";
          badge.innerText = "审查未通过";
        }
        if (msg) msg.innerText = res.message || "指令未通过安全性校验";
        if (submitBtn) submitBtn.disabled = true;
      }
    } catch (e) {
      console.error("AST validation failed:", e);
    }
  }, 300);
}

async function confirmSubmitModifiedCommand() {
  if (!currentModifyingTicketId) return;
  const cmdInput = document.getElementById("modal-modify-command-input");
  const reasonInput = document.getElementById("modal-modify-reason");
  const cmd = cmdInput ? cmdInput.value.trim() : "";
  const reason = reasonInput ? reasonInput.value.trim() : "SRE 团队手动调整执行参数并放行";

  if (!cmd) {
    showToast("指令内容不能为空", "warning");
    return;
  }

  await submitApproval(currentModifyingTicketId, "MODIFY_COMMAND", cmd, reason);
  closeModifyModal();
}

// 9. 混沌工程靶场与动态探针大盘 (Phase 4 真实注入与探针闭环)
let chaosScenariosCache = {};

async function loadChaosScenarios() {
  if (typeof loadLinuxChaosState === "function") loadLinuxChaosState();
  const data = await fetchAPI("/api/chaos/scenarios");
  if (!data || !data.scenarios) return;

  chaosScenariosCache = data.scenarios;
  const container = document.getElementById("chaos-scenarios-container");
  if (!container) return;

  let totalCount = 0;
  let faultCount = 0;
  let totalLatency = 0;

  const cardsHtml = Object.entries(data.scenarios).map(([id, sc]) => {
    totalCount++;
    const probe = sc.probe || {
      status: "HEALTHY",
      http_code: 200,
      latency_ms: 12,
      history: [200, 200, 200, 200, 200],
      last_probe_time: "--:--:--",
      message: "服务基线指标健康运行中 (200 OK)",
    };

    const isHealthy = probe.status === "HEALTHY" && probe.http_code === 200;
    if (!isHealthy) faultCount++;
    totalLatency += probe.latency_ms || 14;

    const cardClass = isHealthy ? "healthy" : "critical";
    const statusText = isHealthy ? `${probe.http_code} OK | 正常运行` : `${probe.http_code} CRITICAL | 异常中断`;
    const probeTagClass = isHealthy ? "el-tag--success" : "el-tag--danger";

    // 绘制历史探针波形时序 Pills
    const historyDots = (probe.history || [200]).map(code => {
      const dotClass = code === 200 ? "code-200" : `code-${code}`;
      return `<span class="probe-dot ${dotClass}">${code}</span>`;
    }).join("");

    return `
      <div class="chaos-card el-card ${cardClass}" id="chaos-card-${id}">
        <div class="chaos-head">
          <div>
            <div class="chaos-title">${escapeHtml(sc.name)}</div>
            <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono); margin-top: 2px;">
              目标服务: <span style="color: #60a5fa;">${escapeHtml(sc.service)}</span> (端口: ${sc.port})
            </div>
          </div>
          <span class="el-tag ${probeTagClass} el-tag--small" id="probe-badge-${id}">
            ${statusText}
          </span>
        </div>

        <div class="chaos-desc">${escapeHtml(sc.description)}</div>

        <!-- 探针实时指标与波形追踪 -->
        <div class="probe-track-container">
          <div>
            <span style="color: var(--text-muted); font-size: 11px;">探针波形时序:</span>
            <div class="probe-track-dots" id="probe-dots-${id}" style="margin-top: 3px;">
              ${historyDots}
            </div>
          </div>
          <div style="text-align: right; font-family: var(--font-mono); font-size: 11px;">
            <div style="color: var(--text-sub);">延迟: <span id="probe-lat-${id}" style="color: ${isHealthy ? '#67c23a' : '#f56c6c'}; font-weight: 600;">${probe.latency_ms || 12}ms</span></div>
            <div style="color: var(--text-muted); font-size: 10px;">时间: ${probe.last_probe_time || '--'}</div>
          </div>
        </div>

        <div style="font-size: 11px; color: var(--text-sub); font-family: var(--font-mono);">
          关联 SOP: <span style="color: #005eeb;">${escapeHtml(sc.sop_id)}</span> | 预案指令: <code style="color: #b88230;">${escapeHtml(sc.remediation_cmd)}</code>
        </div>

        <!-- 场景控制台实时日志回显 -->
        <div class="chaos-console" id="chaos-console-${id}">[PROBE]: ${escapeHtml(probe.message || '服务基线探测正常')} (RTT: ${probe.latency_ms || 12}ms)</div>

        <div class="chaos-actions">
          <button class="el-button el-button--danger el-button--small" id="btn-inject-${id}" onclick="injectChaos('${id}')">
            <span>注入混沌故障</span>
          </button>
          <button class="el-button el-button--success el-button--small" id="btn-heal-${id}" onclick="healChaos('${id}')">
            <span>自愈与探针复测</span>
          </button>
          <button class="el-button el-button--default el-button--small" onclick="probeChaosScenario('${id}')" title="执行一次瞬时探针探测">
            <span>探针巡检</span>
          </button>
        </div>
      </div>
    `;
  }).join("");

  container.innerHTML = cardsHtml;

  // 更新全局统计栏
  const faultCountEl = document.getElementById("chaos-fault-count");
  if (faultCountEl) {
    faultCountEl.innerText = `${faultCount} 项`;
    faultCountEl.style.color = faultCount === 0 ? "#67c23a" : "#f56c6c";
  }
  const healthRateEl = document.getElementById("chaos-health-rate");
  if (healthRateEl && totalCount > 0) {
    const rate = (((totalCount - faultCount) / totalCount) * 100).toFixed(1);
    healthRateEl.innerText = `${rate}%`;
    healthRateEl.style.color = faultCount === 0 ? "#67c23a" : "#f56c6c";
  }
  const avgLatEl = document.getElementById("chaos-avg-latency");
  if (avgLatEl && totalCount > 0) {
    avgLatEl.innerText = `${Math.round(totalLatency / totalCount)}ms`;
  }
}

async function probeChaosScenario(scenarioId) {
  const consoleEl = document.getElementById(`chaos-console-${scenarioId}`);
  if (consoleEl) {
    consoleEl.innerText += `\n[PROBE]: 正在向靶场节点发起实时探针探测...`;
  }

  const res = await fetchAPI(`/api/chaos/probe?scenario_id=${encodeURIComponent(scenarioId)}`);
  if (res && res.probe) {
    const p = res.probe;
    const isHealthy = p.status === "HEALTHY" && p.http_code === 200;
    const cardEl = document.getElementById(`chaos-card-${scenarioId}`);
    if (cardEl) {
      cardEl.className = `chaos-card el-card ${isHealthy ? 'healthy' : 'critical'}`;
    }
    const badgeEl = document.getElementById(`probe-badge-${scenarioId}`);
    if (badgeEl) {
      badgeEl.className = `el-tag ${isHealthy ? 'el-tag--success' : 'el-tag--danger'} el-tag--small`;
      badgeEl.innerText = isHealthy ? `${p.http_code} OK | 正常运行` : `${p.http_code} CRITICAL | 异常中断`;
    }
    const latEl = document.getElementById(`probe-lat-${scenarioId}`);
    if (latEl) {
      latEl.innerText = `${p.latency_ms}ms`;
      latEl.style.color = isHealthy ? "#67c23a" : "#f56c6c";
    }
    if (consoleEl) {
      consoleEl.innerText += `\n[PROBE RESULT]: ${p.message} (耗时: ${p.latency_ms}ms, 状态码: ${p.http_code})`;
      consoleEl.scrollTop = consoleEl.scrollHeight;
    }
    showToast(`场景 [${scenarioId}] 探针巡检完成: ${p.http_code} ${p.status}`, isHealthy ? "success" : "warning");
  }
}

async function probeAllChaosScenarios() {
  showToast("正在执行全量靶场健康探针巡检...", "info");
  const res = await fetchAPI("/api/chaos/probe");
  if (res && res.probes) {
    await loadChaosScenarios();
    showToast("全量靶场探针巡检完成！", "success");
  }
}

async function injectChaos(scenarioId) {
  const btn = document.getElementById(`btn-inject-${scenarioId}`);
  const consoleEl = document.getElementById(`chaos-console-${scenarioId}`);
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = "<span>注入中...</span>";
  }
  if (consoleEl) {
    consoleEl.innerText += `\n[CHAOS INJECT]: 正在向隔离靶场注入高破坏性故障...`;
  }

  try {
    const res = await fetchAPI("/api/chaos/inject", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId }),
    });

    if (res && res.success) {
      showToast(`混沌故障注入成功: [${scenarioId}]，探针状态转为 503 异常态！`, "warning");
      await loadChaosScenarios();
      loadMetrics();
      loadAlerts();
      if (consoleEl) {
        consoleEl.innerText += `\n[CHAOS RESULT]: ${res.message}`;
        consoleEl.scrollTop = consoleEl.scrollHeight;
      }
    } else {
      showToast(`故障注入失败: ${res?.error || '未知错误'}`, "danger");
      if (consoleEl) consoleEl.innerText += `\n[-] 注入失败: ${res?.error}`;
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = "<span>注入混沌故障</span>";
    }
  }
}

async function healChaos(scenarioId) {
  const btn = document.getElementById(`btn-heal-${scenarioId}`);
  const consoleEl = document.getElementById(`chaos-console-${scenarioId}`);
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = "<span>自愈复测中...</span>";
  }
  if (consoleEl) {
    consoleEl.innerText += `\n[REMEDIATION]: 正在下发 SOP 修复指令并调度安全沙箱执行...`;
  }

  try {
    const res = await fetchAPI("/api/chaos/heal", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId }),
    });

    if (res && res.success) {
      showToast(`靶场自愈完成！探针复测通过 (200 OK)，大盘告警已闭环！`, "success");
      await loadChaosScenarios();
      loadMetrics();
      loadAlerts();
      if (consoleEl) {
        consoleEl.innerText += `\n[EXEC ECHO]: ${res.execution?.stdout || res.message}`;
        consoleEl.innerText += `\n[VERIFY PASSED]: 探针复测通过: 业务指标健康恢复 (200 OK)`;
        consoleEl.scrollTop = consoleEl.scrollHeight;
      }
    } else {
      showToast(`自愈复测未通过: ${res?.error || '探针未完全恢复'}`, "danger");
      if (consoleEl) consoleEl.innerText += `\n[-] 自愈未通过: ${res?.error}`;
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = "<span>自愈与探针复测</span>";
    }
  }
}

// 10. AI SRE Copilot 智能问答 (具备 Tool Calling 与交互式自愈卡片)
function _mdRenderInline(raw, inlineCodes) {
  let s = String(raw || "").replace(/`([^`\n]+)`/g, (_, code) => {
    const id = inlineCodes.length;
    inlineCodes.push('<code class="md-inline-code">' + escapeHtml(code) + "</code>");
    return "\x01MDIC_" + id + "\x02";
  });
  s = escapeHtml(s);
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
    '<a class="md-link" href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  s = s.replace(/\*\*\*([^*\n]+)\*\*\*/g, "<strong><em>$1</em></strong>");
  s = s.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/__([^_\n]+)__/g, "<strong>$1</strong>");
  s = s.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");
  s = s.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
  return s.replace(/\x01MDIC_(\d+)\x02/g, (_, idx) => inlineCodes[Number(idx)] || "");
}

function _mdRenderTable(lines, start, inlineCodes) {
  const splitCells = (row) => row.trim().replace(/^\|/, "").replace(/\|$/, "")
    .split("|").map(c => c.trim());
  const headers = splitCells(lines[start]);
  let html = '<div class="md-table-wrap"><table class="md-table"><thead><tr>' +
    headers.map(h => "<th>" + _mdRenderInline(h, inlineCodes) + "</th>").join("") +
    "</tr></thead><tbody>";
  let i = start + 2;
  while (i < lines.length && /\|/.test(lines[i]) && lines[i].trim() !== "") {
    const cells = splitCells(lines[i]);
    html += "<tr>" + headers.map((_, cIdx) =>
      "<td>" + _mdRenderInline(cells[cIdx] || "", inlineCodes) + "</td>"
    ).join("") + "</tr>";
    i++;
  }
  return { html: html + "</tbody></table></div>", next: i };
}

function formatMarkdownText(text) {
  if (!text) return "";
  const codeBlocks = [];
  const inlineCodes = [];
  const normalized = String(text).replace(/\r\n?/g, "\n")
    .replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
      const id = codeBlocks.length;
      const langLabel = escapeHtml((lang || "text").toLowerCase());
      const cleanCode = escapeHtml(code.replace(/\n$/, ""));
      codeBlocks.push(
        '<div class="md-code-block"><div class="md-code-header">' +
        '<span class="md-code-lang">' + langLabel + '</span>' +
        '<button type="button" class="md-copy-btn" onclick="copyCopilotCode(this)">复制</button>' +
        '</div><pre><code>' + cleanCode + '</code></pre></div>'
      );
      return "\n\x01MDCB_" + id + "\x02\n";
    });
  const lines = normalized.split("\n");
  const out = [];
  let i = 0;
  const isSep = (l) => /^\s*\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)*\s*\|?\s*$/.test(l || "");
  const isSpecial = (l) => !l.trim() || /^\x01MDCB_\d+\x02$/.test(l.trim()) ||
    /^(?:#{1,6}\s+|>\s?|[-*•]\s+|\d+\.\s+|(?:---|\*\*\*|___)\s*$)/.test(l.trim());
  while (i < lines.length) {
    const t = lines[i].trim();
    if (!t) { i++; continue; }
    const cb = t.match(/^\x01MDCB_(\d+)\x02$/);
    if (cb) { out.push(codeBlocks[Number(cb[1])] || ""); i++; continue; }
    if (/^(?:---|\*\*\*|___)$/.test(t)) { out.push('<hr class="md-hr">'); i++; continue; }
    const hd = t.match(/^(#{1,6})\s+(.+)$/);
    if (hd) {
      const lvl = Math.min(4, hd[1].length);
      out.push(`<h${lvl} class="md-h${lvl}">${_mdRenderInline(hd[2], inlineCodes)}</h${lvl}>`);
      i++; continue;
    }
    if (i + 1 < lines.length && /\|/.test(lines[i]) && isSep(lines[i + 1])) {
      const tbl = _mdRenderTable(lines, i, inlineCodes);
      out.push(tbl.html); i = tbl.next; continue;
    }
    if (/^>\s?/.test(t)) {
      const q = [];
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        q.push(_mdRenderInline(lines[i].trim().replace(/^>\s?/, ""), inlineCodes));
        i++;
      }
      out.push('<blockquote class="md-blockquote">' + q.join("<br>") + "</blockquote>");
      continue;
    }
    if (/^(?:[-*]|•)\s+/.test(t)) {
      const items = [];
      while (i < lines.length && /^\s*(?:[-*]|•)\s+(.+)$/.test(lines[i])) {
        items.push("<li>" + _mdRenderInline(lines[i].replace(/^\s*(?:[-*]|•)\s+/, ""), inlineCodes) + "</li>");
        i++;
      }
      out.push('<ul class="md-list md-ul">' + items.join("") + "</ul>"); continue;
    }
    if (/^\d+\.\s+/.test(t)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+(.+)$/.test(lines[i])) {
        items.push("<li>" + _mdRenderInline(lines[i].replace(/^\s*\d+\.\s+/, ""), inlineCodes) + "</li>");
        i++;
      }
      out.push('<ol class="md-list md-ol">' + items.join("") + "</ol>"); continue;
    }
    const para = [];
    while (i < lines.length && !isSpecial(lines[i]) && !(i + 1 < lines.length && /\|/.test(lines[i]) && isSep(lines[i + 1]))) {
      para.push(_mdRenderInline(lines[i], inlineCodes)); i++;
    }
    out.push('<p class="md-p">' + para.join("<br>") + "</p>");
  }
  return out.join("");
}

function copyCopilotCode(btn) {
  const block = btn && btn.closest(".md-code-block");
  const codeEl = block && block.querySelector("pre code");
  const text = codeEl ? codeEl.textContent || "" : "";
  if (!text) return;
  const markCopied = () => {
    btn.innerText = "已复制";
    btn.classList.add("copied");
    setTimeout(() => {
      btn.innerText = "复制";
      btn.classList.remove("copied");
    }, 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(markCopied).catch(() => {});
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    markCopied();
  } catch (e) {}
  document.body.removeChild(ta);
}

function toggleCopilotWideMode() {
  const box = document.querySelector("#tab-copilot .copilot-container");
  if (!box) return;
  const isWide = box.classList.toggle("wide-mode");
  const btn = document.getElementById("btn-copilot-wide");
  if (btn) btn.querySelector("span").innerText = isWide ? "标准宽度" : "宽屏模式";
  try {
    localStorage.setItem("copilot_wide_mode", isWide ? "1" : "0");
  } catch (e) {}
}

function initCopilotWideMode() {
  try {
    if (localStorage.getItem("copilot_wide_mode") === "1") {
      const box = document.querySelector("#tab-copilot .copilot-container");
      const btn = document.getElementById("btn-copilot-wide");
      if (box) box.classList.add("wide-mode");
      if (btn) btn.querySelector("span").innerText = "标准宽度";
    }
  } catch (e) {}
}

function renderCopilotToolCallHtml(t) {
  if (!t) return "";
  const toolName = escapeHtml(t.tool || "unknown_tool");
  const toolTitle = escapeHtml(t.name || toolName);
  const status = escapeHtml(t.status || "SUCCESS");
  const argsJson = escapeHtml(JSON.stringify(t.args || {}));
  
  let resultSummary = "";
  if (t.result) {
    if (t.tool === "query_cluster_metrics") {
      resultSummary = `QPS: ${t.result.qps} | 延迟: ${t.result.p99_latency_ms}ms | 5xx: ${t.result.error_rate_pct}% | CPU: ${t.result.cpu_usage_pct}% | 内存: ${t.result.mem_usage_pct}% (${escapeHtml(t.result.status)})`;
    } else if (t.tool === "inspect_service_logs") {
      resultSummary = `扫描到 ${t.result.total_lines_found} 行日志 | 聚类模板: ${escapeHtml(t.result.drain_template)}`;
    } else if (t.tool === "check_command_safety") {
      resultSummary = `AST 审查结果: ${escapeHtml(t.result.message)} [${escapeHtml(t.result.level)}]`;
    } else if (t.tool === "search_runbooks") {
      resultSummary = `召回 ${Array.isArray(t.result) ? t.result.length : 1} 项相关预案`;
    } else if (t.tool === "parse_diagnostic_attachments") {
      resultSummary = `已安全脱敏载入 ${t.result?.total_files || 1} 份诊断附件，提取关联微服务: ${escapeHtml(t.result?.extracted_service || 'common')}`;
    } else if (t.tool === "get_active_alerts") {
      resultSummary = `检索到 ${Array.isArray(t.result) ? t.result.length : 0} 条当前告警态势`;
    } else {
      resultSummary = escapeHtml(JSON.stringify(t.result));
    }
  }

  return `
    <div class="chat-tool-card">
      <div class="tool-card-header">
        <div>
          <span class="el-tag el-tag--primary el-tag--small">TOOL CALL</span>
          <span class="tool-name">${toolTitle}</span>
        </div>
        <span class="el-tag el-tag--success el-tag--small">[${status}]</span>
      </div>
      <div class="tool-card-body">
        <div style="font-size: 11px; color: var(--text-sub); margin-bottom: 4px;">
          入参: <code>${argsJson}</code>
        </div>
        <div style="color: #60a5fa; font-weight: 500;">
          回显: ${resultSummary}
        </div>
      </div>
    </div>
  `;
}

function renderCopilotRemediationCardHtml(card, cardId) {
  if (!card) return "";
  const svc = escapeHtml(card.service || "payment-gateway");
  const cmd = escapeHtml(card.command || "");
  const rollback = escapeHtml(card.rollback_command || "");
  const desc = escapeHtml(card.description || "");
  const isSafe = card.is_safe !== false;
  const safeBadge = isSafe 
    ? `<span class="el-tag el-tag--success el-tag--small">AST 审查合格 (SAFE)</span>` 
    : `<span class="el-tag el-tag--danger el-tag--small">高危拦截 (BLOCKED)</span>`;

  return `
    <div class="chat-remediation-card" id="remediation-card-${cardId}">
      <div class="remediation-card-header">
        <span class="remediation-card-title">成对自愈与回滚执行卡片: ${svc}</span>
        ${safeBadge}
      </div>
      <div style="font-size: 12px; color: var(--text-sub); margin-bottom: 8px;">${desc}</div>
      
      <div class="remediation-cmd-label">拟执行自愈指令 (Forward Remediation):</div>
      <div class="remediation-cmd-box">$ ${cmd}</div>

      <div class="remediation-cmd-label" style="color: #b88230;">逆向原子回滚指令 (Atomic Rollback):</div>
      <div class="remediation-rollback-box">$ ${rollback}</div>

      <div class="remediation-card-actions">
        <button class="el-button el-button--primary el-button--small" id="btn-exec-${cardId}" onclick="executeCopilotAction('${cardId}', '${svc}', '${cmd.replace(/'/g, "\\'")}')">
          <span>受控沙箱执行</span>
        </button>
        <button class="el-button el-button--default el-button--small" onclick="switchTab('approvals')">
          <span>前往审批中心</span>
        </button>
      </div>

      <div class="sandbox-execution-log" id="exec-log-${cardId}" style="display: none;"></div>
    </div>
  `;
}

async function loadCopilotHistory() {
  const data = await fetchAPI("/api/copilot/history");
  if (!data || !data.messages) return;

  const chat = document.getElementById("chat-messages-container");
  if (!chat) return;

  chat.innerHTML = data.messages.map((m, idx) => {
    let toolsHtml = "";
    if (m.tool_calls && Array.isArray(m.tool_calls)) {
      toolsHtml = m.tool_calls.map(t => renderCopilotToolCallHtml(t)).join("");
    }
    let cardHtml = "";
    if (m.remediation_card) {
      cardHtml = renderCopilotRemediationCardHtml(m.remediation_card, `hist-${idx}`);
    }

    return `
      <div class="chat-bubble ${m.role}">
        ${toolsHtml}
        <div class="md-body">${formatMarkdownText(m.content)}</div>
        ${cardHtml}
      </div>
    `;
  }).join("");

  scrollChatToBottom();
}

let copilotAttachments = [];

async function handleCopilotFileUpload(event) {
  const files = event.target.files;
  if (!files || files.length === 0) return;

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const reader = new FileReader();
    reader.onload = async (e) => {
      const rawText = String(e.target.result || "");
      try {
        const upRes = await fetchAPI("/api/copilot/upload", {
          method: "POST",
          body: JSON.stringify({ filename: file.name, content: rawText }),
        });
        if (upRes && upRes.success) {
          copilotAttachments.push({
            filename: upRes.filename || file.name,
            content: upRes.content,
            size: upRes.size || rawText.length,
            masked: upRes.masked,
          });
          showToast(`文件 [${file.name}] 已安全脱敏并载入`, "success");
        } else {
          copilotAttachments.push({ filename: file.name, content: rawText, size: file.size });
        }
      } catch (err) {
        copilotAttachments.push({ filename: file.name, content: rawText, size: file.size });
      }
      renderCopilotAttachments();
    };
    reader.readAsText(file, "utf-8");
  }
  event.target.value = "";
}

function renderCopilotAttachments() {
  const bar = document.getElementById("copilot-attachment-bar");
  const container = document.getElementById("copilot-attachment-chips");
  if (!bar || !container) return;
  if (copilotAttachments.length === 0) {
    bar.style.display = "none";
    container.innerHTML = "";
    return;
  }
  bar.style.display = "flex";
  container.innerHTML = copilotAttachments.map((att, idx) => `
    <div style="display: inline-flex; align-items: center; gap: 4px; background: var(--panel-color-primary-light-9); border: 1px solid var(--panel-color-primary-light-7); border-radius: 4px; padding: 2px 7px; font-size: 11px; color: #005eeb;">
      <span>${escapeHtml(att.filename)}</span>
      <span style="color: #646a73; font-size: 10px;">(${Math.max(1, Math.round(att.size / 1024))}KB)</span>
      ${att.masked ? '<span style="background: var(--color-success-light); color: #529b2e; font-size: 10px; padding: 0 3px; border-radius: 2px;">已脱敏</span>' : ''}
      <button onclick="removeCopilotAttachment(${idx})" style="background: none; border: none; color: #646a73; cursor: pointer; padding: 0 2px; font-size: 13px;">&times;</button>
    </div>
  `).join("");
}

function removeCopilotAttachment(idx) {
  copilotAttachments.splice(idx, 1);
  renderCopilotAttachments();
}

function insertCopilotRef(text) {
  const input = document.getElementById("copilot-input");
  if (input) {
    input.value += text;
    input.focus();
  }
}

async function sendCopilotMessage() {
  const input = document.getElementById("copilot-input");
  const msg = input.value.trim();
  const currentAttachments = [...copilotAttachments];
  if (!msg && currentAttachments.length === 0) return;

  input.value = "";
  copilotAttachments = [];
  renderCopilotAttachments();
  const chat = document.getElementById("chat-messages-container");

  let displayMsg = msg;
  if (currentAttachments.length > 0) {
    const fileListStr = currentAttachments.map(a => a.filename).join(", ");
    displayMsg = msg ? `${msg}\n\n*[附加诊断文件: ${fileListStr}]*` : `*[附加诊断文件: ${fileListStr}]*`;
  }

  // 追加用户气泡
  chat.innerHTML += `
    <div class="chat-bubble user"><div class="md-body">${formatMarkdownText(displayMsg)}</div></div>
    <div class="chat-bubble assistant" id="loading-bubble" style="color: var(--text-muted);">
      正在推导演绎中 (Tool Calling & DeepSeek SRE Reasoning)...
    </div>
  `;
  scrollChatToBottom();

  const res = await fetchAPI("/api/copilot/chat", {
    method: "POST",
    body: JSON.stringify({ message: msg, attachments: currentAttachments }),
  });

  const loadingBubble = document.getElementById("loading-bubble");
  if (loadingBubble) loadingBubble.remove();

  if (res && res.reply) {
    const cardId = `live-${Date.now()}`;
    let toolsHtml = "";
    if (res.tool_calls && Array.isArray(res.tool_calls)) {
      toolsHtml = res.tool_calls.map(t => renderCopilotToolCallHtml(t)).join("");
    }
    let cardHtml = "";
    if (res.remediation_card) {
      cardHtml = renderCopilotRemediationCardHtml(res.remediation_card, cardId);
    }

    // 更新模型标签
    const modelBadge = document.getElementById("copilot-model-badge");
    if (modelBadge && res.provider) {
      modelBadge.innerText = `${res.provider} / ${res.model || 'Expert'}`;
    }

    chat.innerHTML += `
      <div class="chat-bubble assistant">
        ${toolsHtml}
        <div class="md-body">${formatMarkdownText(res.reply)}</div>
        ${cardHtml}
      </div>
    `;
  } else {
    chat.innerHTML += `
      <div class="chat-bubble assistant" style="color: var(--color-danger);">
        [API 响应失败]: ${res?.error || '无法连接大模型服务'}
      </div>
    `;
  }

  scrollChatToBottom();
}

function sendQuickCopilotPrompt(promptText) {
  const input = document.getElementById("copilot-input");
  if (!input) return;
  input.value = promptText;
  sendCopilotMessage();
}

async function executeCopilotAction(cardId, service, command) {
  const btn = document.getElementById(`btn-exec-${cardId}`);
  const logBox = document.getElementById(`exec-log-${cardId}`);
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = "<span>沙箱执行中...</span>";
  }

  try {
    const res = await fetchAPI("/api/copilot/execute_action", {
      method: "POST",
      body: JSON.stringify({ command: command, service: service }),
    });

    if (logBox) {
      logBox.style.display = "block";
      if (res && res.success) {
        logBox.innerText = `[+] 沙箱受控执行成功 (耗时: ${res.execution?.duration_ms || 12}ms, 退出码: ${res.execution?.exit_code || 0})\n${res.execution?.stdout || res.message}`;
        if (btn) {
          btn.className = "btn btn-success btn-sm";
          btn.innerHTML = "<span>沙箱执行完成</span>";
        }
        showToast("自愈指令已通过沙箱受控执行并生效！", "success");
        loadAlerts();
        loadStatus();
        loadMetrics();
      } else {
        logBox.innerText = `[-] 沙箱执行被拦截或失败:\n${res?.error || '执行异常'}`;
        if (btn) {
          btn.className = "btn btn-danger btn-sm";
          btn.innerHTML = "<span>执行被拦截</span>";
        }
        showToast(res?.error || "执行被安全红线拦截", "error");
      }
    }
  } catch (err) {
    if (logBox) {
      logBox.style.display = "block";
      logBox.innerText = `[-] 请求异常: ${err.message}`;
    }
    if (btn) btn.disabled = false;
  }
}

async function resetCopilotHistory() {
  const res = await fetchAPI("/api/copilot/reset", { method: "POST" });
  if (res && res.success) {
    showToast("Copilot 对话上下文已重置", "info");
    await loadCopilotHistory();
  }
}

function scrollChatToBottom() {
  const chat = document.getElementById("chat-messages-container");
  if (chat) chat.scrollTop = chat.scrollHeight;
}

// 11. SRE SOP 知识库 (1Panel / Element Plus 规范)
async function loadRunbooks() {
  const data = await fetchAPI("/api/runbooks");
  if (!data || !data.runbooks) return;

  const tbody = document.getElementById("runbook-table-body");
  if (tbody) {
    tbody.innerHTML = data.runbooks.map(rb => {
      const rem = rb.standard_remediation || {};
      const cmd = rem.command || "无";
      const rbCmd = rem.rollback_command || "无";
      const desc = rem.description || "";
      const isDryRun = rem.is_dry_run ? '<span class="el-tag el-tag--info el-tag--small" style="margin-left: 6px;">DryRun</span>' : '';
      const reqAppr = rem.requires_approval ? '<span class="el-tag el-tag--warning el-tag--small" style="margin-left: 6px;">需审批</span>' : '';

      return `
        <tr>
          <td><span class="el-tag el-tag--primary el-tag--small" style="font-family: var(--font-mono); font-weight: 700;">${rb.id}</span></td>
          <td>
            <div style="font-weight: 600; margin-bottom: 4px; word-break: break-word; color: #1f2329;">${escapeHtml(rb.title)}</div>
            <div style="font-size: 11px; color: var(--text-muted);">适用组件: <span class="code-badge">${escapeHtml(rb.target_component)}</span></div>
          </td>
          <td style="font-size: 12px; color: var(--text-sub); line-height: 1.5; word-break: break-word; overflow-wrap: break-word;">
            ${escapeHtml(rb.symptoms)}
          </td>
          <td style="word-break: break-word; overflow-wrap: break-word;">
            <div style="margin-bottom: 6px;">
              <span style="font-size: 11px; color: var(--text-muted); font-weight: 600; margin-right: 4px;">[自愈指令]:</span>
              <code class="code-badge" style="color: #529b2e; white-space: pre-wrap; word-break: break-all; display: inline-block; max-width: 100%;">${escapeHtml(cmd)}</code>
              ${isDryRun}
              ${reqAppr}
            </div>
            ${rbCmd !== "无" ? `
              <div>
                <span style="font-size: 11px; color: var(--text-muted); font-weight: 600; margin-right: 4px;">[配对回滚]:</span>
                <code class="code-badge" style="color: #005eeb; white-space: pre-wrap; word-break: break-all; display: inline-block; max-width: 100%;">${escapeHtml(rbCmd)}</code>
              </div>
            ` : ''}
            ${desc ? `<div style="font-size: 11px; color: var(--text-muted); margin-top: 4px; line-height: 1.4;">${escapeHtml(desc)}</div>` : ''}
          </td>
          <td>
            <span class="el-tag el-tag--success el-tag--small">${rb.status || 'Active'}</span>
          </td>
          <td>
            <div style="display: flex; flex-direction: column; gap: 4px;">
              <button class="el-button el-button--default el-button--small" style="padding: 2px 6px; font-size: 11px;" onclick="linkRunbookToCopilot('${escapeJs(rb.id)}', '${escapeJs(rb.target_component)}')">Copilot 诊断</button>
              <button class="el-button el-button--default el-button--small" style="padding: 2px 6px; font-size: 11px;" onclick="linkRunbookToTerminal('${escapeJs(cmd)}')">终端 Dry-Run</button>
              <button class="el-button el-button--danger el-button--small" style="padding: 2px 6px; font-size: 11px;" onclick="deleteRunbookAction('${escapeJs(rb.id)}')">删除预案</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }
}

function openRunbookCreateModal() {
  document.getElementById("rb-create-id").value = "";
  document.getElementById("rb-create-title").value = "";
  document.getElementById("rb-create-component").value = "";
  document.getElementById("rb-create-keywords").value = "";
  document.getElementById("rb-create-symptoms").value = "";
  document.getElementById("rb-create-cmd").value = "";
  document.getElementById("rb-create-rollback").value = "";
  document.getElementById("rb-create-approval").checked = false;
  document.getElementById("modal-create-runbook").style.display = "flex";
}

function closeRunbookCreateModal() {
  document.getElementById("modal-create-runbook").style.display = "none";
}

async function submitCreateRunbookAction() {
  const title = document.getElementById("rb-create-title").value.trim();
  const component = document.getElementById("rb-create-component").value.trim() || "Common";
  const cmd = document.getElementById("rb-create-cmd").value.trim();
  const rollbackCmd = document.getElementById("rb-create-rollback").value.trim();

  if (!title) { showToast("请填写预案标题", "warning"); return; }
  if (!cmd) { showToast("请填写正向自愈指令", "warning"); return; }
  if (!rollbackCmd) { showToast("安全红线拦截: 必须提供配对逆向回滚原语！", "error"); return; }

  const res = await fetchAPI("/api/runbooks", {
    method: "POST",
    body: JSON.stringify({
      id: document.getElementById("rb-create-id").value.trim(),
      title: title,
      target_component: component,
      keywords: document.getElementById("rb-create-keywords").value.trim(),
      symptoms: document.getElementById("rb-create-symptoms").value.trim(),
      command: cmd,
      rollback_command: rollbackCmd,
      requires_approval: document.getElementById("rb-create-approval").checked,
    })
  });

  if (res && res.success) {
    showToast(res.message || "SOP 预案创建成功并持久化", "success");
    closeRunbookCreateModal();
    await loadRunbooks();
  } else {
    showToast(res?.error || "创建失败", "error");
  }
}

function openRunbookImportModal() {
  document.getElementById("rb-import-content").value = "";
  document.getElementById("rb-file-name-tip").innerText = "";
  document.getElementById("rb-import-feedback").style.display = "none";
  document.getElementById("modal-import-runbook").style.display = "flex";
}

function closeRunbookImportModal() {
  document.getElementById("modal-import-runbook").style.display = "none";
}

function handleRunbookFilePicked(event) {
  const file = event.target.files?.[0];
  if (!file) return;
  document.getElementById("rb-file-name-tip").innerText = `已选: ${file.name}`;
  const reader = new FileReader();
  reader.onload = (e) => {
    document.getElementById("rb-import-content").value = String(e.target.result || "");
    if (file.name.endsWith(".json")) {
      const radio = document.querySelector('input[name="rb-import-fmt"][value="json"]');
      if (radio) radio.checked = true;
    } else if (file.name.endsWith(".md")) {
      const radio = document.querySelector('input[name="rb-import-fmt"][value="markdown"]');
      if (radio) radio.checked = true;
    }
  };
  reader.readAsText(file, "utf-8");
  event.target.value = "";
}

async function submitImportRunbookAction() {
  const content = document.getElementById("rb-import-content").value.trim();
  if (!content) { showToast("导入内容不能为空", "warning"); return; }

  const fmtRadio = document.querySelector('input[name="rb-import-fmt"]:checked');
  const fmt = fmtRadio ? fmtRadio.value : "auto";

  const res = await fetchAPI("/api/runbooks/import", {
    method: "POST",
    body: JSON.stringify({ content: content, format: fmt }),
  });

  const fb = document.getElementById("rb-import-feedback");
  if (res && res.success) {
    fb.style.display = "block";
    fb.style.background = "rgba(34,197,94,0.15)";
    fb.style.color = "#529b2e";
    fb.innerText = res.message || `成功导入 ${res.count} 条预案！`;
    showToast(res.message, "success");
    await loadRunbooks();
    setTimeout(closeRunbookImportModal, 1200);
  } else {
    fb.style.display = "block";
    fb.style.background = "rgba(239,68,68,0.15)";
    fb.style.color = "#f56c6c";
    fb.innerText = res?.error || "导入解析失败";
  }
}

async function deleteRunbookAction(id) {
  if (!confirm(`确认要从持久化知识库中永久删除预案 [${id}] 吗？`)) return;
  const res = await fetchAPI(`/api/runbooks/${encodeURIComponent(id)}`, { method: "DELETE" });
  if (res && res.success) {
    showToast(res.message || "预案已删除", "info");
    await loadRunbooks();
  } else {
    showToast(res?.error || "删除失败", "error");
  }
}

function linkRunbookToCopilot(id, comp) {
  switchTab("copilot");
  const input = document.getElementById("copilot-input");
  if (input) {
    input.value = `请依据预案 @${id} (${comp}) 评估微服务当前健康度与自愈策略`;
    input.focus();
  }
}

function linkRunbookToTerminal(cmd) {
  switchTab("terminal");
  const input = document.getElementById("terminal-cmd-input");
  if (input) {
    input.value = cmd;
    input.focus();
  }
}

// 工具函数
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function escapeJs(str) {
  if (!str) return "";
  return String(str)
    .replace(/\\/g, "\\\\")
    .replace(/'/g, "\\'")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "");
}

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `<div style="font-weight: 500;">${escapeHtml(message)}</div>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

function initEventListeners() {
  const copilotBtn = document.getElementById("btn-send-copilot");
  const copilotInput = document.getElementById("copilot-input");
  if (copilotBtn && copilotInput) {
    copilotBtn.addEventListener("click", sendCopilotMessage);
    copilotInput.addEventListener("keydown", e => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendCopilotMessage();
      }
    });
  }

  const resetCopilotBtn = document.getElementById("btn-reset-copilot");
  if (resetCopilotBtn) {
    resetCopilotBtn.addEventListener("click", resetCopilotHistory);
  }
  initCopilotWideMode();

  const runPipelineBtn = document.getElementById("btn-run-pipeline");
  if (runPipelineBtn) {
    runPipelineBtn.addEventListener("click", startPipelineRun);
  }

  // 模态框点击背景或 ESC 退出
  window.addEventListener("click", (e) => {
    const modal = document.getElementById("modal-create-alert");
    if (modal && e.target === modal) {
      closeCreateAlertModal();
    }
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeCreateAlertModal();
    }
  });
}

// 12. 模拟/注入生产故障告警模态框逻辑
const ALERT_PRESETS = {
  oom: {
    service: "app-payment",
    severity: "P1",
    name: "ContainerMemoryUsageCritical",
    logs: "kernel: Out of memory: Kill process 14201 (app-payment) score 952; cgroup memory limit exceeded (1024MB)"
  },
  "5xx": {
    service: "payment-gateway",
    severity: "P1",
    name: "HighHttp5xxRateAndLatencySpike",
    logs: "Connection refused to upstream trade-svc on 10.200.4.15:8080 (downstream timeout 504 Gateway Time-out)"
  },
  disk: {
    service: "app-storage",
    severity: "P1",
    name: "DiskSpaceExhaustionENOSPC",
    logs: "write /var/log/app.log: no space left on device; disk usage reached 99.8% on mount /data"
  },
  nginx: {
    service: "nginx-gateway",
    severity: "P2",
    name: "ServiceReloadFailure",
    logs: "nginx: [emerg] unknown directive 'proxy_pas' in /etc/nginx/nginx.conf:42 test failed"
  },
  jitter: {
    service: "user-service",
    severity: "P3",
    name: "NetworkJitterP3",
    logs: "ping timeout (1/50 packets dropped to peer 10.10.2.14); jitter duration 120ms"
  }
};

function openCreateAlertModal() {
  const modal = document.getElementById("modal-create-alert");
  if (modal) modal.style.display = "flex";
}

function closeCreateAlertModal() {
  const modal = document.getElementById("modal-create-alert");
  if (modal) modal.style.display = "none";
}

function applyAlertPreset() {
  const select = document.getElementById("alert-preset-select");
  if (!select) return;
  const val = select.value;
  if (val === "custom") return;

  const preset = ALERT_PRESETS[val];
  if (preset) {
    document.getElementById("alert-input-service").value = preset.service;
    document.getElementById("alert-input-severity").value = preset.severity;
    document.getElementById("alert-input-name").value = preset.name;
    document.getElementById("alert-input-logs").value = preset.logs;
  }
}

async function submitCustomAlert() {
  const service = document.getElementById("alert-input-service").value.trim();
  const severity = document.getElementById("alert-input-severity").value;
  const alertName = document.getElementById("alert-input-name").value.trim();
  const rawLogs = document.getElementById("alert-input-logs").value.trim();

  if (!service || !alertName) {
    showToast("请完整填写目标服务与告警规则名称！", "warning");
    return;
  }

  // 根据告警类型配置细粒度遥测指标冲击
  let errRate = 0.35;
  let latMs = 1200;
  let memPct = 68.0;
  let qpsVal = 2400;

  const lowerName = alertName.toLowerCase();
  if (lowerName.includes("memory") || lowerName.includes("oom")) {
    memPct = 96.8;
    errRate = 0.09;
    latMs = 180;
    qpsVal = 3800;
  } else if (lowerName.includes("5xx") || lowerName.includes("spike") || lowerName.includes("timeout")) {
    errRate = 0.43;
    latMs = 1550;
    qpsVal = 2100;
  } else if (lowerName.includes("disk") || lowerName.includes("enospc")) {
    errRate = 0.24;
    latMs = 390;
    qpsVal = 3100;
  } else if (lowerName.includes("jitter")) {
    errRate = 0.001;
    latMs = 110;
    qpsVal = 4450;
  }

  const payload = {
    service_name: service,
    severity: severity,
    alert_name: alertName,
    raw_logs: rawLogs,
    metrics: {
      error_rate: errRate,
      p99_latency_ms: latMs,
      memory_usage_percent: memPct,
      qps: qpsVal
    }
  };

  const res = await fetchAPI("/api/alerts/trigger", {
    method: "POST",
    body: JSON.stringify(payload)
  });

  if (res && res.success) {
    closeCreateAlertModal();
    // 立即刷新告警与时序波形，在当前页直接展现指标剧烈波动
    await loadAlerts();
    await loadMetrics();

    // 更新推演工作台中的下拉选项
    const sel = document.getElementById("workflow-incident-select");
    if (sel && res.alert) {
      sel.value = res.alert.id;
    }
  } else {
    showToast(`注入告警失败: ${res?.error || '请求异常'}`, "danger");
  }
}

// ==========================================================================
// 12. Module 16: 用户鉴权、会话管理与多角色切换
// ==========================================================================

const DEFAULT_USER_CREDENTIALS = {
  admin: "Admin@2026!",
  senior_sre: "Senior@2026!",
  sre_lead: "Senior@2026!",
  junior_sre: "Junior@2026!",
  auditor: "Auditor@2026!",
};

async function initAuthSession() {
  // 点击页面外部区域时自动关闭用户下拉菜单
  document.addEventListener("click", (e) => {
    const dropdown = document.getElementById("user-dropdown-menu");
    const userBtn = document.getElementById("header-user-btn");
    if (dropdown && !dropdown.contains(e.target) && !userBtn.contains(e.target)) {
      dropdown.style.display = "none";
    }
  });

  // 若本地存有有效 Token，优先尝试读取当前用户
  if (jwtAccessToken) {
    const res = await fetchAPI("/api/auth/me");
    if (res && res.success && res.user) {
      currentOperator = res.user;
      updateUserHeaderUI();
      return;
    }
  }

  // 默认登录为 admin
  await switchDemoUser("admin", false);
}

function updateUserHeaderUI() {
  const avatarEl = document.getElementById("header-user-avatar");
  const nameEl = document.getElementById("header-user-name");
  const roleEl = document.getElementById("header-user-role");
  const displayEl = document.getElementById("dropdown-user-display");
  const dropRoleEl = document.getElementById("dropdown-user-role");
  const dropCreditEl = document.getElementById("dropdown-credit-score");
  const termOpEl = document.getElementById("term-operator-badge");
  const termCreditEl = document.getElementById("term-credit-badge");
  const termPromptEl = document.getElementById("terminal-prompt-prefix");

  const avatarMap = {
    admin: "ADM",
    senior_sre: "SRE",
    junior_sre: "JUN",
    auditor: "AUD",
  };

  const uname = currentOperator.username || "admin";
  const avatarText = avatarMap[uname] || uname.substring(0, 3).toUpperCase();

  if (avatarEl) avatarEl.innerText = avatarText;
  if (nameEl) nameEl.innerText = uname;
  if (roleEl) roleEl.innerText = currentOperator.role || "ROLE_ADMIN";
  if (displayEl) displayEl.innerText = `${currentOperator.display_name || uname} (${uname})`;
  if (dropRoleEl) dropRoleEl.innerText = currentOperator.role || "ROLE_ADMIN";
  if (dropCreditEl) dropCreditEl.innerText = (currentOperator.credit_score || 100.0).toFixed(1);
  if (termOpEl) termOpEl.innerText = uname;
  if (termCreditEl) termCreditEl.innerText = (currentOperator.credit_score || 100.0).toFixed(1);
  if (typeof updateTerminalTargetUI === "function") updateTerminalTargetUI(false);
}

function toggleUserDropdown(e) {
  if (e) e.stopPropagation();
  const dropdown = document.getElementById("user-dropdown-menu");
  if (!dropdown) return;
  dropdown.style.display = dropdown.style.display === "none" ? "block" : "none";
}

async function switchDemoUser(username, showNotice = true) {
  const pwd = DEFAULT_USER_CREDENTIALS[username] || "Admin@2026!";
  const res = await fetchAPI("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password: pwd }),
  });

  if (res && res.success && res.data) {
    jwtAccessToken = res.data.access_token;
    jwtRefreshToken = res.data.refresh_token;
    currentOperator = res.data.user;
    try {
      localStorage.setItem("opspilot_jwt_token", jwtAccessToken);
      localStorage.setItem("opspilot_jwt_refresh", jwtRefreshToken);
    } catch (e) {}

    updateUserHeaderUI();
    const dropdown = document.getElementById("user-dropdown-menu");
    if (dropdown) dropdown.style.display = "none";

    if (showNotice) {
      showToast(`已切换身份为: ${currentOperator.display_name} (${currentOperator.role})`, "success");
    }
  } else {
    showToast(`切换用户失败: ${res?.error || '网络异常'}`, "danger");
  }
}

function openLoginModal() {
  const modal = document.getElementById("modal-login");
  const errBox = document.getElementById("login-error-msg");
  if (errBox) errBox.style.display = "none";
  if (modal) modal.style.display = "flex";
  const dropdown = document.getElementById("user-dropdown-menu");
  if (dropdown) dropdown.style.display = "none";
}

function closeLoginModal() {
  const modal = document.getElementById("modal-login");
  if (modal) modal.style.display = "none";
}

async function submitLoginAuth() {
  const usernameInput = document.getElementById("login-input-username");
  const passwordInput = document.getElementById("login-input-password");
  const errBox = document.getElementById("login-error-msg");

  const username = usernameInput ? usernameInput.value.trim() : "";
  const password = passwordInput ? passwordInput.value : "";

  if (!username || !password) {
    if (errBox) {
      errBox.innerText = "用户名和密码不能为空";
      errBox.style.display = "block";
    }
    return;
  }

  const res = await fetchAPI("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });

  if (res && res.success && res.data) {
    jwtAccessToken = res.data.access_token;
    jwtRefreshToken = res.data.refresh_token;
    currentOperator = res.data.user;
    try {
      localStorage.setItem("opspilot_jwt_token", jwtAccessToken);
      localStorage.setItem("opspilot_jwt_refresh", jwtRefreshToken);
    } catch (e) {}

    updateUserHeaderUI();
    closeLoginModal();
    showToast(`登录成功！欢迎回来: ${currentOperator.display_name}`, "success");
  } else {
    if (errBox) {
      errBox.innerText = res?.error || "登录鉴权失败，请检查账号密码";
      errBox.style.display = "block";
    }
  }
}

// ==========================================================================
// 13. Module 17: Web 交互式受控终端 (xterm 仿真与 AST 实时执行)
// ==========================================================================

function focusTerminalInput() {
  const inputEl = document.getElementById("terminal-input");
  if (inputEl) inputEl.focus();
}

function clearTerminalScreen() {
  const container = document.getElementById("terminal-output-container");
  if (container) container.innerHTML = "";
  focusTerminalInput();
}

function setTerminalCommand(cmd) {
  const inputEl = document.getElementById("terminal-input");
  if (inputEl) {
    inputEl.value = cmd;
    focusTerminalInput();
  }
}

function handleTerminalKeydown(e) {
  if (e.key === "Enter") {
    e.preventDefault();
    submitTerminalInput();
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (terminalHistory.length > 0) {
      if (terminalHistoryIndex === -1) {
        terminalHistoryIndex = terminalHistory.length - 1;
      } else if (terminalHistoryIndex > 0) {
        terminalHistoryIndex--;
      }
      const inputEl = document.getElementById("terminal-input");
      if (inputEl) inputEl.value = terminalHistory[terminalHistoryIndex];
    }
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    if (terminalHistory.length > 0 && terminalHistoryIndex !== -1) {
      if (terminalHistoryIndex < terminalHistory.length - 1) {
        terminalHistoryIndex++;
        const inputEl = document.getElementById("terminal-input");
        if (inputEl) inputEl.value = terminalHistory[terminalHistoryIndex];
      } else {
        terminalHistoryIndex = -1;
        const inputEl = document.getElementById("terminal-input");
        if (inputEl) inputEl.value = "";
      }
    }
  }
}

function formatAnsiOutput(text) {
  if (!text) return "";
  let escaped = text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  // ANSI 颜色转 HTML Span
  escaped = escaped.replace(/\x1b\[31;1m|\x1b\[1;31m/g, '<span class="ansi-red ansi-bold">');
  escaped = escaped.replace(/\x1b\[31m/g, '<span class="ansi-red">');
  escaped = escaped.replace(/\x1b\[32;1m|\x1b\[1;32m/g, '<span class="ansi-green ansi-bold">');
  escaped = escaped.replace(/\x1b\[32m/g, '<span class="ansi-green">');
  escaped = escaped.replace(/\x1b\[33;1m|\x1b\[1;33m/g, '<span class="ansi-yellow ansi-bold">');
  escaped = escaped.replace(/\x1b\[33m/g, '<span class="ansi-yellow">');
  escaped = escaped.replace(/\x1b\[36;1m|\x1b\[1;36m/g, '<span class="ansi-cyan ansi-bold">');
  escaped = escaped.replace(/\x1b\[36m/g, '<span class="ansi-cyan">');
  escaped = escaped.replace(/\x1b\[90m/g, '<span class="ansi-dim">');
  escaped = escaped.replace(/\x1b\[0m/g, '</span>');
  escaped = escaped.replace(/\r\n|\n/g, '<br>');
  return escaped;
}

function escapeHtml(str) {
  if (!str) return "";
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

async function submitTerminalInput() {
  const inputEl = document.getElementById("terminal-input");
  const container = document.getElementById("terminal-output-container");
  const screen = document.getElementById("terminal-screen");
  if (!inputEl || !container) return;

  const rawCmd = inputEl.value.trim();
  if (!rawCmd) return;

  // 添加到历史并重置索引
  terminalHistory.push(rawCmd);
  terminalHistoryIndex = -1;
  inputEl.value = "";

  const uname = currentOperator.username || "admin";
  const targetSel = document.getElementById("terminal-target-host");
  const targetHost = targetSel ? targetSel.value : "sandbox-default-pod";
  const hostObj = typeof getSelectedTerminalHost === "function" ? getSelectedTerminalHost() : null;
  const promptPrefix = hostObj
    ? `[${hostObj.username || "root"}@${hostObj.hostname || hostObj.name || hostObj.ip} ~]$ `
    : `[${uname}@opspilot-sandbox /workspace]$ `;
  const promptHtml = `<div class="terminal-line"><span class="terminal-prompt">${escapeHtml(promptPrefix)}</span><span style="color: #f8fafc; font-weight: 500;">${escapeHtml(rawCmd)}</span></div>`;
  container.insertAdjacentHTML("beforeend", promptHtml);

  // 终端中增加正在执行的微指示
  const executingId = `exec-line-${Date.now()}`;
  container.insertAdjacentHTML("beforeend", `<div class="terminal-line" id="${executingId}"><span class="ansi-dim">... sending to Go AST security gate & execution target ...</span></div>`);
  if (screen) screen.scrollTop = screen.scrollHeight;

  const res = await fetchAPI("/api/terminal/execute", {
    method: "POST",
    body: JSON.stringify({
      command: rawCmd,
      session_id: "web-session",
      active_username: uname,
      target_host: targetHost,
    }),
  });

  const execEl = document.getElementById(executingId);
  if (execEl) execEl.remove();

  if (res && res.success && res.data) {
    const d = res.data;
    let outHtml = "";

    if (d.stdout) {
      outHtml += `<div class="terminal-line">${formatAnsiOutput(d.stdout)}</div>`;
    }
    if (d.stderr) {
      const errRendered = /\x1b\[/.test(d.stderr)
        ? formatAnsiOutput(d.stderr)
        : `<span class="ansi-red">${escapeHtml(d.stderr).replace(/\r\n|\n/g, "<br>")}</span>`;
      outHtml += `<div class="terminal-line">${errRendered}</div>`;
    }

    container.insertAdjacentHTML("beforeend", outHtml);

    // 信用分动态反馈
    if (d.credit_score !== undefined) {
      currentOperator.credit_score = d.credit_score;
      updateUserHeaderUI();
      loadSecurityAnalytics();
    }

    // 高危阻断通知
    if (d.blocked_by_guardrail) {
      showToast(`[安全阻断] 指令触发 AST 红线: ${d.violation_code || d.block_reason}`, "danger");
    }

    // 自动生成审批工单通知
    if (d.ticket_id) {
      showToast(`[RBAC 拦截] 变更指令已提交审批工单: #${d.ticket_id}`, "warning");
      loadApprovals(); // 实时刷新审批菜单待审角标
    }
  } else {
    const errMsg = res?.error || "请求终端沙箱服务端异常";
    container.insertAdjacentHTML("beforeend", `<div class="terminal-line"><span class="ansi-red">[ERROR] ${escapeHtml(errMsg)}</span></div>`);
  }

  if (screen) screen.scrollTop = screen.scrollHeight;
  focusTerminalInput();
}


// ==========================================================================
// 10. 安全合规画像、多级审批与破窗特权 (Module 18 & 19 - Phase B)
// ==========================================================================

let twoPersonSignTicketId = null;
let twoPersonSignStage = 1;
let breakGlassTicketId = null;

async function loadSecurityAnalytics() {
  const res = await fetchAPI("/api/security/analytics");
  if (!res || !res.success || !res.data) return;

  const d = res.data;
  const summary = d.summary || {
    total_intercepted: d.today_blocks ?? 0,
    block_rate: d.block_rate ?? 100.0,
    avg_credit_score: d.average_credit_score ?? 100.0,
    circuit_breaker_count: d.circuit_broken_users_count ?? 0,
  };
  if (summary.avg_credit_score === undefined && d.average_credit_score !== undefined) {
    summary.avg_credit_score = d.average_credit_score;
  }
  if (summary.total_intercepted === undefined && d.today_blocks !== undefined) {
    summary.total_intercepted = d.today_blocks;
  }
  if (summary.circuit_breaker_count === undefined && d.circuit_broken_users_count !== undefined) {
    summary.circuit_breaker_count = d.circuit_broken_users_count;
  }

  // 更新四大安全核心指标
  const elIntercepted = document.getElementById("sec-stat-intercepted");
  const elBlockRate = document.getElementById("sec-stat-block-rate");
  const elAvgCredit = document.getElementById("sec-stat-avg-credit");
  const elCircuitBroken = document.getElementById("sec-stat-circuit-broken");

  if (elIntercepted) elIntercepted.innerText = `${summary.total_intercepted || 0} 次`;
  if (elBlockRate) elBlockRate.innerText = `${(summary.block_rate ?? 100.0).toFixed(1)}%`;
  if (elAvgCredit) elAvgCredit.innerText = `${(summary.avg_credit_score ?? 100.0).toFixed(1)}`;
  if (elCircuitBroken) elCircuitBroken.innerText = `${summary.circuit_breaker_count || 0} 人`;

  // 渲染操作员排行榜
  const violatorsContainer = document.getElementById("sec-violators-list");
  if (violatorsContainer) {
    const list = d.top_violators || [];
    if (list.length === 0) {
      violatorsContainer.innerHTML = `<div style="color: var(--text-muted); font-size: 12px; text-align: center; padding: 20px;">全员信誉良好，暂无高危违规记录</div>`;
    } else {
      violatorsContainer.innerHTML = list.map((item, idx) => {
        const rank = idx + 1;
        const rankClass = rank === 1 ? "top-1" : rank === 2 ? "top-2" : rank === 3 ? "top-3" : "";
        const st = (item.status || "EXCELLENT").toUpperCase();
        let statusBadgeClass = "status-excellent";
        let statusText = "信用优良";
        if (st === "CIRCUIT_BROKEN") {
          statusBadgeClass = "status-circuit-broken";
          statusText = "熔断锁定";
        } else if (st === "RESTRICTED") {
          statusBadgeClass = "status-restricted";
          statusText = "权限受限";
        }

        return `
          <div class="violator-item">
            <div class="violator-rank ${rankClass}">#${rank}</div>
            <div class="violator-info">
              <div class="violator-name">${escapeHtml(item.username)} <span style="font-size: 10px; color: var(--text-muted); font-weight: normal;">(违规 ${item.violation_count || 0} 次)</span></div>
              <div class="violator-meta">状态: ${statusText} | 最近违规: ${escapeHtml(item.last_violation || '无')}</div>
            </div>
            <div class="violator-score-badge ${statusBadgeClass}">
              ${(item.score ?? 100.0).toFixed(1)} 分
            </div>
          </div>
        `;
      }).join("");
    }
  }

  // 渲染违规分类矩阵
  const typesContainer = document.getElementById("sec-violation-types");
  if (typesContainer) {
    const typesMap = d.violation_types || d.violation_types_distribution || {};
    const keys = Object.keys(typesMap);
    if (keys.length === 0) {
      typesContainer.innerHTML = `<div style="color: var(--text-muted); font-size: 12px; text-align: center; padding: 20px;">暂无分类违规数据</div>`;
    } else {
      const typeLabelMap = {
        "L4_DESTRUCTIVE": "L4 破坏性物理红线指令",
        "L3_MUTATION_WITHOUT_APPROVAL": "L3 未经审批写突变指令",
        "L3_MUTATION_UNAUDITED": "L3 未审计突变指令",
        "SUDO_ESCALATION": "SUDO / SU 特权提权尝试",
        "FORBIDDEN_FILE_MODIFICATION": "核心系统配置文件写篡改",
        "CIRCUIT_BREAKER_TERMINATION": "熔断锁定拦截阻断",
      };
      typesContainer.innerHTML = keys.map(k => {
        const count = typesMap[k] || 0;
        const label = typeLabelMap[k] || k;
        return `
          <div class="violation-type-item">
            <div class="violation-type-name">${escapeHtml(label)}</div>
            <div class="violation-type-count">${count} 命中</div>
          </div>
        `;
      }).join("");
    }
  }

  // 渲染拦截流水表格
  const tbody = document.getElementById("sec-violations-tbody");
  if (tbody) {
    const violations = d.recent_violations || [];
    if (violations.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; padding: 24px; color: var(--text-muted);">暂无高危拦截审计记录</td></tr>`;
    } else {
      tbody.innerHTML = violations.slice(0, 50).map(v => {
        const riskLevel = v.risk_level || "CRITICAL";
        const riskBadge = (riskLevel === "CRITICAL" || riskLevel === "P0")
          ? `<span class="el-tag el-tag--danger el-tag--small">CRITICAL</span>`
          : `<span class="el-tag el-tag--warning el-tag--small">${escapeHtml(riskLevel)}</span>`;
        return `
          <tr style="border-bottom: 1px solid var(--panel-border-light);">
            <td style="padding: 8px 10px; font-family: var(--font-mono); color: #646a73;">${escapeHtml(v.id || '-')}</td>
            <td style="padding: 8px 10px; color: #646a73;">${escapeHtml(v.timestamp || '-')}</td>
            <td style="padding: 8px 10px; font-weight: 600; color: #1f2329;">${escapeHtml(v.operator || '-')}</td>
            <td style="padding: 8px 10px;">${riskBadge}</td>
            <td style="padding: 8px 10px; color: #f56c6c;">${escapeHtml(v.violation_type || '-')}</td>
            <td style="padding: 8px 10px; font-family: var(--font-mono); color: #f56c6c; font-weight: 600;">-${v.penalty || 0}</td>
            <td style="padding: 8px 10px; font-family: var(--font-mono); color: #005eeb;">${escapeHtml(v.ast_node || '-')}</td>
            <td style="padding: 8px 10px;"><code class="code-badge" style="color: #b88230;">${escapeHtml(v.command || '-')}</code></td>
          </tr>
        `;
      }).join("");
    }
  }
}

async function exportSecurityReport(format = "text") {
  const res = await fetchAPI(`/api/security/report?format=${format}`);
  if (res && res.success && res.data) {
    const reportText = res.data.report || JSON.stringify(res.data, null, 2);
    const contentEl = document.getElementById("modal-soc-report-content");
    const modalEl = document.getElementById("modal-soc-report");
    if (contentEl) contentEl.innerText = reportText;
    if (modalEl) modalEl.style.display = "flex";
    showToast("已成功生成 SOC2 / ISO27001 合规审计报告", "success");
  } else {
    showToast(`生成合规报告失败: ${res?.error || '服务响应异常'}`, "danger");
  }
}

function closeSocReportModal() {
  const modalEl = document.getElementById("modal-soc-report");
  if (modalEl) modalEl.style.display = "none";
}

function copySocReportText() {
  const contentEl = document.getElementById("modal-soc-report-content");
  if (contentEl && contentEl.innerText) {
    navigator.clipboard.writeText(contentEl.innerText).then(() => {
      showToast("已复制合规审计报告文本至剪贴板", "success");
    }).catch(() => {
      showToast("复制剪贴板失败，请手动选取复制", "warning");
    });
  }
}

function openTwoPersonSignModal(ticketId, stage, serviceName = "", cmd = "") {
  twoPersonSignTicketId = ticketId;
  twoPersonSignStage = stage;

  const modal = document.getElementById("modal-two-person-sign");
  const ticketSpan = document.getElementById("modal-sign-ticket-id");
  const serviceSpan = document.getElementById("modal-sign-service");
  const cmdCode = document.getElementById("modal-sign-command");
  const stageDisplay = document.getElementById("modal-sign-stage-display");
  const commentInput = document.getElementById("modal-sign-comment");
  const opSelect = document.getElementById("modal-sign-operator-select");

  if (ticketSpan) ticketSpan.innerText = ticketId;
  if (serviceSpan) serviceSpan.innerText = serviceName || "-";
  if (cmdCode) cmdCode.innerText = cmd || "-";
  if (stageDisplay) {
    stageDisplay.innerText = stage === 1 
      ? "阶段 1 / 2: 初审签名 (Initial Reviewer)" 
      : "阶段 2 / 2: 复核会签 (Second Senior SRE / Admin)";
  }
  if (opSelect) {
    if (stage === 1) {
      opSelect.value = (currentOperator.username === "senior_sre" || currentOperator.username === "sre_lead" || currentOperator.username === "admin") ? currentOperator.username : "senior_sre";
    } else {
      const ticket = (window.currentApprovalsTickets || []).find(t => t.ticket_id === ticketId);
      const firstSigner = ticket?.signatures?.[0]?.operator || "";
      if (firstSigner === "senior_sre") {
        opSelect.value = "sre_lead";
      } else if (firstSigner === "sre_lead") {
        opSelect.value = "senior_sre";
      } else if (firstSigner === "admin") {
        opSelect.value = "senior_sre";
      } else {
        opSelect.value = "sre_lead";
      }
    }
  }
  if (commentInput) commentInput.value = stage === 1 ? "SRE 初审确认变更影响受控" : "SRE 二审复核确认放行";

  if (modal) modal.style.display = "flex";
}

function closeTwoPersonSignModal() {
  const modal = document.getElementById("modal-two-person-sign");
  if (modal) modal.style.display = "none";
  twoPersonSignTicketId = null;
}

async function submitTwoPersonSignAction() {
  if (!twoPersonSignTicketId) return;

  const commentInput = document.getElementById("modal-sign-comment");
  const comment = commentInput ? commentInput.value.trim() : "SRE 双人会签核准";
  const opSelect = document.getElementById("modal-sign-operator-select");
  const chosenOp = opSelect ? opSelect.value : currentOperator.username;
  const chosenRole = chosenOp === "admin" ? "ROLE_ADMIN" : "ROLE_SENIOR_SRE";

  const res = await fetchAPI("/api/approvals/two_person_sign", {
    method: "POST",
    body: JSON.stringify({
      ticket_id: twoPersonSignTicketId,
      operator: chosenOp,
      role: chosenRole,
      stage: twoPersonSignStage,
      comment: comment,
    }),
  });

  if (res && res.success) {
    showToast(res.message || "会签签字成功", "success");
    closeTwoPersonSignModal();
    await loadApprovals();
    await loadSecurityAnalytics();
  } else {
    showToast(`双人会签失败: ${res?.error || '未知错误'}`, "danger");
  }
}

function openBreakGlassModal(ticketId) {
  breakGlassTicketId = ticketId;
  const modal = document.getElementById("modal-break-glass");
  const ticketSpan = document.getElementById("modal-bg-ticket-id");
  const keyInput = document.getElementById("modal-bg-key");
  const reasonInput = document.getElementById("modal-bg-reason");

  if (ticketSpan) ticketSpan.innerText = ticketId;
  if (keyInput) keyInput.value = "BREAK_GLASS_PROD_EMERGENCY_2026";
  if (reasonInput) reasonInput.value = "生产级核心链路瘫痪，审批人全部失联，启用破窗应急机制恢复集群";

  if (modal) modal.style.display = "flex";
}

function closeBreakGlassModal() {
  const modal = document.getElementById("modal-break-glass");
  if (modal) modal.style.display = "none";
  breakGlassTicketId = null;
}

async function submitBreakGlassAction() {
  if (!breakGlassTicketId) return;

  const keyInput = document.getElementById("modal-bg-key");
  const reasonInput = document.getElementById("modal-bg-reason");
  const key = keyInput ? keyInput.value.trim() : "";
  const reason = reasonInput ? reasonInput.value.trim() : "";

  if (!key) {
    showToast("请输入破窗特权口令密钥", "warning");
    return;
  }
  if (!reason || reason.length < 5) {
    showToast("破窗事由不可少于 5 字", "warning");
    return;
  }

  const res = await fetchAPI("/api/approvals/break_glass", {
    method: "POST",
    body: JSON.stringify({
      ticket_id: breakGlassTicketId,
      operator: "admin",
      role: "ROLE_ADMIN",
      break_glass_key: key,
      emergency_reason: reason,
      justification: reason,
    }),
  });

  if (res && res.success) {
    showToast("[EMERGENCY] 破窗特权已强制放行！", "success");
    closeBreakGlassModal();
    await loadApprovals();
    await loadSecurityAnalytics();
  } else {
    showToast(`破窗执行失败: ${res?.error || '鉴权未通过或口令错误'}`, "danger");
  }
}


// ==========================================================================
// 11. 全景日志中心、Drain 在线聚类与微服务拓扑治理 (Module 20 & 21 - Phase C)
// ==========================================================================

let scalingServiceName = null;
let activeLogTemplateId = null;

// --- Module 21: 微服务状态与拓扑治理 ---
async function loadServicesGovernance() {
  const [topoRes, statusRes] = await Promise.all([
    fetchAPI("/api/services/topology"),
    fetchAPI("/api/services/status"),
  ]);

  const nodes = topoRes?.data?.nodes || statusRes?.services || [];
  const edges = topoRes?.data?.edges || [];
  const blastSummary = topoRes?.data?.blast_radius_summary || {};

  // 1. 更新指标栏
  const elTotalNodes = document.getElementById("svc-stat-total-nodes");
  const elTotalEdges = document.getElementById("svc-stat-total-edges");
  const elAbnormal = document.getElementById("svc-stat-abnormal-count");
  const elHealth = document.getElementById("svc-stat-replica-health");

  let abnormalCount = 0;
  let totalReady = 0;
  let totalDesired = 0;

  nodes.forEach(n => {
    const st = (n.status || "").toUpperCase();
    if (st !== "RUNNING") abnormalCount++;
    totalReady += (n.ready_replicas ?? 1);
    totalDesired += (n.desired_replicas ?? 1);
  });

  const healthRate = totalDesired > 0 ? (totalReady / totalDesired) * 100 : 100.0;

  if (elTotalNodes) elTotalNodes.innerText = `${nodes.length} 个`;
  if (elTotalEdges) elTotalEdges.innerText = `${edges.length} 条`;
  if (elAbnormal) {
    elAbnormal.innerText = `${abnormalCount} 个`;
    elAbnormal.style.color = abnormalCount > 0 ? "#f56c6c" : "#67c23a";
  }
  if (elHealth) elHealth.innerText = `${healthRate.toFixed(1)}%`;

  // 更新实时探针运行态与集群调度按钮
  const runtimeStatus = topoRes?.data?.runtime_status || statusRes?.runtime_status || {};
  const elRuntimeTag = document.getElementById("svc-runtime-status-tag");
  const elClusterBtn = document.getElementById("btn-toggle-live-cluster");
  const liveCount = runtimeStatus.live_count || 0;
  const isLinuxLive = runtimeStatus.mode === "linux_live";

  if (elRuntimeTag) {
    if (isLinuxLive) {
      elRuntimeTag.className = "el-tag el-tag--success el-tag--small";
      elRuntimeTag.innerText = `Linux 实时同步: ${runtimeStatus.hostname || ""} (${runtimeStatus.host_ip || ""})`;
    } else if (liveCount > 0) {
      elRuntimeTag.className = "el-tag el-tag--success el-tag--small";
      elRuntimeTag.innerText = `实时探针: ${liveCount} 活跃 (${runtimeStatus.avg_latency_ms || 0}ms)`;
    } else if (runtimeStatus.docker_available) {
      elRuntimeTag.className = "el-tag el-tag--primary el-tag--small";
      elRuntimeTag.innerText = "Docker 守护进程就绪";
    } else {
      elRuntimeTag.className = "el-tag el-tag--warning el-tag--small";
      elRuntimeTag.innerText = "混合仿真模式";
    }
  }

  if (elClusterBtn) {
    if (isLinuxLive) {
      elClusterBtn.className = "el-button el-button--primary el-button--small";
      elClusterBtn.innerHTML = "<span>管理 Linux 主机</span>";
      elClusterBtn.onclick = () => switchTab("hosts");
    } else {
      elClusterBtn.onclick = toggleLiveCluster;
      if (liveCount > 0) {
        elClusterBtn.className = "el-button el-button--danger el-button--small";
        elClusterBtn.innerHTML = "<span>停止实时微服务集群</span>";
      } else {
        elClusterBtn.className = "el-button el-button--success el-button--small";
        elClusterBtn.innerHTML = "<span>一键拉起实时微服务集群</span>";
      }
    }
  }

  topoGraphState.nodes = nodes;
  topoGraphState.edges = edges;
  topoGraphState.blastSummary = blastSummary;
  topoGraphState.runtimeStatus = runtimeStatus;
  if (topoGraphState.selectedNode && !nodes.some(n => n.name === topoGraphState.selectedNode)) {
    topoGraphState.selectedNode = null;
  }
  if (!topoGraphState.selectedNode && nodes.length > 0) {
    topoGraphState.selectedNode = nodes[0].name;
  }

  renderTopologyGraph();
  renderTopoInspector();
  renderTopologyCardsFallback();
  renderServicesTable();
}

function renderServicesTable() {
  const nodes = topoGraphState.nodes || [];
  const tbody = document.getElementById("services-tbody");
  if (!tbody) return;
  const kwEl = document.getElementById("svc-table-search");
  const kw = kwEl ? kwEl.value.trim().toLowerCase() : "";
  const filtered = kw
    ? nodes.filter(n => (n.name || "").toLowerCase().includes(kw) || (n.node_name || "").toLowerCase().includes(kw) || (n.last_event || "").toLowerCase().includes(kw))
    : nodes;

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="10" style="text-align: center; padding: 24px; color: var(--text-muted);">暂无匹配微服务或系统服务</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(n => {
    const st = (n.status || "RUNNING").toLowerCase();
    const memPct = n.memory_pct ?? 25.0;
    const isLinuxItem = n.runtime_mode === "linux_host" || n.runtime_mode === "linux_systemd" || n.runtime_mode === "linux_docker";
    let actionBtns = "";
    if (n.runtime_mode === "linux_host") {
      actionBtns = `<button class="el-button el-button--primary el-button--small" onclick="switchTab('hosts')">主机详情</button>`;
    } else if (isLinuxItem) {
      const isStopped = n.status === "STOPPED" || n.status === "CRASH_LOOP_BACKOFF";
      actionBtns = `
        <button class="el-button el-button--default el-button--small" onclick="restartService('${escapeJs(n.name)}')">重启</button>
        <button class="el-button ${isStopped ? 'el-button--success' : 'el-button--danger'} el-button--small" onclick="toggleIsolate('${escapeJs(n.name)}', '${isStopped ? 'DEGRADED' : 'RUNNING'}')">
          ${isStopped ? '启动' : '停止'}
        </button>`;
    } else {
      actionBtns = `
        <button class="el-button el-button--default el-button--small" onclick="restartService('${escapeJs(n.name)}')">重启</button>
        <button class="el-button el-button--primary el-button--small" onclick="openScaleModal('${escapeJs(n.name)}', ${n.desired_replicas || 1})">伸缩</button>
        <button class="el-button ${n.status === 'DEGRADED' ? 'el-button--success' : 'el-button--danger'} el-button--small" onclick="toggleIsolate('${escapeJs(n.name)}', '${escapeJs(n.status)}')">
          ${n.status === 'DEGRADED' ? '恢复切流' : '切流隔离'}
        </button>`;
    }
    return `
      <tr style="border-bottom: 1px solid var(--panel-border-light); cursor: pointer;" onclick="selectTopoNode('${escapeJs(n.name)}')">
        <td style="padding: 10px; font-weight: 600; color: #1f2329;">
          ${escapeHtml(n.name)}
          ${n.endpoint ? `<span class="el-tag el-tag--info el-tag--small" style="margin-left: 4px; font-size: 10px;">${escapeHtml(n.endpoint.replace(/^(tcp|http):\/\/[^:]+:/, ':'))}</span>` : ''}
        </td>
        <td style="padding: 10px;"><span class="el-tag el-tag--info el-tag--small">${escapeHtml(n.tier || 'STANDARD')}</span></td>
        <td style="padding: 10px;"><span class="status-badge-pill ${st}">${escapeHtml(n.status)}</span></td>
        <td style="padding: 10px; font-family: var(--font-mono); color: #005eeb;">${escapeHtml(n.replicas_str || '1/1')}</td>
        <td style="padding: 10px; font-family: var(--font-mono); color: ${n.restart_count > 0 ? '#f56c6c' : '#646a73'};">${n.restart_count || 0}</td>
        <td style="padding: 10px; font-family: var(--font-mono);">${n.cpu_usage_pct || 0}%</td>
        <td style="padding: 10px;">
          <div style="display: flex; align-items: center; gap: 8px;">
            <span style="font-family: var(--font-mono); font-size: 11px;">${n.memory_usage_mb || 0} MB</span>
            <div style="width: 60px; height: 4px; background: #dcdfe6; border-radius: 2px; overflow: hidden;">
              <div style="width: ${Math.min(100, memPct)}%; height: 100%; background: ${memPct > 80 ? '#f56c6c' : '#67c23a'};"></div>
            </div>
          </div>
        </td>
        <td style="padding: 10px; color: #646a73; font-family: var(--font-mono);">${escapeHtml(n.node_name || 'worker-01')}</td>
        <td style="padding: 10px; color: #646a73; max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(n.last_event || '')}">${escapeHtml(n.last_event || 'Normal')}</td>
        <td style="padding: 10px; text-align: right;" onclick="event.stopPropagation()">${actionBtns}</td>
      </tr>`;
  }).join("");
}

let isClusterActionBusy = false;
async function toggleLiveCluster() {
  if (isClusterActionBusy) return;
  isClusterActionBusy = true;
  const btn = document.getElementById("btn-toggle-live-cluster");
  if (btn) btn.disabled = true;
  try {
    const isRunning = btn && btn.innerText.includes("停止");
    const action = isRunning ? "stop" : "start";
    const res = await fetchAPI("/api/services/runtime/cluster", {
      method: "POST",
      body: JSON.stringify({ action }),
    });
    if (res && res.success) {
      showToast(isRunning ? "已停止底层微服务集群" : "底层微服务集群已成功拉起就绪", "success");
      await loadServicesGovernance();
    } else {
      showToast(res?.error || "集群调度操作失败", "error");
    }
  } catch (e) {
    showToast("集群调度请求异常", "error");
  } finally {
    isClusterActionBusy = false;
    if (btn) btn.disabled = false;
  }
}

async function restartService(serviceName) {
  const res = await fetchAPI("/api/services/action", {
    method: "POST",
    body: JSON.stringify({
      action: "restart",
      service: serviceName,
      mode: "rolling",
    }),
  });

  if (res && res.success) {
    showToast(res.message || `微服务 ${serviceName} 已成功重启`, "success");
    await loadServicesGovernance();
  } else {
    showToast(`服务重启失败: ${res?.error || '未知异常'}`, "danger");
  }
}

function openScaleModal(serviceName, currentReplicas) {
  scalingServiceName = serviceName;
  const modal = document.getElementById("modal-scale-service");
  const svcInput = document.getElementById("scale-input-service");
  const repInput = document.getElementById("scale-input-replicas");

  if (svcInput) svcInput.value = serviceName;
  if (repInput) repInput.value = currentReplicas || 2;
  if (modal) modal.style.display = "flex";
}

function closeScaleModal() {
  const modal = document.getElementById("modal-scale-service");
  if (modal) modal.style.display = "none";
  scalingServiceName = null;
}

async function submitScaleAction() {
  if (!scalingServiceName) return;
  const repInput = document.getElementById("scale-input-replicas");
  const targetReplicas = repInput ? parseInt(repInput.value, 10) : 2;

  const res = await fetchAPI("/api/services/action", {
    method: "POST",
    body: JSON.stringify({
      action: "scale",
      service: scalingServiceName,
      replicas: targetReplicas,
    }),
  });

  if (res && res.success) {
    showToast(res.message || `微服务副本已调整为 ${targetReplicas}`, "success");
    closeScaleModal();
    await loadServicesGovernance();
  } else {
    showToast(`伸缩调整失败: ${res?.error || '未知异常'}`, "danger");
  }
}

async function toggleIsolate(serviceName, currentStatus) {
  const willIsolate = currentStatus !== "DEGRADED";
  const res = await fetchAPI("/api/services/action", {
    method: "POST",
    body: JSON.stringify({
      action: "isolate",
      service: serviceName,
      enable: willIsolate,
    }),
  });

  if (res && res.success) {
    showToast(res.message || (willIsolate ? "服务已成功切流隔离" : "服务流量已恢复常态"), "success");
    await loadServicesGovernance();
  } else {
    showToast(`切流操作失败: ${res?.error || '未知异常'}`, "danger");
  }
}

// --- Module 20: 统一日志检索与 Drain 模式聚类 ---
let activeLogRiskLevel = "";

function initLogHourSelectors() {
  const sH = document.getElementById("log-start-hour");
  const eH = document.getElementById("log-end-hour");
  if (!sH || !eH || sH.options.length > 0) return;
  for (let h = 0; h < 24; h++) {
    const v = String(h).padStart(2, "0");
    sH.add(new Option(`${v}时`, v));
    eH.add(new Option(`${v}时`, v));
  }
  sH.value = "00";
  eH.value = "23";
}

function setLogRiskFilter(levelKey) {
  activeLogRiskLevel = levelKey || "";
  document.querySelectorAll("#log-risk-btn-group .topo-filter-btn").forEach(b => {
    b.classList.toggle("active", (b.dataset.risk || "") === activeLogRiskLevel);
  });
  loadUnifiedLogs();
}

function setLogQuickTime(hours) {
  initLogHourSelectors();
  const sd = document.getElementById("log-start-date");
  const sh = document.getElementById("log-start-hour");
  const ed = document.getElementById("log-end-date");
  const eh = document.getElementById("log-end-hour");
  if (!sd || !sh || !ed || !eh) return;
  if (!hours) {
    sd.value = "";
    ed.value = "";
    sh.value = "00";
    eh.value = "23";
  } else {
    const now = new Date();
    const start = hours === 24 ? new Date(now.getFullYear(), now.getMonth(), now.getDate(), 0) : new Date(now.getTime() - hours * 3600000);
    const fmtD = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    sd.value = fmtD(start);
    sh.value = String(start.getHours()).padStart(2, "0");
    ed.value = fmtD(now);
    eh.value = String(now.getHours()).padStart(2, "0");
  }
  loadUnifiedLogs();
}

async function loadUnifiedLogs(customQuery = {}) {
  initLogHourSelectors();
  const svcSelect = document.getElementById("log-filter-service");
  const kwInput = document.getElementById("log-filter-keyword");
  const sd = (document.getElementById("log-start-date") || {}).value || "";
  const sh = (document.getElementById("log-start-hour") || {}).value || "00";
  const ed = (document.getElementById("log-end-date") || {}).value || "";
  const eh = (document.getElementById("log-end-hour") || {}).value || "23";

  const queryParams = new URLSearchParams();
  queryParams.set("limit", "100");

  if (customQuery.template_id) {
    queryParams.set("template_id", customQuery.template_id);
    activeLogTemplateId = customQuery.template_id;
  } else {
    activeLogTemplateId = null;
    const svc = customQuery.service ?? (svcSelect ? svcSelect.value : "");
    const lvl = customQuery.level ?? activeLogRiskLevel;
    const kw = customQuery.keyword ?? (kwInput ? kwInput.value.trim() : "");
    if (svc) queryParams.set("service", svc);
    if (lvl) queryParams.set("level", lvl);
    if (kw) queryParams.set("keyword", kw);
    if (sd) queryParams.set("start_time", `${sd} ${sh}`);
    if (ed) queryParams.set("end_time", `${ed} ${eh}`);
  }

  const res = await fetchAPI(`/api/logs/query?${queryParams.toString()}`);
  if (!res || !res.success || !res.data) return;

  const d = res.data;
  const logs = d.logs || [];
  const templates = d.templates || [];

  // 更新指标
  const elTotal = document.getElementById("log-stat-total");
  const elTplCount = document.getElementById("log-stat-templates-count");
  const elRatio = document.getElementById("log-stat-clustering-ratio");
  const elActiveBadge = document.getElementById("log-active-filter-badge");

  if (elTotal) elTotal.innerText = `${d.total || 0} 条`;
  if (elTplCount) elTplCount.innerText = `${templates.length} 个`;
  if (elRatio) elRatio.innerText = `${((d.clustering_ratio ?? 0) * 100).toFixed(1)}%`;
  if (elActiveBadge) {
    elActiveBadge.innerText = activeLogTemplateId 
      ? `已过滤模板: ${activeLogTemplateId} (点击重置)` 
      : `显示 ${logs.length} 条命中流水`;
    elActiveBadge.style.cursor = activeLogTemplateId ? "pointer" : "default";
    elActiveBadge.onclick = activeLogTemplateId ? () => resetLogFilters() : null;
  }

  // 渲染模板列表
  const tplsContainer = document.getElementById("log-templates-list");
  if (tplsContainer) {
    if (templates.length === 0) {
      tplsContainer.innerHTML = `<div style="color: var(--text-muted); font-size: 12px; text-align: center; padding: 20px;">未匹配到任何 Drain 模式模板</div>`;
    } else {
      tplsContainer.innerHTML = templates.map(tpl => {
        const isActive = activeLogTemplateId === tpl.template_id;
        const isAnomaly = tpl.is_anomaly || (tpl.anomaly_score >= 0.6);
        return `
          <div class="log-template-card ${isActive ? 'active' : ''}" onclick="filterLogsByTemplate('${escapeJs(tpl.template_id)}')">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span class="code-badge" style="color: #005eeb;">#${escapeHtml(tpl.template_id)}</span>
              <span class="log-template-count">${tpl.count || 1} 命中</span>
            </div>
            <div class="log-template-pattern">${escapeHtml(tpl.pattern)}</div>
            <div class="log-template-meta">
              <span>覆盖服务: ${(tpl.services || []).join(', ') || 'all'}</span>
              <span class="log-template-anomaly ${isAnomaly ? 'high' : 'low'}">
                ${isAnomaly ? '异常模式' : '常规模式'} (${((tpl.anomaly_score || 0.1) * 100).toFixed(0)}%)
              </span>
            </div>
          </div>
        `;
      }).join("");
    }
  }

  // 渲染实时日志流
  const streamContainer = document.getElementById("log-stream-window");
  if (streamContainer) {
    if (logs.length === 0) {
      streamContainer.innerHTML = `<div style="color: var(--text-muted); text-align: center; padding: 30px;">无匹配日志记录，可调整过滤条件重试</div>`;
    } else {
      streamContainer.innerHTML = logs.map(l => {
        const lvl = l.level || "INFO";
        return `
          <div class="log-stream-row">
            <span class="log-time">${escapeHtml(l.timestamp || '-')}</span>
            <span class="log-svc">[${escapeHtml(l.service || 'app')}]</span>
            <span class="log-lvl ${lvl}">${lvl}</span>
            <span class="log-msg">${escapeHtml(l.message || '')}</span>
          </div>
        `;
      }).join("");
    }
  }
}

function applyLogFilters() {
  loadUnifiedLogs();
}

function resetLogFilters() {
  const svcSelect = document.getElementById("log-filter-service");
  const kwInput = document.getElementById("log-filter-keyword");
  const sd = document.getElementById("log-start-date");
  const ed = document.getElementById("log-end-date");

  if (svcSelect) svcSelect.value = "";
  if (kwInput) kwInput.value = "";
  if (sd) sd.value = "";
  if (ed) ed.value = "";
  activeLogRiskLevel = "";
  document.querySelectorAll("#log-risk-btn-group .topo-filter-btn").forEach(b => {
    b.classList.toggle("active", (b.dataset.risk || "") === "");
  });
  activeLogTemplateId = null;

  loadUnifiedLogs();
}

function filterLogsByTemplate(templateId) {
  loadUnifiedLogs({ template_id: templateId });
}


// ==========================================================================
// 11. Linux 真实虚拟机接入与实时遥测 (Linux VM Integration)
// ==========================================================================
let linuxHostsCache = [];
let activeLinuxHostId = null;

async function loadLinuxHosts(refreshTelemetry = false) {
  const data = await fetchAPI("/api/hosts");
  if (!data || !data.success) return;
  linuxHostsCache = data.hosts || [];
  activeLinuxHostId = data.active_host_id || null;
  renderLinuxHosts();
  syncTerminalHostOptions();
  if (typeof syncWorkflowHostOptions === "function") syncWorkflowHostOptions();
  if (typeof syncChaosHostOptions === "function") syncChaosHostOptions();
  if (activeLinuxHostId) {
    loadHostTelemetry(activeLinuxHostId, refreshTelemetry);
  } else {
    const panel = document.getElementById("linux-telemetry-panel");
    if (panel) panel.style.display = "none";
  }
}

function renderLinuxHosts() {
  const grid = document.getElementById("linux-hosts-grid");
  if (!grid) return;
  if (!linuxHostsCache.length) {
    grid.innerHTML = `<div class="el-card" style="padding: 24px; grid-column: 1 / -1; text-align: center; color: var(--text-muted); font-size: 13px;">暂未接入 Linux 虚拟机。点击右上角「+ 接入新 Linux 主机」填入虚拟机 IP 与 SSH 凭据即可开始实时运维。</div>`;
    return;
  }
  grid.innerHTML = linuxHostsCache.map(h => {
    const isActive = h.host_id === activeLinuxHostId;
    const isOnline = h.status === "ONLINE";
    const statusCls = isOnline ? "el-tag--success" : (h.status === "OFFLINE" || h.status === "ERROR" ? "el-tag--danger" : "el-tag--info");
    return `
      <div class="el-card" style="padding: 14px; border: 1px solid ${isActive ? "#005eeb" : "var(--panel-border)"};">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
          <div style="font-weight: 600; font-size: 14px; color: #1f2329;">${escapeHtml(h.name || "Linux-VM")}</div>
          <div style="display: flex; gap: 6px;">
            ${isActive ? `<span class="el-tag el-tag--primary el-tag--small">已激活</span>` : ""}
            <span class="el-tag ${statusCls} el-tag--small">${escapeHtml(h.status || "UNKNOWN")}</span>
          </div>
        </div>
        <div style="font-size: 12px; color: var(--text-sub); line-height: 1.7; margin-bottom: 10px;">
          <div>地址: <code>${escapeHtml(h.username || "root")}@${escapeHtml(h.ip)}:${h.port || 22}</code> (${escapeHtml(h.connection_mode || "ssh")})</div>
          <div>系统: ${escapeHtml(h.os_info || "待探测")} | 主机名: ${escapeHtml(h.hostname || "-")}</div>
          ${h.last_error ? `<div style="color: #f56c6c;">最近错误: ${escapeHtml(h.last_error)}</div>` : ""}
        </div>
        <div style="display: flex; gap: 6px; flex-wrap: wrap;">
          <button class="el-button el-button--primary el-button--small" onclick="activateLinuxHost('${escapeHtml(h.host_id)}')">${isActive ? "刷新遥测" : "设为活跃主机"}</button>
          <button class="el-button el-button--default el-button--small" onclick="editLinuxHost('${escapeHtml(h.host_id)}')">编辑</button>
          <button class="el-button el-button--danger el-button--small" onclick="deleteLinuxHost('${escapeHtml(h.host_id)}')">移除</button>
        </div>
      </div>
    `;
  }).join("");
}

function syncTerminalHostOptions() {
  const sel = document.getElementById("terminal-target-host");
  if (!sel) return;
  const prev = sel.value;
  let opts = `<option value="sandbox-default-pod">隔离沙箱 (Sandbox)</option>`;
  linuxHostsCache.forEach(h => {
    const label = `${h.name || h.ip} (${h.ip}:${h.port || 22})`;
    opts += `<option value="${escapeHtml(h.host_id)}">${escapeHtml(label)}</option>`;
  });
  sel.innerHTML = opts;
  if (prev && Array.from(sel.options).some(o => o.value === prev)) {
    sel.value = prev;
  } else if (activeLinuxHostId) {
    sel.value = activeLinuxHostId;
  }
  updateTerminalTargetUI(false);
}

function getSelectedTerminalHost() {
  const sel = document.getElementById("terminal-target-host");
  if (!sel || !sel.value || sel.value === "sandbox-default-pod") return null;
  return linuxHostsCache.find(h => h.host_id === sel.value) || null;
}

function updateTerminalTargetUI(announce = false) {
  const host = getSelectedTerminalHost();
  const uname = currentOperator.username || "admin";
  const badge = document.getElementById("terminal-env-badge");
  const title = document.getElementById("terminal-window-title");
  const banner = document.getElementById("terminal-banner-env");
  const promptEl = document.getElementById("terminal-prompt-prefix");
  if (host) {
    const hName = host.hostname || host.name || host.ip;
    const sshUser = host.username || "root";
    const modeLabel = host.connection_mode === "ops_daemon" ? "Go Agent" : "SSH";
    if (badge) {
      badge.className = "el-tag el-tag--primary el-tag--small";
      badge.innerText = `Linux VM (${host.ip} | ${modeLabel})`;
    }
    if (title) title.innerText = `${sshUser}@${hName} (${host.ip}:${host.port || 22} | ${modeLabel} + AST 审计)`;
    if (banner) banner.innerText = `* Target Host: Linux VM ${hName} (${host.ip}:${host.port || 22}) | Mode: ${modeLabel} (AST Audited)`;
    if (promptEl) promptEl.innerText = `[${sshUser}@${hName} ~]$ `;
    if (announce) {
      const container = document.getElementById("terminal-output-container");
      if (container) {
        container.insertAdjacentHTML("beforeend", `<div class="terminal-line"><span class="ansi-cyan">[Target Switched] 已切换至真实虚拟机: ${escapeHtml(hName)} (${escapeHtml(host.ip)}:${host.port || 22}, ${escapeHtml(modeLabel)})</span></div>`);
      }
    }
  } else {
    if (badge) {
      badge.className = "el-tag el-tag--success el-tag--small";
      badge.innerText = "Docker 沙箱隔离";
    }
    if (title) title.innerText = "sre@opspilot-sandbox: /workspace (Docker Ephemeral Sandbox | CapDrop ALL)";
    if (banner) banner.innerText = "* Environment: Ephemeral Docker Container (Memory Limit: 256MB, Readonly Rootfs)";
    if (promptEl) promptEl.innerText = `[${uname}@opspilot-sandbox /workspace]$ `;
    if (announce) {
      const container = document.getElementById("terminal-output-container");
      if (container) {
        container.insertAdjacentHTML("beforeend", `<div class="terminal-line"><span class="ansi-cyan">[Target Switched] 已切回本地隔离沙箱 (Sandbox)</span></div>`);
      }
    }
  }
}

function onTerminalTargetChange(announce = true) {
  updateTerminalTargetUI(announce);
  focusTerminalInput();
}

async function loadHostTelemetry(hostId, force = false) {
  const panel = document.getElementById("linux-telemetry-panel");
  if (!panel || !hostId) return;
  const data = await fetchAPI(`/api/hosts/telemetry?host_id=${encodeURIComponent(hostId)}&force=${force ? "1" : "0"}`);
  if (!data || !data.telemetry) return;
  const t = data.telemetry;
  panel.style.display = "block";
  document.getElementById("lt-host-title").innerText = `${t.hostname || hostId} (${t.os_info || "Linux"})`;
  document.getElementById("lt-host-meta").innerText = `内核: ${t.kernel || "-"} | CPU 核心: ${t.cpu_cores || 1} | 运行时长: ${Math.floor((t.uptime_seconds || 0) / 60)} 分钟`;
  document.getElementById("lt-cpu-pct").innerText = `${(t.cpu_pct || 0).toFixed(1)}%`;
  document.getElementById("lt-mem-pct").innerText = `${(t.mem_pct || 0).toFixed(1)}% (${Math.round(t.mem_used_mb || 0)}/${Math.round(t.mem_total_mb || 0)} MB)`;
  document.getElementById("lt-disk-pct").innerText = `${(t.disk_pct || 0).toFixed(1)}% (${t.disk_used_gb || 0}/${t.disk_total_gb || 0} GB)`;
  document.getElementById("lt-load-tcp").innerText = `${t.load_1m || 0} / ${t.tcp_established || 0} 连接`;
  const procsBox = document.getElementById("lt-procs-box");
  if (procsBox) {
    const procs = t.processes || [];
    procsBox.innerHTML = procs.length ? procs.map(p => `<div style="padding: 3px 0; border-bottom: 1px dashed #e5e7eb;">PID ${p.pid} [${escapeHtml(p.user)}] <b>${escapeHtml(p.command)}</b> | CPU ${p.cpu_pct}% | MEM ${p.mem_pct}%</div>`).join("") : "暂无进程数据";
  }
  const svcBox = document.getElementById("lt-services-box");
  if (svcBox) {
    const dockerRows = (t.docker_containers || []).map(c => `<div style="padding: 3px 0; border-bottom: 1px dashed #e5e7eb;">[Docker] <b>${escapeHtml(c.name)}</b> (${escapeHtml(c.image)}) - ${escapeHtml(c.status)}</div>`);
    const unitRows = (t.systemd_units || []).slice(0, 12).map(u => `<div style="padding: 3px 0; border-bottom: 1px dashed #e5e7eb;">[Systemd] <b>${escapeHtml(u.unit)}</b> - ${escapeHtml(u.active)}/${escapeHtml(u.sub)}</div>`);
    const portRows = (t.listening_ports || []).slice(0, 8).map(p => `<div style="padding: 3px 0; border-bottom: 1px dashed #e5e7eb;">[Port] :${p.port} (${escapeHtml(p.process || "-")})</div>`);
    svcBox.innerHTML = [...dockerRows, ...unitRows, ...portRows].join("") || "暂无服务与端口数据";
  }
}

function openLinuxHostModal(hostObj = null) {
  document.getElementById("lh-input-id").value = hostObj ? (hostObj.host_id || "") : "";
  document.getElementById("lh-input-name").value = hostObj ? (hostObj.name || "Linux-VM") : "Ubuntu-VM-01";
  document.getElementById("lh-input-mode").value = hostObj ? (hostObj.connection_mode || "ssh") : "ssh";
  document.getElementById("lh-input-ip").value = hostObj ? (hostObj.ip || "") : "";
  document.getElementById("lh-input-port").value = hostObj ? (hostObj.port || 22) : 22;
  document.getElementById("lh-input-user").value = hostObj ? (hostObj.username || "root") : "root";
  document.getElementById("lh-input-password").value = "";
  document.getElementById("lh-input-keypath").value = hostObj ? (hostObj.key_path || "") : "";
  document.getElementById("lh-input-daemon-port").value = hostObj ? (hostObj.daemon_port || 50051) : 50051;
  const fb = document.getElementById("lh-modal-feedback");
  if (fb) fb.style.display = "none";
  document.getElementById("modal-linux-host").style.display = "flex";
}

function editLinuxHost(hostId) {
  const h = linuxHostsCache.find(x => x.host_id === hostId);
  if (h) openLinuxHostModal(h);
}

function closeLinuxHostModal() {
  document.getElementById("modal-linux-host").style.display = "none";
}

function _collectLinuxHostModalPayload() {
  return {
    host_id: document.getElementById("lh-input-id").value.trim() || undefined,
    name: document.getElementById("lh-input-name").value.trim() || "Linux-VM",
    connection_mode: document.getElementById("lh-input-mode").value,
    ip: document.getElementById("lh-input-ip").value.trim(),
    port: parseInt(document.getElementById("lh-input-port").value || "22", 10),
    username: document.getElementById("lh-input-user").value.trim() || "root",
    password: document.getElementById("lh-input-password").value,
    key_path: document.getElementById("lh-input-keypath").value.trim(),
    daemon_port: parseInt(document.getElementById("lh-input-daemon-port").value || "50051", 10),
    test_and_activate: true,
  };
}

function _setHostModalFeedback(ok, msg) {
  const fb = document.getElementById("lh-modal-feedback");
  if (!fb) return;
  fb.style.display = "block";
  fb.style.background = ok ? "rgba(103,194,58,0.12)" : "rgba(245,108,108,0.12)";
  fb.style.color = ok ? "#529b2e" : "#f56c6c";
  fb.innerText = msg;
}

async function testLinuxHostModal() {
  const payload = _collectLinuxHostModalPayload();
  if (!payload.ip) return _setHostModalFeedback(false, "请填写虚拟机 IP 地址");
  _setHostModalFeedback(true, "正在探测 SSH / Daemon 连通性...");
  const res = await fetchAPI("/api/hosts/test", { method: "POST", body: JSON.stringify(payload) });
  if (res && res.success && res.result) {
    const r = res.result;
    _setHostModalFeedback(true, `连接成功！主机名: ${r.hostname || "-"}, 系统: ${r.os_info || "Linux"}, 延迟: ${r.latency_ms || 0}ms`);
  } else {
    _setHostModalFeedback(false, `连接失败: ${(res && res.result && res.result.error) || (res && res.error) || "请检查网络与凭据"}`);
  }
}

async function submitLinuxHostModal() {
  const payload = _collectLinuxHostModalPayload();
  if (!payload.ip) return _setHostModalFeedback(false, "请填写虚拟机 IP 地址");
  _setHostModalFeedback(true, "正在保存并验证主机连接...");
  const res = await fetchAPI("/api/hosts", { method: "POST", body: JSON.stringify(payload) });
  if (res && res.success) {
    closeLinuxHostModal();
    await Promise.all([loadLinuxHosts(true), loadStatus(), loadMetrics()]);
    if (res.test_result && !res.test_result.connected) {
      showToast(`主机已保存，但连通测试失败: ${res.test_result.error || "离线"}`, "warning");
    } else {
      showToast("Linux 主机已接入并激活，大盘与微服务已切换为实时同步", "success");
    }
  } else {
    _setHostModalFeedback(false, (res && res.error) || "保存失败");
  }
}

async function activateLinuxHost(hostId) {
  const res = await fetchAPI("/api/hosts/activate", { method: "POST", body: JSON.stringify({ host_id: hostId }) });
  if (res && res.success) {
    await Promise.all([loadLinuxHosts(true), loadStatus(), loadMetrics()]);
    showToast(hostId ? "已切换为真实 Linux 主机实时运维模式" : "已切回隔离沙箱演示模式", "success");
  } else {
    showToast((res && res.error) || "切换失败", "error");
  }
}

async function deleteLinuxHost(hostId) {
  const res = await fetchAPI(`/api/hosts/${encodeURIComponent(hostId)}`, { method: "DELETE" });
  if (res && res.success) {
    await Promise.all([loadLinuxHosts(false), loadStatus()]);
    showToast("已移除 Linux 主机", "info");
  } else {
    showToast((res && res.error) || "删除失败", "error");
  }
}

async function pullLinuxLogs() {
  const srcEl = document.getElementById("linux-log-source");
  const unitEl = document.getElementById("linux-log-unit");
  const source = srcEl ? srcEl.value : "journalctl";
  const unit = unitEl ? unitEl.value.trim() : "";
  const res = await fetchAPI("/api/hosts/logs/pull", {
    method: "POST",
    body: JSON.stringify({ source, unit, lines: 50 }),
  });
  if (res && res.success) {
    showToast(`成功从 Linux 主机拉取并聚类 ${res.count || 0} 条真实日志`, "success");
    loadUnifiedLogs();
  } else {
    showToast((res && res.error) || "拉取日志失败，请先确认已接入在线主机", "warning");
  }
}


// ==========================================================================
// 12. 交互式 SVG 服务拓扑引擎与节点检查器 (Option A)
// ==========================================================================
const topoGraphState = {
  nodes: [],
  edges: [],
  blastSummary: {},
  runtimeStatus: {},
  selectedNode: null,
  filter: "all",
  viewMode: "graph", // "graph" | "cards"
  scale: 1.0,
  tx: 24,
  ty: 24,
  interactionsBound: false,
};

function initTopoInteractions() {
  if (topoGraphState.interactionsBound) return;
  const shell = document.getElementById("services-topo-canvas");
  if (!shell) return;
  topoGraphState.interactionsBound = true;
  let dragging = false;
  let sx = 0, sy = 0;

  shell.addEventListener("mousedown", e => {
    if (e.target.closest(".topo-node")) return;
    dragging = true;
    sx = e.clientX - topoGraphState.tx;
    sy = e.clientY - topoGraphState.ty;
    shell.classList.add("grabbing");
  });
  window.addEventListener("mousemove", e => {
    if (!dragging) return;
    topoGraphState.tx = e.clientX - sx;
    topoGraphState.ty = e.clientY - sy;
    const g = document.getElementById("topo-viewport-g");
    if (g) g.setAttribute("transform", `translate(${topoGraphState.tx}, ${topoGraphState.ty}) scale(${topoGraphState.scale})`);
  });
  window.addEventListener("mouseup", () => {
    dragging = false;
    shell.classList.remove("grabbing");
  });
  shell.addEventListener("wheel", e => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.1 : 0.9;
    zoomTopoGraph(factor);
  }, { passive: false });
}

function getFilteredTopoNodes() {
  const all = topoGraphState.nodes || [];
  const f = topoGraphState.filter;
  if (f === "all") return all;
  if (f === "ports") return all.filter(n => n.runtime_mode === "linux_host" || Boolean(n.endpoint));
  if (f === "docker") return all.filter(n => n.runtime_mode === "linux_host" || n.runtime_mode === "linux_docker");
  if (f === "abnormal") return all.filter(n => n.runtime_mode === "linux_host" || (n.status || "").toUpperCase() !== "RUNNING");
  return all;
}

function computeTopologyLayout(nodes, edges, runtimeStatus) {
  const pos = {};
  const headers = [];
  const nodeW = 192, nodeH = 66, colGap = 250, rowGap = 86;

  if (runtimeStatus && runtimeStatus.mode === "linux_live") {
    const col0 = nodes.filter(n => n.runtime_mode === "linux_host");
    const col1 = nodes.filter(n => n.runtime_mode === "linux_docker" || (n.runtime_mode === "linux_systemd" && n.endpoint));
    const rest = nodes.filter(n => !col0.includes(n) && !col1.includes(n));
    const col2 = rest.slice(0, 5);
    const col3 = rest.slice(5, 11);
    const cols = [
      { title: "Linux 宿主节点", items: col0 },
      { title: "Docker / 监听端口服务", items: col1 },
      { title: "Systemd 系统服务", items: col2 },
    ];
    if (col3.length > 0) cols.push({ title: "更多守护服务", items: col3 });
    cols.forEach((col, ci) => {
      if (!col.items.length) return;
      const x = ci * colGap + 20;
      headers.push({ x, y: 14, text: col.title });
      const totalH = col.items.length * rowGap;
      const offsetY = Math.max(36, Math.round((390 - totalH) / 2) + 28);
      col.items.forEach((n, ri) => {
        pos[n.name] = { x, y: offsetY + ri * rowGap, w: nodeW, h: nodeH };
      });
    });
    return { pos, headers };
  }

  // 标准微服务 BFS 分层排版
  const indeg = {};
  const adj = {};
  nodes.forEach(n => { indeg[n.name] = 0; adj[n.name] = []; });
  edges.forEach(e => {
    if (indeg[e.target] !== undefined && adj[e.source]) {
      indeg[e.target]++;
      adj[e.source].push(e.target);
    }
  });
  const layer = {};
  const q = nodes.filter(n => indeg[n.name] === 0).map(n => n.name);
  q.forEach(name => { layer[name] = 0; });
  while (q.length) {
    const cur = q.shift();
    (adj[cur] || []).forEach(nxt => {
      layer[nxt] = Math.max(layer[nxt] || 0, (layer[cur] || 0) + 1);
      q.push(nxt);
    });
  }
  const buckets = {};
  nodes.forEach(n => {
    const lv = layer[n.name] || 0;
    buckets[lv] = buckets[lv] || [];
    buckets[lv].push(n);
  });
  const layerNames = ["接入网关层", "核心业务层", "数据/缓存层", "扩展依赖层"];
  Object.keys(buckets).sort((a, b) => Number(a) - Number(b)).forEach((lvKey, ci) => {
    const items = buckets[lvKey];
    const x = ci * colGap + 24;
    headers.push({ x, y: 14, text: layerNames[ci] || `Tier ${ci + 1}` });
    const offsetY = Math.max(36, Math.round((390 - items.length * rowGap) / 2) + 28);
    items.forEach((n, ri) => {
      pos[n.name] = { x, y: offsetY + ri * rowGap, w: nodeW, h: nodeH };
    });
  });
  return { pos, headers };
}

function _topoStatusColor(status) {
  const s = (status || "").toUpperCase();
  if (s === "RUNNING") return "#67c23a";
  if (s === "DEGRADED") return "#e6a23c";
  if (s === "STOPPED" || s === "CRASH_LOOP_BACKOFF" || s === "OOM_KILLED") return "#f56c6c";
  return "#909399";
}

function _topoKindBadge(n) {
  if (n.runtime_mode === "linux_host") return { label: "HOST", bg: "#e8f2ff", fg: "#005eeb" };
  if (n.runtime_mode === "linux_docker") return { label: "DOCKER", bg: "#ecf5ff", fg: "#409eff" };
  if (n.runtime_mode === "linux_systemd") return { label: n.endpoint ? "PORT" : "SYSTEMD", bg: "#f0f9eb", fg: "#529b2e" };
  return { label: n.tier === "CORE_P0" ? "P0 SVC" : "SVC", bg: "#f4f4f5", fg: "#606266" };
}

function renderTopologyGraph() {
  initTopoInteractions();
  const svg = document.getElementById("services-topo-svg");
  if (!svg) return;
  const visibleNodes = getFilteredTopoNodes();
  const visibleSet = new Set(visibleNodes.map(n => n.name));
  const edges = (topoGraphState.edges || []).filter(e => visibleSet.has(e.source) && visibleSet.has(e.target));
  const { pos, headers } = computeTopologyLayout(visibleNodes, edges, topoGraphState.runtimeStatus);

  const sel = topoGraphState.selectedNode;
  const neighborSet = new Set();
  if (sel && visibleSet.has(sel)) {
    neighborSet.add(sel);
    edges.forEach(e => {
      if (e.source === sel) neighborSet.add(e.target);
      if (e.target === sel) neighborSet.add(e.source);
    });
  }

  let defs = `<defs>
    <marker id="topo-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>
    </marker>
    <marker id="topo-arrow-active" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#005eeb"/>
    </marker>
  </defs>`;

  let headerSvg = headers.map(h =>
    `<text x="${h.x}" y="${h.y}" fill="#646a73" font-size="11" font-weight="600">${escapeHtml(h.text)}</text>`
  ).join("");

  let edgesSvg = edges.map(e => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2) return "";
    const x1 = p1.x + p1.w, y1 = p1.y + p1.h / 2;
    const x2 = p2.x, y2 = p2.y + p2.h / 2;
    const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
    const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
    const isRelated = !sel || !visibleSet.has(sel) || e.source === sel || e.target === sel;
    const isErr = (e.error_rate || 0) > 0;
    const cls = `topo-edge ${isRelated && sel ? "active" : ""} ${isErr ? "danger" : ""} ${sel && !isRelated ? "topo-dimmed" : ""}`;
    const marker = isRelated && sel ? "url(#topo-arrow-active)" : "url(#topo-arrow)";
    const label = e.qps > 0 ? `${Math.round(e.qps)} rps` : (e.call_type === "SYNC_HTTP" ? "PORT" : "");
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2 - 4;
    return `<g>
      <path d="${d}" class="${cls}" marker-end="${marker}"/>
      ${label ? `<text x="${mx}" y="${my}" text-anchor="middle" fill="#646a73" font-size="10" class="${sel && !isRelated ? "topo-dimmed" : ""}">${escapeHtml(label)}</text>` : ""}
    </g>`;
  }).join("");

  let nodesSvg = visibleNodes.map(n => {
    const box = pos[n.name];
    if (!box) return "";
    const stColor = _topoStatusColor(n.status);
    const kind = _topoKindBadge(n);
    const isSel = sel === n.name;
    const isDim = sel && visibleSet.has(sel) && !neighborSet.has(n.name);
    const subLine = n.endpoint
      ? n.endpoint.replace(/^(tcp|http):\/\/[^:]+:/, "Port :")
      : `CPU ${(n.cpu_usage_pct || 0).toFixed(0)}% | MEM ${(n.memory_pct || 0).toFixed(0)}%`;
    const dispName = (n.name || "").length > 18 ? `${n.name.slice(0, 17)}...` : n.name;
    return `
      <g class="topo-node ${isSel ? "selected" : ""} ${isDim ? "topo-dimmed" : ""}" transform="translate(${box.x}, ${box.y})" onclick="selectTopoNode('${escapeJs(n.name)}')">
        <rect class="topo-card-bg" width="${box.w}" height="${box.h}" rx="8" ry="8" fill="#ffffff" stroke="#dcdfe6" stroke-width="1.2"/>
        <rect x="0" y="0" width="5" height="${box.h}" rx="3" fill="${stColor}"/>
        <circle cx="${box.w - 14}" cy="16" r="4.5" fill="${stColor}"/>
        <rect x="14" y="10" width="52" height="15" rx="4" fill="${kind.bg}"/>
        <text x="40" y="21" text-anchor="middle" fill="${kind.fg}" font-size="9.5" font-weight="700">${escapeHtml(kind.label)}</text>
        <text x="14" y="40" fill="#1f2329" font-size="12.5" font-weight="600">${escapeHtml(dispName)}</text>
        <text x="14" y="56" fill="#646a73" font-size="10.5" font-family="monospace">${escapeHtml(subLine)}</text>
      </g>`;
  }).join("");

  svg.innerHTML = `${defs}<g id="topo-viewport-g" transform="translate(${topoGraphState.tx}, ${topoGraphState.ty}) scale(${topoGraphState.scale})">${headerSvg}${edgesSvg}${nodesSvg}</g>`;
}

function selectTopoNode(name) {
  topoGraphState.selectedNode = (topoGraphState.selectedNode === name) ? null : name;
  renderTopologyGraph();
  renderTopoInspector();
}

function jumpToServiceLogs(serviceName) {
  const cleanUnit = (serviceName || "").replace(/\.service$/i, "");
  switchTab("logs");
  const kw = document.getElementById("log-filter-keyword");
  if (kw) kw.value = cleanUnit;
  loadUnifiedLogs({ keyword: cleanUnit });
}

function renderTopoInspector() {
  const box = document.getElementById("services-topo-inspector");
  if (!box) return;
  const nodes = topoGraphState.nodes || [];
  const edges = topoGraphState.edges || [];
  const n = nodes.find(x => x.name === topoGraphState.selectedNode) || nodes[0];
  if (!n) {
    box.innerHTML = `<div style="color: var(--text-muted); font-size: 12px; text-align: center; padding: 36px 12px;">暂无可选拓扑节点</div>`;
    return;
  }
  const callers = edges.filter(e => e.target === n.name).map(e => e.source);
  const callees = edges.filter(e => e.source === n.name).map(e => e.target);
  const impact = (topoGraphState.blastSummary[n.name] || {}).impacted_services || [];
  const st = (n.status || "RUNNING").toLowerCase();
  const isLinuxItem = n.runtime_mode === "linux_host" || n.runtime_mode === "linux_systemd" || n.runtime_mode === "linux_docker";

  let actionHtml = `<button class="el-button el-button--default el-button--small" onclick="jumpToServiceLogs('${escapeJs(n.name)}')">查日志</button>
    <button class="el-button el-button--default el-button--small" onclick="switchTab('terminal')">进终端</button>`;
  if (n.runtime_mode === "linux_host") {
    actionHtml = `<button class="el-button el-button--primary el-button--small" onclick="switchTab('hosts')">查看主机详情</button>` + actionHtml;
  } else if (isLinuxItem) {
    const isStopped = n.status === "STOPPED" || n.status === "CRASH_LOOP_BACKOFF";
    actionHtml = `<button class="el-button el-button--primary el-button--small" onclick="restartService('${escapeJs(n.name)}')">重启服务</button>
      <button class="el-button ${isStopped ? 'el-button--success' : 'el-button--danger'} el-button--small" onclick="toggleIsolate('${escapeJs(n.name)}', '${isStopped ? 'DEGRADED' : 'RUNNING'}')">${isStopped ? '启动' : '停止'}</button>` + actionHtml;
  } else {
    actionHtml = `<button class="el-button el-button--primary el-button--small" onclick="restartService('${escapeJs(n.name)}')">平滑重启</button>
      <button class="el-button el-button--default el-button--small" onclick="openScaleModal('${escapeJs(n.name)}', ${n.desired_replicas || 1})">伸缩</button>` + actionHtml;
  }

  box.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--panel-border-light); padding-bottom: 8px;">
      <strong style="font-size: 14px; color: #1f2329; word-break: break-all;">${escapeHtml(n.name)}</strong>
      <span class="status-badge-pill ${st}">${escapeHtml(n.status)}</span>
    </div>
    <div style="font-size: 12px; color: var(--text-sub); line-height: 1.7;">
      <div>运行模式: <code>${escapeHtml(n.runtime_mode || "virtual")}</code> (${escapeHtml(n.tier || "STANDARD")})</div>
      <div>宿主机点: <code>${escapeHtml(n.node_name || "-")}</code></div>
      <div>监听/端点: <code>${escapeHtml(n.endpoint || "无暴露端口")}</code></div>
      <div>资源水位: CPU <b>${n.cpu_usage_pct || 0}%</b> | 内存 <b>${n.memory_usage_mb || 0} MB</b></div>
      <div>上游调用: ${callers.length ? callers.map(c => `<code>${escapeHtml(c)}</code>`).join(", ") : "入口节点"}</div>
      <div>下游依赖: ${callees.length ? callees.map(c => `<code>${escapeHtml(c)}</code>`).join(", ") : "终端节点"}</div>
      <div>BFS 级联波及: <b>${impact.length}</b> 个节点${impact.length ? ` (${escapeHtml(impact.slice(0, 4).join(", "))}${impact.length > 4 ? "..." : ""})` : ""}</div>
    </div>
    <div style="font-size: 11px; color: var(--text-muted); background: #f8fafc; padding: 8px; border-radius: 6px; border: 1px solid var(--panel-border-light);">
      最近事件: ${escapeHtml(n.last_event || "Normal")}
    </div>
    <div style="display: flex; gap: 6px; flex-wrap: wrap;">${actionHtml}</div>
  `;
}

function renderTopologyCardsFallback() {
  const topoGrid = document.getElementById("services-topology-grid");
  if (!topoGrid) return;
  const nodes = getFilteredTopoNodes();
  const edges = topoGraphState.edges || [];
  if (!nodes.length) {
    topoGrid.innerHTML = `<div style="color: var(--text-muted); font-size: 12px; text-align: center; padding: 20px;">暂无匹配服务</div>`;
    return;
  }
  topoGrid.innerHTML = nodes.map(n => {
    const callers = edges.filter(e => e.target === n.name).map(e => e.source);
    const callees = edges.filter(e => e.source === n.name).map(e => e.target);
    const impacted = (topoGraphState.blastSummary[n.name] || {}).impacted_services || [];
    const st = (n.status || "RUNNING").toLowerCase();
    return `<div class="service-topo-card" onclick="selectTopoNode('${escapeJs(n.name)}')" style="cursor: pointer;">
      <div class="service-topo-head"><span class="service-topo-name">${escapeHtml(n.name)}</span><span class="status-badge-pill ${st}">${escapeHtml(n.status)}</span></div>
      <div class="service-topo-links">
        <div>上游: ${callers.length ? callers.map(c => `<code class="code-badge">${escapeHtml(c)}</code>`).join(" ") : "入口"}</div>
        <div>下游: ${callees.length ? callees.map(c => `<code class="code-badge">${escapeHtml(c)}</code>`).join(" ") : "终端"}</div>
      </div>
      <div class="service-topo-impact ${impacted.length === 0 ? 'safe' : ''}">级联波及: ${impacted.length ? `<strong>${impacted.length}</strong> 个服务` : "无下游波及"}</div>
    </div>`;
  }).join("");
}

function zoomTopoGraph(factor) {
  topoGraphState.scale = Math.max(0.45, Math.min(2.2, Number((topoGraphState.scale * factor).toFixed(2))));
  const g = document.getElementById("topo-viewport-g");
  if (g) g.setAttribute("transform", `translate(${topoGraphState.tx}, ${topoGraphState.ty}) scale(${topoGraphState.scale})`);
}

function resetTopoViewport() {
  topoGraphState.scale = 1.0;
  topoGraphState.tx = 24;
  topoGraphState.ty = 24;
  topoGraphState.selectedNode = null;
  renderTopologyGraph();
  renderTopoInspector();
}

function setTopoFilter(filterKey) {
  topoGraphState.filter = filterKey || "all";
  document.querySelectorAll(".topo-filter-btn").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.topoFilter === topoGraphState.filter);
  });
  renderTopologyGraph();
  renderTopologyCardsFallback();
}

function toggleTopoViewMode() {
  topoGraphState.viewMode = topoGraphState.viewMode === "graph" ? "cards" : "graph";
  const visualWrap = document.getElementById("services-topo-visual-wrap");
  const gridWrap = document.getElementById("services-topology-grid");
  const btn = document.getElementById("btn-topo-view-toggle");
  const showGraph = topoGraphState.viewMode === "graph";
  if (visualWrap) visualWrap.style.display = showGraph ? "grid" : "none";
  if (gridWrap) gridWrap.style.display = showGraph ? "none" : "grid";
  if (btn) btn.innerText = showGraph ? "卡片视图" : "拓扑图视图";
}


// ==========================================================================
// 13. 多智能体诊断工作台扩展控制 (Linux 主机联动 / 节点证据查看 / 复盘导出)
// ==========================================================================
function onWorkflowModeChange() {
  const modeEl = document.getElementById("workflow-mode-select");
  const mode = modeEl ? modeEl.value : "linux_host";
  const linuxPanel = document.getElementById("workflow-linux-panel");
  const alertPanel = document.getElementById("workflow-alert-panel");
  if (linuxPanel) linuxPanel.style.display = mode === "linux_host" ? "flex" : "none";
  if (alertPanel) alertPanel.style.display = mode === "alert" ? "block" : "none";
}

function syncWorkflowHostOptions() {
  const sel = document.getElementById("workflow-host-select");
  if (!sel) return;
  const prev = sel.value;
  if (!linuxHostsCache.length) {
    sel.innerHTML = `<option value="">暂无已接入主机 (请先接入 Linux 虚拟机)</option>`;
  } else {
    sel.innerHTML = linuxHostsCache.map(h =>
      `<option value="${escapeHtml(h.host_id)}">${escapeHtml(h.name || h.hostname || h.ip)} (${escapeHtml(h.ip)}) [${escapeHtml(h.status)}]</option>`
    ).join("");
    if (prev && Array.from(sel.options).some(o => o.value === prev)) {
      sel.value = prev;
    } else if (activeLinuxHostId) {
      sel.value = activeLinuxHostId;
    }
  }
  onWorkflowModeChange();
}

function inspectWorkflowStep(nodeKey) {
  const box = document.getElementById("workflow-step-inspector");
  if (!box) return;
  const d = workflowStepDataMap[nodeKey];
  if (!d) {
    box.style.display = "block";
    box.innerHTML = `<span style="color: var(--text-muted);">节点 <code>${escapeHtml(nodeKey)}</code> 暂无执行数据，请先启动诊断流水线。</span>`;
    return;
  }
  let extra = "";
  if (d.masked_sample) extra += `<div style="margin-top: 6px;"><b>脱敏样本:</b> <code class="code-badge">${escapeHtml(d.masked_sample)}</code></div>`;
  if (Array.isArray(d.evidences) && d.evidences.length) {
    extra += `<div style="margin-top: 6px;"><b>结构化证据:</b><ul style="margin: 4px 0 0 18px; padding: 0;">${d.evidences.map(ev => `<li><code>${escapeHtml(ev.source || "metric")}</code>: ${escapeHtml(ev.summary || ev.detail || JSON.stringify(ev))}</li>`).join("")}</ul></div>`;
  }
  if (d.explanation) extra += `<div style="margin-top: 6px;"><b>RCA 详细归因:</b> ${escapeHtml(d.explanation)}</div>`;
  if (d.command) extra += `<div style="margin-top: 6px;"><b>正向指令:</b> <code>${escapeHtml(d.command)}</code> | <b>回滚:</b> <code>${escapeHtml(d.rollback_command || "无")}</code></div>`;
  box.style.display = "block";
  box.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
      <strong style="color: #005eeb;">步骤 ${d.step || "-"} 证据详情: ${escapeHtml(d.name || nodeKey)}</strong>
      <button class="btn-close" style="font-size: 16px;" onclick="document.getElementById('workflow-step-inspector').style.display='none'">&times;</button>
    </div>
    <div>${escapeHtml(d.summary || "")}</div>
    ${extra}
  `;
}

function exportWorkflowPostmortem() {
  if (!lastPostmortemMarkdown) return showToast("请先完成一次全链路诊断后再导出复盘报告", "warning");
  const blob = new Blob([lastPostmortemMarkdown], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `opspilot-postmortem-${Date.now()}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  showToast("已导出 Markdown 故障复盘报告", "success");
}


// ==========================================================================
// 14. Linux 虚拟机参数化混沌实验室前端逻辑 (Linux Chaos Lab UI)
// ==========================================================================
let linuxChaosTemplatesCache = [];

function syncChaosHostOptions() {
  const sel = document.getElementById("chaos-vm-host");
  if (!sel) return;
  const prev = sel.value;
  if (!linuxHostsCache.length) {
    sel.innerHTML = `<option value="">请先在「Linux 主机接入」连接虚拟机</option>`;
  } else {
    sel.innerHTML = linuxHostsCache.map(h =>
      `<option value="${escapeHtml(h.host_id)}">${escapeHtml(h.name || h.hostname || h.ip)} (${escapeHtml(h.ip)})</option>`
    ).join("");
    if (prev && Array.from(sel.options).some(o => o.value === prev)) {
      sel.value = prev;
    } else if (activeLinuxHostId) {
      sel.value = activeLinuxHostId;
    }
  }
}

function onChaosVmTypeChange() {
  const ftype = (document.getElementById("chaos-vm-type") || {}).value || "cpu_stress";
  const wWrap = document.getElementById("chaos-vm-workers-wrap");
  const sWrap = document.getElementById("chaos-vm-size-wrap");
  const uWrap = document.getElementById("chaos-vm-unit-wrap");
  if (wWrap) wWrap.style.display = (ftype === "cpu_stress" || ftype === "combo_stress") ? "block" : "none";
  if (sWrap) sWrap.style.display = (ftype === "mem_pressure" || ftype === "disk_fill" || ftype === "combo_stress") ? "block" : "none";
  if (uWrap) uWrap.style.display = ftype === "service_stop" ? "block" : "none";
}

function applyChaosIntensityPreset(level) {
  const presets = {
    medium: { workers: 2, size_mb: 512, duration_sec: 30, label: "中压" },
    high: { workers: 4, size_mb: 2048, duration_sec: 60, label: "高压" },
    extreme: { workers: 8, size_mb: 4096, duration_sec: 90, label: "极限重压" },
  };
  const p = presets[level] || presets.high;
  const wEl = document.getElementById("chaos-vm-workers");
  const sEl = document.getElementById("chaos-vm-size-mb");
  const dEl = document.getElementById("chaos-vm-duration");
  if (wEl) wEl.value = p.workers;
  if (sEl) sEl.value = p.size_mb;
  if (dEl) dEl.value = p.duration_sec;
  showToast(`已切换压力档位为【${p.label}】: ${p.workers} 核 / ${p.size_mb} MB / ${p.duration_sec}s`, "info");
}

async function loadLinuxChaosState() {
  syncChaosHostOptions();
  onChaosVmTypeChange();
  const data = await fetchAPI("/api/chaos/linux/state");
  if (!data || !data.success) return;
  linuxChaosTemplatesCache = data.templates || [];
  renderLinuxChaosTemplates();
  renderLinuxChaosExperiments(data.experiments || []);
}

function renderLinuxChaosTemplates() {
  const box = document.getElementById("chaos-vm-templates");
  if (!box) return;
  if (!linuxChaosTemplatesCache.length) {
    box.innerHTML = "";
    return;
  }
  box.innerHTML = `<span style="font-size: 11px; color: var(--text-muted);">演练剧本:</span>` +
    linuxChaosTemplatesCache.map(t => `
      <span class="el-tag el-tag--info el-tag--small" style="cursor: pointer; display: inline-flex; align-items: center; gap: 6px;">
        <span onclick="applyLinuxChaosTemplate('${escapeJs(t.id)}')">${escapeHtml(t.name)}</span>
        <span onclick="deleteLinuxChaosTemplate('${escapeJs(t.id)}')" style="color: #909399; font-weight: 700;">&times;</span>
      </span>
    `).join("");
}

function renderLinuxChaosExperiments(list) {
  const box = document.getElementById("chaos-vm-experiments");
  if (!box) return;
  if (!list.length) {
    box.innerHTML = `<div style="font-size: 12px; color: var(--text-muted); padding: 4px 0;">暂无虚拟机混沌实验记录。选择上方参数即可一键演练，TTL 到期自动恢复。</div>`;
    return;
  }
  box.innerHTML = list.slice(0, 6).map(exp => {
    const isRun = exp.status === "RUNNING";
    const cls = isRun ? "el-tag--danger" : (exp.status === "RECOVERED" || exp.status === "STOPPED" ? "el-tag--success" : "el-tag--warning");
    const unit = (exp.params && exp.params.target_unit) || "";
    return `
      <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 8px 10px; background: #f8fafc; border: 1px solid var(--panel-border-light); border-radius: 6px; font-size: 12px; flex-wrap: wrap;">
        <div>
          <span class="el-tag ${cls} el-tag--small">${escapeHtml(exp.status)}</span>
          <strong style="margin-left: 6px;">${escapeHtml(exp.fault_type)}</strong>
          <span style="color: var(--text-sub); margin-left: 6px;">${escapeHtml(exp.host_name || exp.host_ip)} (${escapeHtml(JSON.stringify(exp.params || {}))})</span>
          <span style="color: var(--text-muted); margin-left: 6px;">${isRun ? `剩余 ${exp.remaining_sec}s 自动恢复` : escapeHtml(exp.note || "")}</span>
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="el-button el-button--primary el-button--small" onclick="sendChaosToWorkflow('${escapeJs(exp.host_id)}', '${escapeJs(unit)}')">送入工作台诊断</button>
          ${isRun ? `<button class="el-button el-button--danger el-button--small" onclick="stopLinuxChaos('${escapeJs(exp.exp_id)}', false)">立即止损</button>` : ""}
        </div>
      </div>
    `;
  }).join("");
}

function _readChaosVmForm() {
  return {
    host_id: (document.getElementById("chaos-vm-host") || {}).value || "",
    fault_type: (document.getElementById("chaos-vm-type") || {}).value || "cpu_stress",
    params: {
      workers: parseInt((document.getElementById("chaos-vm-workers") || {}).value || "2", 10),
      size_mb: parseInt((document.getElementById("chaos-vm-size-mb") || {}).value || "256", 10),
      target_unit: ((document.getElementById("chaos-vm-unit") || {}).value || "").trim(),
      duration_sec: parseInt((document.getElementById("chaos-vm-duration") || {}).value || "30", 10),
    },
    trigger_alert: Boolean((document.getElementById("chaos-vm-alert") || {}).checked),
  };
}

async function injectLinuxChaos() {
  const payload = _readChaosVmForm();
  if (!payload.host_id) return showToast("请先接入并选择一台 Linux 虚拟机", "warning");
  const res = await fetchAPI("/api/chaos/linux/inject", { method: "POST", body: JSON.stringify(payload) });
  if (res && res.success) {
    showToast(`虚拟机混沌实验已注入 (${payload.fault_type})，将在 ${res.experiment.params.duration_sec}s 后自动恢复`, "warning");
    await Promise.all([loadLinuxChaosState(), loadMetrics(), loadAlerts()]);
  } else {
    showToast((res && res.error) || "注入失败", "error");
  }
}

async function stopLinuxChaos(expId, stopAll = false) {
  const res = await fetchAPI("/api/chaos/linux/stop", {
    method: "POST",
    body: JSON.stringify(stopAll ? { all: true } : { exp_id: expId }),
  });
  if (res && res.success) {
    showToast(stopAll ? `已紧急止损 ${res.stopped_count || 0} 个运行中实验` : "已停止实验并执行恢复指令", "success");
    await Promise.all([loadLinuxChaosState(), loadMetrics(), loadAlerts()]);
  } else {
    showToast((res && res.error) || "止损失败", "error");
  }
}

async function saveLinuxChaosTemplate() {
  const f = _readChaosVmForm();
  const label = `${f.fault_type} (${f.params.duration_sec}s)`;
  const res = await fetchAPI("/api/chaos/linux/templates", {
    method: "POST",
    body: JSON.stringify({ name: label, fault_type: f.fault_type, params: f.params }),
  });
  if (res && res.success) {
    linuxChaosTemplatesCache = res.templates || [];
    renderLinuxChaosTemplates();
    showToast("已保存为混沌演练剧本", "success");
  }
}

function applyLinuxChaosTemplate(tplId) {
  const tpl = linuxChaosTemplatesCache.find(t => t.id === tplId);
  if (!tpl) return;
  const typeEl = document.getElementById("chaos-vm-type");
  if (typeEl) typeEl.value = tpl.fault_type;
  onChaosVmTypeChange();
  const p = tpl.params || {};
  if (p.workers && document.getElementById("chaos-vm-workers")) document.getElementById("chaos-vm-workers").value = p.workers;
  if (p.size_mb && document.getElementById("chaos-vm-size-mb")) document.getElementById("chaos-vm-size-mb").value = p.size_mb;
  if (p.target_unit !== undefined && document.getElementById("chaos-vm-unit")) document.getElementById("chaos-vm-unit").value = p.target_unit;
  if (p.duration_sec && document.getElementById("chaos-vm-duration")) document.getElementById("chaos-vm-duration").value = p.duration_sec;
  showToast(`已载入剧本: ${tpl.name}`, "info");
}

async function deleteLinuxChaosTemplate(tplId) {
  const res = await fetchAPI(`/api/chaos/linux/templates/${encodeURIComponent(tplId)}`, { method: "DELETE" });
  if (res && res.success) {
    linuxChaosTemplatesCache = linuxChaosTemplatesCache.filter(t => t.id !== tplId);
    renderLinuxChaosTemplates();
  }
}

function sendChaosToWorkflow(hostId, unit) {
  switchTab("workflow");
  const modeEl = document.getElementById("workflow-mode-select");
  if (modeEl) modeEl.value = "linux_host";
  onWorkflowModeChange();
  const hostSel = document.getElementById("workflow-host-select");
  if (hostSel && hostId) hostSel.value = hostId;
  const unitEl = document.getElementById("workflow-unit-input");
  if (unitEl) unitEl.value = unit || "";
  showToast("已带入异常目标，可直接点击启动多智能体全链路诊断", "info");
}
