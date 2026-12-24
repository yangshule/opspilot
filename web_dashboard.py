"""
原生 Grafana 风格网页可视化监控大盘服务器 (Native Grafana-Themed Web Dashboard)
开箱即用，基于 Python 标准库多线程 HTTP 服务器构建，零第三方 Web 依赖。
提供高仿真、像素级复刻的 Grafana 暗色主题、Prometheus 时序走势图、Loki 日志流与调用链瀑布流，
并支持在网页上一键触发物理故障注入与 AI Agent 自愈联动。
"""

import json
import os
import sys
import time
import threading
import webbrowser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, List

# 适配 Windows 控制台编码
if sys.platform == "win32":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# 加入 py-brain 和 chaos 目录
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT_DIR, "py-brain"))
sys.path.insert(0, os.path.join(ROOT_DIR, "docker", "chaos-scenarios"))

from agent.observability import MockObservabilityDataset, MultimodalObservabilityHub

# 全局共享运行时监控状态
class LiveObservabilityState:
    def __init__(self):
        self.lock = threading.Lock()
        self.dataset = MockObservabilityDataset()
        self.trade_data = self.dataset.get_trade_504_incident()
        self.oom_data = self.dataset.get_oom_incident()
        
        # 实时状态控制
        self.is_fault_injected = False
        self.active_fault_type = None  # "pool_exhaustion" or "oom"
        self.last_action_message = "系统运行稳定，所有微服务指标处于健康基线状态。"
        self.agent_healing_in_progress = False

        # 时序采样历史 (用于 Canvas 绘制折线图)
        self.timestamps: List[str] = []
        self.conn_history: List[float] = []
        self.err_history: List[float] = []
        self.mem_history: List[float] = []
        
        # 初始化 15 个基线采样点
        now = time.time()
        for i in range(15):
            t_str = time.strftime("%H:%M:%S", time.localtime(now - (14 - i) * 3))
            self.timestamps.append(t_str)
            self.conn_history.append(1.0)
            self.err_history.append(0.0)
            self.mem_history.append(25.4)

    def tick(self):
        """后台时钟轮询模拟指标微扰"""
        with self.lock:
            now_str = time.strftime("%H:%M:%S", time.localtime())
            self.timestamps.append(now_str)
            if len(self.timestamps) > 20:
                self.timestamps.pop(0)
                self.conn_history.pop(0)
                self.err_history.pop(0)
                self.mem_history.pop(0)

            if self.is_fault_injected:
                if self.active_fault_type == "pool_exhaustion":
                    self.conn_history.append(3.0)
                    self.err_history.append(42.0)
                    self.mem_history.append(28.1)
                elif self.active_fault_type == "oom":
                    self.conn_history.append(1.0)
                    self.err_history.append(18.0)
                    self.mem_history.append(64.0)
            else:
                self.conn_history.append(1.0)
                self.err_history.append(0.0)
                self.mem_history.append(25.4)

    def inject(self, fault_type: str):
        with self.lock:
            self.is_fault_injected = True
            self.active_fault_type = fault_type
            if fault_type == "pool_exhaustion":
                self.last_action_message = "[CHAOS  混沌故障已注入] payment-service 数据库连接池打满 (3/3)，网关开始暴增 HTTP 504 错误！"
            elif fault_type == "oom":
                self.last_action_message = "[CHAOS  混沌故障已注入] auth-service 堆内存泄露突破 64MB 阈值，OOM-Killer 已触发！"

    def heal(self):
        with self.lock:
            self.is_fault_injected = False
            self.active_fault_type = None
            self.last_action_message = "[OK  AI Agent 自愈完成] 已通过 Go AST 安全沙箱下发连接池释放与热重载，指标全量恢复基线！"

    def get_snapshot(self) -> Dict[str, Any]:
        with self.lock:
            status_text = "CRITICAL (FIRING)" if self.is_fault_injected else "HEALTHY (NORMAL)"
            status_color = "#f2495c" if self.is_fault_injected else "#73bf69"
            
            # 当前关键值
            current_conn = self.conn_history[-1] if self.conn_history else 1.0
            current_err = self.err_history[-1] if self.err_history else 0.0
            current_mem = self.mem_history[-1] if self.mem_history else 25.4
            
            # 日志流
            if self.is_fault_injected and self.active_fault_type == "pool_exhaustion":
                logs = [e.model_dump() for e in self.trade_data["loki_streams"][0].entries]
                trace = self.trade_data["trace"].model_dump()
            elif self.is_fault_injected and self.active_fault_type == "oom":
                logs = [e.model_dump() for e in self.oom_data["loki_streams"][0].entries]
                trace = self.oom_data["trace"].model_dump()
            else:
                # 正常日志
                now = time.time()
                logs = [
                    {"timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 10)), "level": "INFO", "line": "[INFO] payment-service: HikariPool-1 pool initialized (active=1, idle=9, max=10)", "trace_id": "trace_norm_1001"},
                    {"timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 6)), "level": "INFO", "line": "[INFO] api-gateway: Health check probe passed, latency=2.1ms", "trace_id": "trace_norm_1002"},
                    {"timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 2)), "level": "INFO", "line": "[INFO] order-service: Processed transaction batch successfully, qps=128", "trace_id": "trace_norm_1003"}
                ]
                trace = self.trade_data["trace"].model_dump()

            return {
                "is_fault": self.is_fault_injected,
                "fault_type": self.active_fault_type,
                "status_text": status_text,
                "status_color": status_color,
                "last_message": self.last_action_message,
                "stats": {
                    "connections": current_conn,
                    "errors_504": current_err,
                    "memory_mb": current_mem
                },
                "series": {
                    "timestamps": list(self.timestamps),
                    "connections": list(self.conn_history),
                    "errors": list(self.err_history),
                    "memory": list(self.mem_history)
                },
                "logs": logs,
                "trace": trace
            }

STATE = LiveObservabilityState()

def background_clock_loop():
    while True:
        time.sleep(2.0)
        STATE.tick()

# ---------------------------------------------------------------------------
# 原生 Grafana 像素级前端 HTML/CSS/JS 模板
# ---------------------------------------------------------------------------
GRAFANA_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Grafana - AIOps 生产级微服务全链路监控大盘</title>
    <style>
        :root {
            --bg-canvas: #111217;
            --bg-panel: #181b1f;
            --bg-header: #141619;
            --border-panel: #22252b;
            --text-primary: #ccccdc;
            --text-secondary: #8e8e9e;
            --brand-orange: #f05a28;
            --brand-yellow: #ff9900;
            --status-green: #73bf69;
            --status-red: #f2495c;
            --status-blue: #5794f2;
            --font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background-color: var(--bg-canvas);
            color: var(--text-primary);
            font-family: var(--font-family);
            display: flex;
            height: 100vh;
            overflow: hidden;
        }

        /* 侧边导航栏 */
        .sidebar {
            width: 58px;
            background-color: var(--bg-header);
            border-right: 1px solid var(--border-panel);
            display: flex;
            flex-direction: column;
            align-items: center;
            padding: 12px 0;
            flex-shrink: 0;
        }
        .grafana-logo {
            width: 32px;
            height: 32px;
            margin-bottom: 24px;
            cursor: pointer;
        }
        .nav-item {
            width: 40px;
            height: 40px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--text-secondary);
            border-radius: 4px;
            margin-bottom: 8px;
            cursor: pointer;
            transition: all 0.2s;
        }
        .nav-item:hover, .nav-item.active {
            color: #fff;
            background-color: #22252b;
        }

        /* 主工作区 */
        .main-wrapper {
            flex: 1;
            display: flex;
            flex-direction: column;
            overflow-y: auto;
        }

        /* 顶部导航与时间选择器 */
        .navbar {
            height: 52px;
            background-color: var(--bg-header);
            border-bottom: 1px solid var(--border-panel);
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 20px;
            flex-shrink: 0;
        }
        .nav-title {
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 14px;
            font-weight: 500;
        }
        .nav-title .crumb { color: var(--text-secondary); }
        .nav-title .current { color: #fff; font-weight: 600; }
        .nav-tools {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .time-picker {
            background: #22252b;
            border: 1px solid #343741;
            color: #fff;
            font-size: 12px;
            padding: 6px 12px;
            border-radius: 2px;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .refresh-tag {
            background: rgba(115, 191, 105, 0.15);
            color: var(--status-green);
            border: 1px solid var(--status-green);
            font-size: 11px;
            padding: 4px 8px;
            border-radius: 2px;
            font-weight: bold;
        }

        /* 仪表盘面板网格 */
        .dashboard-content {
            padding: 16px;
            display: flex;
            flex-direction: column;
            gap: 16px;
        }

        /* 顶部 KPI Stat 面板行 */
        .stat-row {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
        }
        .panel {
            background-color: var(--bg-panel);
            border: 1px solid var(--border-panel);
            border-radius: 3px;
            padding: 14px;
            display: flex;
            flex-direction: column;
            position: relative;
        }
        .panel-header {
            font-size: 12px;
            font-weight: 600;
            color: var(--text-secondary);
            margin-bottom: 8px;
            display: flex;
            justify-content: space-between;
        }
        .stat-value {
            font-size: 32px;
            font-weight: 700;
            margin-top: 4px;
        }
        .stat-sub {
            font-size: 11px;
            color: var(--text-secondary);
            margin-top: 4px;
        }

        /* 图表面板行 */
        .chart-row {
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 16px;
        }
        .chart-container {
            height: 240px;
            position: relative;
            width: 100%;
        }

        /* 日志流与调用链行 */
        .logs-traces-row {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 16px;
        }
        .logs-box {
            background: #0b0c0e;
            border: 1px solid #22252b;
            font-family: "JetBrains Mono", Consolas, monospace;
            font-size: 11px;
            height: 220px;
            overflow-y: auto;
            padding: 8px 12px;
            border-radius: 2px;
        }
        .log-entry {
            line-height: 1.6;
            word-break: break-all;
            display: flex;
            gap: 8px;
            border-bottom: 1px solid #181b1f;
            padding: 3px 0;
        }
        .log-time { color: #6e6e7e; white-space: nowrap; }
        .badge {
            padding: 1px 5px;
            border-radius: 2px;
            font-size: 10px;
            font-weight: bold;
        }
        .badge-ERROR, .badge-FATAL { background: rgba(242, 73, 92, 0.2); color: var(--status-red); }
        .badge-WARN { background: rgba(255, 153, 0, 0.2); color: var(--brand-yellow); }
        .badge-INFO { background: rgba(87, 148, 242, 0.2); color: var(--status-blue); }
        .log-text { color: #d0d0dc; flex: 1; }

        /* 链路瀑布流 */
        .waterfall-box {
            background: #0b0c0e;
            border: 1px solid #22252b;
            height: 220px;
            overflow-y: auto;
            padding: 10px;
            font-size: 11px;
        }
        .span-item {
            display: flex;
            align-items: center;
            margin-bottom: 8px;
            gap: 8px;
        }
        .span-name { width: 170px; font-weight: 500; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .span-bar-wrap { flex: 1; height: 16px; background: #181b1f; border-radius: 2px; position: relative; }
        .span-bar { height: 100%; border-radius: 2px; }
        .span-dur { width: 60px; text-align: right; font-weight: bold; }

        /* 底部交互控制台 */
        .control-dock {
            background: #181b1f;
            border: 1px solid var(--border-panel);
            padding: 16px 20px;
            border-radius: 4px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .btn-group { display: flex; gap: 12px; }
        .btn {
            padding: 8px 16px;
            font-size: 12px;
            font-weight: 600;
            border-radius: 2px;
            border: none;
            cursor: pointer;
            transition: opacity 0.2s;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .btn:hover { opacity: 0.9; }
        .btn-danger { background: #e02f44; color: #fff; }
        .btn-heal { background: #2f7ee0; color: #fff; font-size: 13px; }
        .btn-reset { background: #343741; color: #fff; }
        .dock-status { font-size: 13px; color: var(--text-primary); font-weight: 500; }
    </style>
</head>
<body>
    <!-- 左侧原生 Grafana 导航栏 -->
    <div class="sidebar">
        <svg class="grafana-logo" viewBox="0 0 40 40" fill="none">
            <path d="M20 0C8.954 0 0 8.954 0 20s8.954 20 20 20 20-8.954 20-20S31.046 0 20 0z" fill="#F05A28"/>
            <path d="M14 18l6-6 6 6-6 6-6-6z" fill="#FFF"/>
        </svg>
        <div class="nav-item active" title="Dashboards">DB</div>
        <div class="nav-item" title="Explore">EX</div>
        <div class="nav-item" title="Alerting">AL</div>
        <div class="nav-item" title="Connections">CN</div>
        <div class="nav-item" title="Configuration">CF</div>
    </div>

    <!-- 主工作区 -->
    <div class="main-wrapper">
        <!-- 顶栏 -->
        <div class="navbar">
            <div class="nav-title">
                <span class="crumb">AIOps Enterprise</span>
                <span class="crumb">/</span>
                <span class="crumb">Dashboards</span>
                <span class="crumb">/</span>
                <span class="current">生产级微服务全链路监控大盘 (Native Grafana View)</span>
            </div>
            <div class="nav-tools">
                <div class="refresh-tag">● LIVE (2s)</div>
                <div class="time-picker">[15m] Last 15 minutes</div>
                <div class="time-picker">[AI] AI Agent: Online</div>
            </div>
        </div>

        <!-- 仪表盘主体 -->
        <div class="dashboard-content">
            <!-- 状态消息横条 -->
            <div id="liveMessageBar" style="background: #20232a; border-left: 4px solid var(--status-green); padding: 8px 14px; font-size: 12px; border-radius: 2px;">
                正在加载系统可观测性遥测数据...
            </div>

            <!-- KPI 概览面板行 -->
            <div class="stat-row">
                <div class="panel">
                    <div class="panel-header"><span>HIKARICP 连接池占用</span><span>Prometheus</span></div>
                    <div class="stat-value" id="valConnections" style="color: var(--status-green)">0 / 3</div>
                    <div class="stat-sub">最大容量上限: 3 条长连接</div>
                </div>
                <div class="panel">
                    <div class="panel-header"><span>API GATEWAY 504 错误率</span><span>Prometheus</span></div>
                    <div class="stat-value" id="valErrors" style="color: var(--status-green)">0 req/s</div>
                    <div class="stat-sub">熔断判定阈值: > 5 req/s</div>
                </div>
                <div class="panel">
                    <div class="panel-header"><span>应用堆内存水位</span><span>Prometheus</span></div>
                    <div class="stat-value" id="valMemory" style="color: var(--status-blue)">25.4 MB</div>
                    <div class="stat-sub">容器配额限制: 64.0 MB</div>
                </div>
                <div class="panel">
                    <div class="panel-header"><span>综合健康状态与闭环</span><span>AIOps Core</span></div>
                    <div class="stat-value" id="valHealth" style="color: var(--status-green)">HEALTHY</div>
                    <div class="stat-sub" id="valHealthSub">未检测到系统异常指标</div>
                </div>
            </div>

            <!-- 折线图面板 -->
            <div class="chart-row">
                <div class="panel">
                    <div class="panel-header">
                        <span>Prometheus 时序指标走势 (HikariCP Active vs HTTP 504 Errors)</span>
                        <span style="color: #ff9900">── 活跃连接数  <span style="color: #f2495c">── 504 错误率</span></span>
                    </div>
                    <div class="chart-container">
                        <canvas id="metricsCanvas"></canvas>
                    </div>
                </div>
                <div class="panel">
                    <div class="panel-header"><span>容器内存与 CPU 水位 (Memory Usage)</span><span style="color: #5794f2">── 内存 (MB)</span></div>
                    <div class="chart-container">
                        <canvas id="memCanvas"></canvas>
                    </div>
                </div>
            </div>

            <!-- 日志流与链路调用瀑布流 -->
            <div class="logs-traces-row">
                <div class="panel">
                    <div class="panel-header">
                        <span>Grafana Loki 实时分布式日志流</span>
                        <span style="font-family: monospace; color: #8e8e9e;">{app="payment-service"} |= "error"</span>
                    </div>
                    <div class="logs-box" id="logsBox">
                        <!-- 日志内容动态填充 -->
                    </div>
                </div>
                <div class="panel">
                    <div class="panel-header">
                        <span>Jaeger / Tempo 分布式链路瀑布流</span>
                        <span style="color: #5794f2;" id="traceIdTag">TraceID: trace_trade_err_9001</span>
                    </div>
                    <div class="waterfall-box" id="waterfallBox">
                        <!-- 瀑布流内容动态填充 -->
                    </div>
                </div>
            </div>

            <!-- 底部运维与自愈演练操作区 -->
            <div class="control-dock">
                <div>
                    <div class="dock-status">[LAB] 物理混沌故障注入与自愈演练操作台:</div>
                    <div style="font-size: 11px; color: #8e8e9e; margin-top: 3px;">点击注入后，监控指标将实时恶化跃升为红告警；点击 AI 自愈可观察大盘秒级恢复全闭环。</div>
                </div>
                <div class="btn-group">
                    <button class="btn btn-danger" onclick="injectFault('pool_exhaustion')">[INJECT] 注入: 连接池耗尽 (504)</button>
                    <button class="btn btn-danger" onclick="injectFault('oom')">[INJECT] 注入: 内存泄露 OOM</button>
                    <button class="btn btn-heal" onclick="healFault()">[AI] 唤醒 AI Agent 执行多模态自愈</button>
                    <button class="btn btn-reset" onclick="resetFault()">[RESET] 重置基线</button>
                </div>
            </div>
        </div>
    </div>

    <script>
        // Canvas 绘图逻辑
        function drawLineChart(canvasId, timestamps, data1, label1, color1, data2, label2, color2, maxVal) {
            const canvas = document.getElementById(canvasId);
            if (!canvas) return;
            const ctx = canvas.getContext('2d');
            const dpr = window.devicePixelRatio || 1;
            const w = canvas.parentElement.clientWidth;
            const h = canvas.parentElement.clientHeight;
            canvas.width = w * dpr;
            canvas.height = h * dpr;
            ctx.scale(dpr, dpr);

            ctx.clearRect(0, 0, w, h);

            // 绘制网格背景
            ctx.strokeStyle = '#22252b';
            ctx.lineWidth = 1;
            for (let y = 20; y < h - 20; y += 40) {
                ctx.beginPath();
                ctx.moveTo(35, y);
                ctx.lineTo(w - 10, y);
                ctx.stroke();
            }

            const paddingLeft = 35;
            const paddingBottom = 25;
            const chartW = w - paddingLeft - 15;
            const chartH = h - 30 - paddingBottom;

            function plot(data, color) {
                if (!data || data.length < 2) return;
                ctx.beginPath();
                ctx.strokeStyle = color;
                ctx.lineWidth = 2;
                data.forEach((val, i) => {
                    const x = paddingLeft + (i / (data.length - 1)) * chartW;
                    const y = (h - paddingBottom) - (val / maxVal) * chartH;
                    if (i === 0) ctx.moveTo(x, y);
                    else ctx.lineTo(x, y);
                });
                ctx.stroke();
            }

            if (data1) plot(data1, color1);
            if (data2) plot(data2, color2);
        }

        // 轮询刷新数据
        async function fetchDashboardData() {
            try {
                const res = await fetch('/api/snapshot');
                const data = await res.json();

                // 1. 更新顶部横条
                const bar = document.getElementById('liveMessageBar');
                bar.innerText = data.last_message;
                bar.style.borderLeftColor = data.is_fault ? 'var(--status-red)' : 'var(--status-green)';

                // 2. 更新 KPI
                const connVal = document.getElementById('valConnections');
                connVal.innerText = `${data.stats.connections} / 3`;
                connVal.style.color = data.stats.connections >= 3 ? 'var(--status-red)' : 'var(--status-green)';

                const errVal = document.getElementById('valErrors');
                errVal.innerText = `${data.stats.errors_504} req/s`;
                errVal.style.color = data.stats.errors_504 > 0 ? 'var(--status-red)' : 'var(--status-green)';

                const memVal = document.getElementById('valMemory');
                memVal.innerText = `${data.stats.memory_mb.toFixed(1)} MB`;
                memVal.style.color = data.stats.memory_mb > 50 ? 'var(--status-red)' : 'var(--status-blue)';

                const healthVal = document.getElementById('valHealth');
                healthVal.innerText = data.status_text;
                healthVal.style.color = data.status_color;
                document.getElementById('valHealthSub').innerText = data.is_fault ? '检测到高危报警，需触发处置' : '各微服务指标平稳运行';

                // 3. 绘制折线图
                drawLineChart('metricsCanvas', data.series.timestamps, data.series.connections, '连接数', '#ff9900', data.series.errors, '504 错误', '#f2495c', 45.0);
                drawLineChart('memCanvas', data.series.timestamps, data.series.memory, '内存', '#5794f2', null, null, null, 70.0);

                // 4. 更新日志
                const logsBox = document.getElementById('logsBox');
                logsBox.innerHTML = '';
                data.logs.forEach(log => {
                    const row = document.createElement('div');
                    row.className = 'log-entry';
                    row.innerHTML = `<span class="log-time">${log.timestamp_str}</span><span class="badge badge-${log.level}">${log.level}</span><span class="log-text">${log.line}</span>`;
                    logsBox.appendChild(row);
                });

                // 5. 更新链路
                const waterfallBox = document.getElementById('waterfallBox');
                waterfallBox.innerHTML = '';
                const spans = data.trace.spans || [];
                const totalDur = data.trace.total_duration_ms || 3000;
                document.getElementById('traceIdTag').innerText = `TraceID: ${data.trace.trace_id}`;

                spans.forEach(s => {
                    const row = document.createElement('div');
                    row.className = 'span-item';
                    const pct = Math.max(2, (s.duration_ms / totalDur) * 100);
                    const color = s.is_error ? '#f2495c' : '#73bf69';
                    row.innerHTML = `
                        <div class="span-name" title="${s.service_name}: ${s.operation_name}">[${s.service_name}] ${s.operation_name}</div>
                        <div class="span-bar-wrap">
                            <div class="span-bar" style="width: ${pct}%; background: ${color};"></div>
                        </div>
                        <div class="span-dur" style="color: ${color}">${s.duration_ms.toFixed(1)}ms</div>
                    `;
                    waterfallBox.appendChild(row);
                });

            } catch (e) {
                console.error("Dashboard poll failed:", e);
            }
        }

        async function injectFault(type) {
            await fetch('/api/chaos/inject', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ type }) });
            fetchDashboardData();
        }

        async function healFault() {
            await fetch('/api/chaos/heal', { method: 'POST' });
            fetchDashboardData();
        }

        async function resetFault() {
            await fetch('/api/chaos/reset', { method: 'POST' });
            fetchDashboardData();
        }

        // 启动轮询
        setInterval(fetchDashboardData, 2000);
        fetchDashboardData();
    </script>
</body>
</html>
"""

# ---------------------------------------------------------------------------
# HTTP 请求处理器
# ---------------------------------------------------------------------------
class GrafanaDashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # 静默常规 200 日志避免刷屏
        pass

    def do_GET(self):
        if self.path == "/" or self.path == "/index.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(GRAFANA_HTML.encode("utf-8"))
        elif self.path == "/api/snapshot":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            snapshot = STATE.get_snapshot()
            self.wfile.write(json.dumps(snapshot).encode("utf-8"))
        elif self.path == "/api/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "ok", "version": "10.4.1-aiops"}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"
        
        if self.path == "/api/chaos/inject":
            try:
                data = json.loads(body)
                f_type = data.get("type", "pool_exhaustion")
            except Exception:
                f_type = "pool_exhaustion"
            STATE.inject(f_type)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "injected"}')

        elif self.path == "/api/chaos/heal":
            STATE.heal()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "healed"}')

        elif self.path == "/api/chaos/reset":
            STATE.heal()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "reset"}')

        else:
            self.send_response(404)
            self.end_headers()

# ---------------------------------------------------------------------------
# 启动函数
# ---------------------------------------------------------------------------
def start_grafana_web_server(port: int = 3000, open_browser: bool = True):
    # 启动后台时钟线程
    clock_thread = threading.Thread(target=background_clock_loop, daemon=True)
    clock_thread.start()

    actual_port = port
    server = None
    for p in [port, 3001, 8080, 8888]:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), GrafanaDashboardHandler)
            actual_port = p
            break
        except OSError:
            continue

    if not server:
        print(f"[-] 端口 {port} 等均被占用，无法启动仪表盘服务。")
        return

    url = f"http://127.0.0.1:{actual_port}"
    print("\n" + "=" * 72)
    print("[+] [Grafana 风格原生网页监控控制台已就绪]")
    print(f"   • 本地访问地址: {url}")
    print("   • 核心特性: 原生 Grafana 暗色主题、Prometheus 时序走势、Loki 日志、链路瀑布流")
    print("   • 交互演练: 支持网页上一键注入混沌故障与 AI Agent 闭环自愈")
    print("   • 按 Ctrl + C 可随时退出网页服务")
    print("=" * 72 + "\n")

    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 正在关闭 Grafana 网页控制台...")
        server.server_close()

if __name__ == "__main__":
    start_grafana_web_server(3000, open_browser=True)
