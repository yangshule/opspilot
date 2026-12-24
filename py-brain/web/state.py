"""
OpsPilot AIOps 综合运维管理平台后端 HTTP 服务 (OpsPilot Web Server)
提供统一的 RESTful API，驱动现代化的 SRE 智能运维大盘与交互工作台。
"""

import os
import sys
import json
import time
import uuid
import math
import random
import re
import asyncio
import threading
import mimetypes
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, List, Optional

# 跨平台控制台字符编码安全自适应
if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# 确保 py-brain 根目录与项目根目录在 sys.path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PY_BRAIN_DIR = os.path.dirname(CURRENT_DIR)
PROJECT_ROOT = os.path.dirname(PY_BRAIN_DIR)
FRONTEND_DIST_DIR = os.path.join(PROJECT_ROOT, "frontend", "dist")

if PY_BRAIN_DIR not in sys.path:
    sys.path.insert(0, PY_BRAIN_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from agent.client import OpsDaemonClient
from agent.llm_client import ops_llm_client
from agent.models import TelemetryEvent, IncidentSeverity, RemediationAction, RemediationPlan
from agent.workflows.diagnostics import MultiAgentDiagnosticsWorkflow, IncidentState
from agent.workflows.host_inspector import run_linux_diagnostic_stream
from agent.approval.models import (
    ApprovalTicket,
    ApprovalStatus,
    ApprovalAction,
    ApprovalDecision,
    UserRole,
    calculate_action_hash,
)
from agent.approval.manager import (
    approval_manager,
    SecurityViolationError,
    ConcurrencyConflictError,
    ValidationError,
    PermissionDeniedError,
    ExpiredTicketError,
)
from agent.auth import (
    auth_service,
    UserProfile,
    UserRole as AuthUserRole,
    Permission,
)
from agent.terminal import (
    terminal_manager,
    TerminalExecRequest,
    SECURITY_VIOLATIONS,
)
from agent.security import (
    security_analytics_engine,
    ViolationSeverity,
    OperatorSecurityStatus,
)
from agent.approval.blast_radius import (
    BlastRadiusCalculator,
    BlastRadiusLevel,
)
from agent.logging import (
    UnifiedLogService,
    LogEntry,
    LogTemplate,
    LogQueryResult,
)
from agent.services import (
    ServiceGovernanceEngine,
    ContainerLifecycleState,
    TopologyGraph,
    MicroserviceInfo,
)
from agent.hosts import linux_host_manager, LinuxHostConfig
from agent.hosts.chaos_lab import linux_chaos_lab, PROTECTED_SERVICES

unified_log_service = UnifiedLogService.get_instance()
service_governance_engine = ServiceGovernanceEngine.get_instance()
from rag.runbook_retriever import RunbookRetriever, RunbookItem
from benchmark.scenarios import get_standard_scenarios


from agent.security.http_policy import sanitize_diagnostic_text, apply_cors_headers

# 混沌控制器
CHAOS_CONTROLLER_AVAILABLE = False
try:
    sys.path.insert(0, os.path.join(PROJECT_ROOT, "docker", "chaos-scenarios"))
    from chaos_controller import ChaosRangeController
    chaos_ctrl = ChaosRangeController()
    CHAOS_CONTROLLER_AVAILABLE = True
except Exception as e:
    chaos_ctrl = None

# 混沌工程实时探针状态缓存
CHAOS_PROBE_STATE: Dict[str, Dict[str, Any]] = {}

def get_chaos_probe_info(sc_id: str, auto_verify: bool = False) -> Dict[str, Any]:
    """获取并可选复测特定场景的健康探针状态"""
    if sc_id not in CHAOS_PROBE_STATE:
        CHAOS_PROBE_STATE[sc_id] = {
            "status": "HEALTHY",
            "http_code": 200,
            "latency_ms": 12,
            "history": [200, 200, 200, 200, 200],
            "last_probe_time": time.strftime("%H:%M:%S", time.localtime()),
            "message": "探针就绪：服务基线健康运行中 (200 OK)",
        }
    if auto_verify and chaos_ctrl:
        start_t = time.time()
        try:
            is_ok = chaos_ctrl.verify_health(sc_id)
        except Exception:
            is_ok = False
        latency = int((time.time() - start_t) * 1000) + 12
        st = "HEALTHY" if is_ok else "CRITICAL"
        code = 200 if is_ok else 503
        msg = "探针复测通过: 业务指标健康恢复 (200 OK)" if is_ok else "探针告警: 监测到异常中断 (503 Service Unavailable)"
        history = CHAOS_PROBE_STATE[sc_id].get("history", [])
        history.append(code)
        if len(history) > 8:
            history.pop(0)
        CHAOS_PROBE_STATE[sc_id] = {
            "status": st,
            "http_code": code,
            "latency_ms": latency,
            "history": history,
            "last_probe_time": time.strftime("%H:%M:%S", time.localtime()),
            "message": msg,
        }
    return CHAOS_PROBE_STATE[sc_id]


# 全局状态存储
ACTIVE_ALERTS: List[Dict[str, Any]] = [
    {
        "id": "inc-live-001",
        "service_name": "payment-gateway",
        "alert_name": "HighHttp5xxRateAndLatencySpike",
        "severity": "P1",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ", time.localtime(time.time() - 120)),
        "status": "HEALED",
        "metrics": {"5xx_rate": 0.001, "p99_latency_ms": 32.0, "qps": 4600.0},
        "raw_logs": "Upstream trade-svc connection pool restored, 5xx error rate back to 0.0%",
        "diagnosed": True,
        "root_cause": "上游连接池偶发满载，已通过平滑扩容自愈恢复",
        "remediation_cmd": "kubectl scale deployment/trade-svc --replicas=3",
    },
    {
        "id": "inc-live-002",
        "service_name": "app-payment",
        "alert_name": "ContainerMemoryUsageCritical",
        "severity": "P1",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ", time.localtime(time.time() - 300)),
        "status": "HEALED",
        "metrics": {"memory_usage_percent": 98.5, "error_rate": 0.15},
        "raw_logs": "kernel: Out of memory: Kill process 14201 (app-payment) score 952",
        "diagnosed": True,
        "root_cause": "堆内存持续泄露触发 Linux 内核 OOM-Killer 杀死容器进程",
        "remediation_cmd": "kubectl rollout restart deployment/app-payment",
    },
    {
        "id": "inc-live-003",
        "service_name": "nginx-gateway",
        "alert_name": "ServiceReloadFailure",
        "severity": "P2",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ", time.localtime(time.time() - 600)),
        "status": "HEALED",
        "metrics": {"error_rate": 0.42},
        "raw_logs": "nginx: [emerg] unknown directive 'proxy_pas' in /etc/nginx/nginx.conf:42",
        "diagnosed": True,
        "root_cause": "配置文件语法损坏 (未知指令 'proxy_pas')",
        "remediation_cmd": "nginx -t && systemctl reload nginx",
    },
    {
        "id": "inc-live-004",
        "service_name": "user-service",
        "alert_name": "NetworkJitterP3",
        "severity": "P3",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ", time.localtime(time.time() - 900)),
        "status": "FILTERED_FALSE_ALARM",
        "metrics": {"error_rate": 0.0, "p99_latency_ms": 110.0},
        "raw_logs": "",
        "diagnosed": True,
        "root_cause": "瞬时偶发网络抖动 (误报过滤)",
        "remediation_cmd": "无须处置 (自动抑制)",
    },
]

COPILOT_HISTORY: List[Dict[str, Any]] = [
    {
        "role": "assistant",
        "content": "您好！我是 OpsPilot 智能运维助手 (由 DeepSeek 与本地 AIOps 规则底座联合驱动)。我已经接入生产时序监控、Drain 日志聚类引擎与 Go AST 安全审计沙箱。您可以随时向我查询指标走势、排查故障根因、审查 Shell 命令安全，或生成成对高可用自愈预案！",
        "tool_calls": [],
        "remediation_card": None,
    }
]

# 动态指标时序滑动窗口 (供前端 Chart.js 动态走势大盘渲染)
METRIC_HISTORY: List[Dict[str, Any]] = []

def init_metric_history():
    now = time.time()
    for i in range(20, -1, -1):
        t_str = time.strftime("%H:%M:%S", time.localtime(now - i * 4))
        METRIC_HISTORY.append({
            "time": t_str,
            "qps": 4600 + int(math.sin(i * 0.4) * 80),
            "latency": round(28.0 + math.cos(i * 0.3) * 2.5, 1),
            "error_rate": 0.03,
            "cpu": round(36.0 + (i % 5) * 0.8, 1),
            "mem": round(61.0 + (i % 4) * 0.5, 1),
        })

init_metric_history()

def update_metric_history():
    now = time.time()
    t_str = time.strftime("%H:%M:%S", time.localtime(now))

    # 优先使用已激活且在线的 Linux 虚拟机真实遥测
    active_host = linux_host_manager.get_active_host()
    if active_host is not None and active_host.status == "ONLINE":
        snap = linux_host_manager.get_cached_telemetry(active_host.host_id)
        if snap is None or (now - snap.collected_at) >= 5.0:
            snap = linux_host_manager.collect_host_telemetry(active_host.host_id)
        if snap is not None and not snap.error:
            failed_units = sum(1 for u in (snap.systemd_units or []) if u.active == "failed")
            METRIC_HISTORY.append({
                "time": t_str,
                "qps": max(10, snap.tcp_established * 12),
                "latency": round(10.0 + snap.load_1m * 15.0, 1),
                "error_rate": round(failed_units * 2.5, 2),
                "cpu": round(snap.cpu_pct, 1),
                "mem": round(snap.mem_pct, 1),
                "disk": round(snap.disk_pct, 1),
                "load_1m": round(snap.load_1m, 2),
                "tcp_established": snap.tcp_established,
                "source": "linux_live",
            })
            if len(METRIC_HISTORY) > 25:
                METRIC_HISTORY.pop(0)
            return

    # 查找是否有待处理的未闭环告警
    pending_alerts = [a for a in ACTIVE_ALERTS if a.get("status") == "PENDING"]

    if pending_alerts:
        top_alert = pending_alerts[0]
        alert_name = str(top_alert.get("alert_name", "")).lower()
        custom_metrics = top_alert.get("metrics", {})

        # 1. 内存突增 / OOM 故障
        if "memory" in alert_name or "oom" in alert_name:
            qps = 3800 + random.randint(-40, 40)
            lat = 180.0 + random.uniform(-10, 20)
            err = 9.5 + random.uniform(-0.5, 1.0)
            cpu = 72.0 + random.uniform(-2, 3)
            mem = 96.8 + random.uniform(-0.5, 1.0)  # 内存打满飙升到 96%+!
        # 2. 5xx 错误率飙升与超时
        elif "5xx" in alert_name or "latency" in alert_name or "spike" in alert_name:
            qps = 2100 + random.randint(-50, 50)   # QPS 暴跌腰斩
            lat = 1550.0 + random.uniform(-40, 60) # 延迟飙升到 1500ms+!
            err = 43.5 + random.uniform(-1.5, 2.5) # 5xx 错误率飙升到 43%+!
            cpu = 78.0 + random.uniform(-2, 2)
            mem = 66.0 + random.uniform(-1, 1)
        # 3. 磁盘打满 / ENOSPC
        elif "disk" in alert_name or "enospc" in alert_name:
            qps = 3100 + random.randint(-50, 50)
            lat = 390.0 + random.uniform(-20, 30)
            err = 24.5 + random.uniform(-1.0, 1.5)
            cpu = 89.0 + random.uniform(-2, 2)     # IO 饱和 CPU 飙升到 89%+!
            mem = 73.0 + random.uniform(-1, 1)
        # 4. 配置错误 / 重载失败
        elif "reload" in alert_name or "nginx" in alert_name or "syntax" in alert_name:
            qps = 3400 + random.randint(-50, 50)
            lat = 85.0 + random.uniform(-5, 10)
            err = 18.0 + random.uniform(-1, 1)
            cpu = 54.0 + random.uniform(-2, 2)
            mem = 65.0 + random.uniform(-1, 1)
        # 5. 轻微网络抖动 (P3 误报)
        elif "jitter" in alert_name:
            qps = 4450 + random.randint(-40, 40)
            lat = 110.0 + random.uniform(-5, 8)    # 轻微抖动
            err = 0.08 + random.uniform(0.0, 0.03)
            cpu = 38.0 + random.uniform(-1, 1)
            mem = 62.0 + random.uniform(-1, 1)
        # 6. 其他通用自定义指标
        else:
            qps = int(custom_metrics.get("qps", 2400 + random.randint(-50, 50)))
            lat = float(custom_metrics.get("p99_latency_ms", 1200.0 + random.uniform(-30, 40)))
            raw_err = float(custom_metrics.get("error_rate", 0.35))
            err = raw_err * 100 if raw_err <= 1.0 else raw_err
            cpu = float(custom_metrics.get("cpu", 75.0))
            mem = float(custom_metrics.get("memory_usage_percent", 88.0))
    else:
        # 无任何待处置故障：全集群处于绿色健康高可用状态
        qps = 4600 + random.randint(-60, 60)
        lat = 28.5 + random.uniform(-2, 3)
        err = 0.03 + random.uniform(0.0, 0.02)
        cpu = 36.5 + random.uniform(-1.5, 1.5)
        mem = 61.5 + random.uniform(-1.0, 1.0)

    METRIC_HISTORY.append({
        "time": t_str,
        "qps": qps,
        "latency": round(lat, 1),
        "error_rate": round(err, 2),
        "cpu": round(cpu, 1),
        "mem": round(mem, 1),
    })
    if len(METRIC_HISTORY) > 25:
        METRIC_HISTORY.pop(0)

# 单例组件
retriever = RunbookRetriever()
OPS_DAEMON_URL = os.getenv("OPS_DAEMON_URL", "http://127.0.0.1:50051").rstrip("/")
daemon_client = OpsDaemonClient(base_url=OPS_DAEMON_URL)

try:
    from web.copilot_engine import CopilotEngine, CopilotToolRegistry
except ImportError:
    from copilot_engine import CopilotEngine, CopilotToolRegistry

copilot_engine = CopilotEngine(llm_client=ops_llm_client, retriever=retriever)


def get_system_status() -> Dict[str, Any]:
    """获取核心底座与智能体健康状态"""
    # 检查 Go Daemon (同步探针)
    go_daemon_ok = daemon_client.is_healthy_sync()

    # 检查已激活 Linux 主机状态
    active_host = linux_host_manager.get_active_host()
    linux_summary = {
        "connected": bool(active_host and active_host.status == "ONLINE"),
        "active_host_id": active_host.host_id if active_host else None,
        "name": active_host.name if active_host else "",
        "ip": active_host.ip if active_host else "",
        "hostname": active_host.hostname if active_host else "",
        "os_info": active_host.os_info if active_host else "",
        "status": active_host.status if active_host else "SANDBOX",
        "connection_mode": active_host.connection_mode if active_host else "sandbox",
        "total_hosts": len(linux_host_manager.list_hosts()),
    }

    # 检查 LLM
    ops_llm_client.reload_config()
    llm_cfg = ops_llm_client.config
    llm_ready = ops_llm_client.is_configured()

    # 检查审批工单数量
    tickets = approval_manager.list_tickets()
    pending_tickets = [t for t in tickets if t.status == ApprovalStatus.PENDING]

    return {
        "status": "operational",
        "uptime_seconds": int(time.time()),
        "go_daemon": {
            "connected": go_daemon_ok,
            "endpoint": daemon_client.base_url,
            "ast_security": "ENABLED",
            "docker_sandbox": "ACTIVE",
        },
        "linux_host": linux_summary,
        "llm": {
            "configured": llm_ready,
            "provider": llm_cfg.provider,
            "model": llm_cfg.model_name,
            "base_url": llm_cfg.base_url,
            "temperature": llm_cfg.temperature,
            "masked_key": (llm_cfg.api_key[:6] + "..." + llm_cfg.api_key[-4:]) if len(llm_cfg.api_key) > 10 else ("Configured" if llm_ready else "None"),
        },
        "orchestrator": {
            "engine": "LangGraph StateGraph",
            "agent_nodes_count": 9,
            "active_mode": "Auto-Healing",
        },
        "rag": {
            "loaded_runbooks": len(retriever.runbooks),
            "version": "RAG 2.0 Hybrid",
        },
        "stats": {
            "active_alerts": len([a for a in ACTIVE_ALERTS if a["status"] == "PENDING"]),
            "pending_approvals": len(pending_tickets),
            "today_healed": 24,
            "success_rate": 99.4,
            "avg_recovery_seconds": 1.85,
            "security_blocks_count": 47 + len(security_analytics_engine.violations),
        },
    }


def get_service_metrics() -> Dict[str, Any]:
    """微服务实时拓扑与动态滑动窗口指标监控"""
    update_metric_history()
    latest = METRIC_HISTORY[-1]
    return {
        "summary": {
            "cluster_qps": latest["qps"],
            "avg_p99_latency_ms": latest["latency"],
            "error_rate_pct": latest["error_rate"],
            "cpu_util_pct": latest["cpu"],
            "mem_util_pct": latest["mem"],
        },
        "history": list(METRIC_HISTORY),
        "services": [
            {
                "name": "payment-gateway",
                "tier": "Tier-1 Gateway",
                "status": "warning" if any(a["service_name"] == "payment-gateway" and a["status"] == "PENDING" for a in ACTIVE_ALERTS) else "healthy",
                "qps": 2400,
                "latency_p99": 1420.0 if any(a["service_name"] == "payment-gateway" and a["status"] == "PENDING" for a in ACTIVE_ALERTS) else 38.2,
                "error_rate": 0.35 if any(a["service_name"] == "payment-gateway" and a["status"] == "PENDING" for a in ACTIVE_ALERTS) else 0.001,
                "replicas": "3/3",
                "cpu": "58%",
                "mem": "72%",
            },
            {
                "name": "trade-svc",
                "tier": "Core Service",
                "status": "critical" if any(a["service_name"] == "trade-svc" and a["status"] == "PENDING" for a in ACTIVE_ALERTS) else "healthy",
                "qps": 1850,
                "latency_p99": 28.5,
                "error_rate": 0.05,
                "replicas": "2/2",
                "cpu": "84%",
                "mem": "96%",
            },
            {
                "name": "order-svc",
                "tier": "Core Service",
                "status": "healthy",
                "qps": 1200,
                "latency_p99": 45.0,
                "error_rate": 0.0,
                "replicas": "4/4",
                "cpu": "35%",
                "mem": "54%",
            },
            {
                "name": "nginx-gateway",
                "tier": "Edge Ingress",
                "status": "healthy",
                "qps": 4680,
                "latency_p99": 12.0,
                "error_rate": 0.0,
                "replicas": "2/2",
                "cpu": "22%",
                "mem": "31%",
            },
            {
                "name": "redis-cluster",
                "tier": "Cache Layer",
                "status": "healthy",
                "qps": 12400,
                "latency_p99": 1.8,
                "error_rate": 0.0,
                "replicas": "6/6 Nodes",
                "cpu": "29%",
                "mem": "48%",
            },
            {
                "name": "mysql-master",
                "tier": "Persistence Layer",
                "status": "healthy",
                "qps": 2100,
                "latency_p99": 14.5,
                "error_rate": 0.0,
                "replicas": "Primary + 2 Replica",
                "cpu": "45%",
                "mem": "62%",
            },
        ],
    }
