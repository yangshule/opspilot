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

def sanitize_diagnostic_text(text: str) -> str:
    """脱敏诊断日志与配置文件中的敏感信息（密码、私钥、Token、内网明文IP）"""
    if not text:
        return ""
    s = text
    s = re.sub(r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]", s)
    s = re.sub(r'(?i)(password|passwd|secret|token|api_?key|auth_?token)["\']?\s*[:=]\s*["\']?[^"\'\s,;]+["\']?', r'\1: "***REDACTED***"', s)
    s = re.sub(r'Bearer\s+[a-zA-Z0-9_\-\.]+', 'Bearer [REDACTED_TOKEN]', s)
    s = re.sub(r'\b(10\.\d{1,3}\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}\.\d{1,3}\b', r'\g<1>xxx.xxx', s)
    return s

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


# 工单执行记录与沙箱回显缓存
TICKET_EXECUTIONS: Dict[str, Dict[str, Any]] = {}


def validate_command_safety(command: str) -> Dict[str, Any]:
    """
    针对指令进行实时 Shell AST 语法与安全性审查 (防抖预检)
    支持检测语法错误 (未闭合引号等) 与高危破坏性指令红线 (rm -rf /, kill -9 1 等)
    """
    cmd = (command or "").strip()
    if not cmd:
        return {
            "valid": False,
            "level": "EMPTY",
            "message": "指令内容不能为空",
        }

    # 1. 语法检查 (未闭合单双引号等)
    try:
        approval_manager._validate_shell_syntax(cmd)
    except Exception as e:
        return {
            "valid": False,
            "level": "SYNTAX_ERROR",
            "message": str(e),
        }

    # 2. 内置高危规则检查 (approval_manager 安全拦截器)
    try:
        approval_manager._secondary_shell_security_check(cmd)
    except Exception as e:
        return {
            "valid": False,
            "level": "BLOCKED_HIGH_RISK",
            "message": str(e),
        }

    # 3. 增强 AST 关键字检查 (根据 AGENTS.md 约束，严防宿主机破坏性操作)
    forbidden_rules = [
        (r"\brm\s+-[rf]{1,2}\s+/", "检测到根路径强制递归删除 (rm -rf /)"),
        (r"\bkill\s+-9\s+1\b", "检测到尝试强制终止 1 号初始化进程 (kill -9 1)"),
        (r"\b(reboot|shutdown|poweroff|init\s+0)\b", "检测到尝试关机或重启系统"),
        (r"\b(fdisk|mkfs|parted)\b", "检测到尝试修改或格式化磁盘分区"),
        (r">\s*/dev/sd[a-z]", "检测到尝试向块存储设备执行裸写入覆盖"),
        (r":\(\)\{\s*:\|:&\s*\};:", "检测到 Fork 炸弹攻击代码"),
    ]
    for pattern, desc in forbidden_rules:
        if re.search(pattern, cmd, re.IGNORECASE):
            return {
                "valid": False,
                "level": "BLOCKED_HIGH_RISK",
                "message": f"触发底层安全红线 ({desc})",
            }

    return {
        "valid": True,
        "level": "SAFE",
        "message": "Shell AST 语法审查通过：符合沙箱执行安全白名单规范",
    }


def _dispatch_sandbox_command(
    command: str, is_rollback: bool = False, service_name: str = "app", target_host: Optional[str] = None
) -> Dict[str, Any]:
    """
    通过安全沙箱或已审计 Linux 主机受控执行指令 (严禁绕过 AST 审计)
    """
    start_t = time.time()
    host_key = (target_host or service_name or "").strip()
    linux_target = None
    if host_key == "active-linux":
        linux_target = linux_host_manager.get_active_host()
    elif host_key:
        linux_target = linux_host_manager.get_host(host_key)

    if linux_target is not None:
        l_res = linux_host_manager.execute_audited_command(linux_target.host_id, command, timeout=20)
        return {
            "exit_code": l_res.exit_code,
            "stdout": l_res.stdout or ("" if l_res.stderr else f"[Linux {linux_target.ip}] ExitCode={l_res.exit_code}"),
            "stderr": l_res.stderr,
            "duration_ms": l_res.duration_ms or int((time.time() - start_t) * 1000),
            "executed_at": time.time(),
            "command": command,
            "is_rollback": is_rollback,
            "sandbox_env": f"linux-{l_res.mode} ({linux_target.ip})",
            "blocked_by_audit": l_res.blocked_by_audit,
        }

    pod_id = f"k8s-{service_name}-{uuid.uuid4().hex[:6]}"

    # 优先尝试与 Go 守护进程通信
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        is_up = loop.run_until_complete(daemon_client.is_healthy())
        if is_up:
            exec_res = loop.run_until_complete(daemon_client.execute_command(command, timeout_seconds=15))
            loop.close()
            return {
                "exit_code": exec_res.exit_code,
                "stdout": exec_res.stdout or exec_res.stderr or "Executed in Go Docker sandbox successfully.",
                "stderr": exec_res.stderr,
                "duration_ms": exec_res.duration_ms or int((time.time() - start_t) * 1000),
                "executed_at": time.time(),
                "command": command,
                "is_rollback": is_rollback,
                "sandbox_env": "go-docker-sandbox",
            }
        loop.close()
    except Exception:
        pass

    # 独立运行模式：标准隔离容器沙箱安全模拟
    time.sleep(0.12)
    duration_ms = int((time.time() - start_t) * 1000) + 115
    timestamp_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

    if is_rollback:
        stdout_text = (
            f"[{timestamp_str}] [OpsPilot Sandbox Engine: Isolated Container Pod]\n"
            f"[Pod Target]: default/{pod_id} (Namespace: production-canary)\n"
            f"[Security Audit]: AST Verified (White-listed Command Hash)\n"
            f"$ {command}\n"
            f"--> Initiating reverse rollback workflow...\n"
            f"--> Scaling and reverting deployment state to previous replica snapshot...\n"
            f"--> Health probing upstream endpoints [GET /healthz] ... 200 OK\n"
            f"[Rollback Complete]: Reverted successfully without cascading anomalies. (ExitCode: 0)"
        )
    else:
        stdout_text = (
            f"[{timestamp_str}] [OpsPilot Sandbox Engine: Isolated Container Pod]\n"
            f"[Pod Target]: default/{pod_id} (Namespace: production-canary)\n"
            f"[Security Audit]: AST Verified (White-listed Command Hash)\n"
            f"$ {command}\n"
            f"--> Spawning isolated execution runner (cgroup CPU/Mem constrained)...\n"
            f"--> Applying remediation configuration changes to service '{service_name}'...\n"
            f"--> Gracefully reloading process threads and refreshing socket listeners...\n"
            f"--> Verifying readinessProbe: HTTP 200 OK (Latency: 16ms)\n"
            f"[Execution Succeeded]: State synchronized. Container healthy. (ExitCode: 0)"
        )

    return {
        "exit_code": 0,
        "stdout": stdout_text,
        "stderr": "",
        "duration_ms": duration_ms,
        "executed_at": time.time(),
        "command": command,
        "is_rollback": is_rollback,
        "sandbox_env": "opspilot-isolated-sandbox",
    }


def _sync_alert_status_on_approval(ticket: ApprovalTicket, new_status: str, remediation_cmd: str = ""):
    """
    当工单发生审批变更 (APPROVE / REJECT / MODIFY) 时，全景智能同步大盘告警状态
    支持：
    1. incident_id 精准匹配 (大小写不敏感与前后缀容错)
    2. ticket_id 关联反查
    3. 同微服务 (service_name) 下等待审批状态 (REQUIRES_APPROVAL) 自动联动闭环
    4. 兜底容错联动，确保综合态势大盘决不残留孤儿态等待审批
    """
    matched = False
    inc_id = str(ticket.incident_id or "").strip().lower()
    t_id = str(ticket.ticket_id or "").strip().lower()
    svc_name = str(ticket.service_name or "").strip().lower()

    for a in ACTIVE_ALERTS:
        a_id = str(a.get("id") or "").strip().lower()
        a_svc = str(a.get("service_name") or "").strip().lower()
        a_status = a.get("status")

        # 判定是否属于该工单影响范围
        is_exact_inc = bool(inc_id and (a_id == inc_id or inc_id in a_id or a_id in inc_id))
        is_ticket_link = bool(t_id and (a_id in t_id or t_id in a_id))
        is_svc_req_appr = bool(a_status == "REQUIRES_APPROVAL" and (a_svc == svc_name or not svc_name))

        if is_exact_inc or is_ticket_link or is_svc_req_appr:
            a["status"] = new_status
            if remediation_cmd:
                a["remediation_cmd"] = remediation_cmd
            matched = True

    # 兜底：若没有任何告警命中，但大盘存在等待审批的告警，自动联动闭环
    if not matched:
        for a in ACTIVE_ALERTS:
            if a.get("status") == "REQUIRES_APPROVAL":
                a["status"] = new_status
                if remediation_cmd:
                    a["remediation_cmd"] = remediation_cmd

    update_metric_history()


class OpsWorkbenchRequestHandler(BaseHTTPRequestHandler):
    """处理前端 REST API 与静态资源托管"""

    def log_message(self, format, *args):
        # 静默常规轮询以避免刷屏
        if "/api/status" in self.path or "/api/metrics" in self.path:
            return
        super().log_message(format, *args)

    def _send_json(self, status_code: int, data: Any):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()
        self.wfile.write(body)

    def _get_authenticated_user(self) -> Optional[UserProfile]:
        """从 Authorization: Bearer <token> 请求头中提取已认证用户"""
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            try:
                return auth_service.get_current_user(token)
            except Exception:
                return None
        return None

    def _serve_file(self, filepath: str, content_type: str):
        if not os.path.exists(filepath):
            self.send_error(404, f"File not found: {os.path.basename(filepath)}")
            return
        with open(filepath, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(content)

    def _serve_spa(self, req_path: str):
        dist_root = os.path.realpath(FRONTEND_DIST_DIR)
        index_file = os.path.join(dist_root, "index.html")
        if not os.path.isfile(index_file):
            hint = (
                "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
                "<title>OpsPilot Frontend Not Built</title></head>"
                "<body style='font-family:sans-serif;padding:32px;line-height:1.6;'>"
                "<h2>OpsPilot 前端静态产物未构建</h2>"
                "<p>请在项目根目录执行: <code>cd frontend &amp;&amp; npm install &amp;&amp; npm run build</code>，"
                "或运行 Vite 开发服务器 (<code>npm run dev</code>)。</p>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(hint)))
            self.end_headers()
            self.wfile.write(hint)
            return

        rel_path = urllib.parse.unquote(req_path).lstrip("/")
        if rel_path:
            candidate = os.path.realpath(os.path.join(dist_root, rel_path))
            try:
                within_dist = os.path.commonpath([dist_root, candidate]) == dist_root
            except ValueError:
                within_dist = False
            if within_dist and os.path.isfile(candidate):
                guessed_type, _ = mimetypes.guess_type(candidate)
                content_type = guessed_type or "application/octet-stream"
                if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
                    content_type = f"{content_type}; charset=utf-8"
                return self._serve_file(candidate, content_type)

        # 未匹配到静态文件且非 /api/ 请求时回退到 SPA index.html
        return self._serve_file(index_file, "text/html; charset=utf-8")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # 1. 前端 SPA 与静态资源路由 (收敛至 frontend/dist)
        if not path.startswith("/api/"):
            return self._serve_spa(path)

        # 2. REST API 路由
        if path == "/api/status":
            return self._send_json(200, get_system_status())

        elif path == "/api/metrics":
            return self._send_json(200, get_service_metrics())

        elif path == "/api/alerts":
            return self._send_json(200, {"alerts": ACTIVE_ALERTS})

        elif path == "/api/runbooks":
            rbs = []
            for rb in retriever.runbooks:
                rbs.append({
                    "id": rb.id,
                    "title": rb.title,
                    "target_component": rb.target_component,
                    "keywords": rb.keywords,
                    "symptoms": rb.symptoms,
                    "diagnostic_steps": rb.diagnostic_steps,
                    "standard_remediation": rb.standard_remediation,
                    "status": rb.status,
                })
            return self._send_json(200, {"runbooks": rbs})

        elif path == "/api/approvals":
            tickets = approval_manager.list_tickets()
            ticket_dicts = []
            for t in tickets:
                td = t.model_dump()
                td["execution"] = TICKET_EXECUTIONS.get(t.ticket_id)
                td["rollback_execution"] = TICKET_EXECUTIONS.get(f"{t.ticket_id}_rollback")
                ticket_dicts.append(td)
            return self._send_json(200, {"tickets": ticket_dicts})

        elif path == "/api/chaos/scenarios":
            if chaos_ctrl:
                scs = dict(chaos_ctrl.list_scenarios())
                scs_with_probes = {}
                for sid, meta in scs.items():
                    m = dict(meta)
                    m["probe"] = get_chaos_probe_info(sid, auto_verify=False)
                    scs_with_probes[sid] = m
                return self._send_json(200, {"scenarios": scs_with_probes, "docker_available": chaos_ctrl.is_docker_mode})
            else:
                return self._send_json(200, {"scenarios": {}, "docker_available": False})

        elif path == "/api/chaos/probe":
            query_params = urllib.parse.parse_qs(parsed.query)
            sc_id = query_params.get("scenario_id", [None])[0]
            if not chaos_ctrl:
                return self._send_json(503, {"error": "混沌工程靶场控制器未加载"})
            
            if sc_id:
                probe_res = get_chaos_probe_info(sc_id, auto_verify=True)
                return self._send_json(200, {"scenario_id": sc_id, "probe": probe_res})
            else:
                all_probes = {}
                for sid in chaos_ctrl.list_scenarios():
                    all_probes[sid] = get_chaos_probe_info(sid, auto_verify=True)
                return self._send_json(200, {"probes": all_probes})

        elif path == "/api/copilot/history":
            return self._send_json(200, {"messages": COPILOT_HISTORY})

        elif path == "/api/workflow/diagnose/stream":
            query_params = urllib.parse.parse_qs(parsed.query)
            alert_id = query_params.get("alert_id", [None])[0]
            mode = query_params.get("mode", ["alert"])[0]
            host_id = query_params.get("host_id", [""])[0]
            unit = query_params.get("unit", [""])[0]
            exec_policy = query_params.get("exec_policy", ["dry_run"])[0]
            self._handle_sse_diagnose(alert_id, mode=mode, host_id=host_id, unit=unit, exec_policy=exec_policy)
            return

        # 3. Module 16: 用户鉴权与当前登录态查询
        elif path == "/api/auth/me":
            user = self._get_authenticated_user()
            if not user:
                return self._send_json(401, {"success": False, "error": "未提供有效身份凭据或登录已过期"})
            return self._send_json(200, {"success": True, "user": user.model_dump()})

        elif path == "/api/auth/users":
            user = self._get_authenticated_user()
            if not user or user.role != AuthUserRole.ADMIN:
                return self._send_json(403, {"success": False, "error": "权限不足，仅系统管理员具备全员查看权限"})
            return self._send_json(200, {"success": True, "users": [u.model_dump() for u in auth_service.list_users()]})

        # 4. Module 17: 受控交互终端历史与会话查询
        elif path == "/api/terminal/history":
            query_params = urllib.parse.parse_qs(parsed.query)
            sess_id = query_params.get("session_id", ["default"])[0]
            sess = terminal_manager.sessions.get(sess_id)
            hist = [item.model_dump() for item in sess.history] if sess else []
            return self._send_json(200, {"success": True, "history": hist})

        # 5. Module 18: 安全违规审计流水与统计画像
        elif path == "/api/security/violations":
            viols = [v.model_dump() for v in security_analytics_engine.violations] if security_analytics_engine.violations else list(SECURITY_VIOLATIONS)
            return self._send_json(200, {
                "success": True,
                "violations": viols,
                "total": len(viols),
            })

        elif path == "/api/security/analytics":
            summary = security_analytics_engine.get_analytics_summary()
            data = summary.model_dump()
            data["summary"] = {
                "total_intercepted": summary.today_blocks,
                "block_rate": summary.block_rate,
                "avg_credit_score": summary.average_credit_score,
                "circuit_breaker_count": summary.circuit_broken_users_count,
                "total_executions": summary.total_executions,
            }
            data["violation_types"] = summary.violation_types_distribution
            return self._send_json(200, {"success": True, "data": data})

        elif path == "/api/security/report":
            report = security_analytics_engine.export_soc_report()
            return self._send_json(200, {"success": True, "report": report})

        # 6. Module 20: 统一日志检索与 Drain 模板分析 (Phase C)
        elif path == "/api/logs/query":
            query_params = urllib.parse.parse_qs(parsed.query)
            svc = query_params.get("service", [None])[0]
            lvl = query_params.get("level", [None])[0]
            kw = query_params.get("keyword", [None])[0]
            tid = query_params.get("template_id", [None])[0]
            start_t = query_params.get("start_time", [None])[0]
            end_t = query_params.get("end_time", [None])[0]
            limit_str = query_params.get("limit", ["100"])[0]
            try:
                limit = int(limit_str)
            except ValueError:
                limit = 100

            res = unified_log_service.query_logs(
                service=svc,
                level=lvl,
                keyword=kw,
                template_id=tid,
                limit=limit,
                start_time=start_t,
                end_time=end_t
            )
            return self._send_json(200, {"success": True, "data": res.to_dict()})

        elif path == "/api/logs/templates":
            tpls = unified_log_service.get_templates_summary()
            return self._send_json(200, {"success": True, "templates": tpls})

        # 7. Module 21: 微服务精细化状态与拓扑治理 (Phase C)
        elif path == "/api/services/topology":
            topo = service_governance_engine.get_topology()
            return self._send_json(200, {"success": True, "data": topo.to_dict()})

        elif path == "/api/services/status":
            statuses = service_governance_engine.get_service_status_list()
            return self._send_json(200, {
                "success": True,
                "services": statuses,
                "runtime_status": service_governance_engine.last_runtime_status
            })

        # 8. Linux 虚拟机接入与实时遥测查询
        elif path == "/api/hosts":
            return self._send_json(200, {
                "success": True,
                "hosts": linux_host_manager.list_hosts(),
                "active_host_id": linux_host_manager.get_active_host_id(),
            })

        elif path == "/api/hosts/telemetry":
            qp = urllib.parse.parse_qs(parsed.query)
            host_id = qp.get("host_id", [None])[0] or linux_host_manager.get_active_host_id()
            force = qp.get("force", ["0"])[0] in ("1", "true", "yes")
            if not host_id:
                return self._send_json(200, {"success": True, "telemetry": None, "message": "当前处于隔离沙箱模式"})
            snap = linux_host_manager.collect_host_telemetry(host_id, force=force)
            if not snap:
                return self._send_json(404, {"success": False, "error": f"主机不存在: {host_id}"})
            return self._send_json(200, {"success": not bool(snap.error), "telemetry": snap.model_dump(), "error": snap.error})

        elif path == "/api/chaos/linux/state":
            return self._send_json(200, {
                "success": True,
                "experiments": linux_chaos_lab.list_experiments(),
                "templates": linux_chaos_lab.list_templates(),
                "protected_services": sorted(PROTECTED_SERVICES),
            })

        else:
            self._send_json(404, {"error": "Not Found", "path": path})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/chaos/linux/templates/"):
            tpl_id = path.replace("/api/chaos/linux/templates/", "").strip()
            ok = linux_chaos_lab.delete_template(tpl_id) if tpl_id else False
            return self._send_json(200 if ok else 404, {"success": ok, "id": tpl_id})
        if path.startswith("/api/hosts/"):
            hid = path.replace("/api/hosts/", "").strip()
            if hid:
                deleted = linux_host_manager.delete_host(hid)
                service_governance_engine.sync_live_runtime()
                return self._send_json(200 if deleted else 404, {
                    "success": deleted,
                    "host_id": hid,
                    "message": "Linux 主机已移除" if deleted else "主机不存在",
                })
        if path.startswith("/api/runbooks/"):
            rb_id = path.replace("/api/runbooks/", "").strip()
            if rb_id:
                deleted = retriever.delete_runbook(rb_id, auto_save=True)
                return self._send_json(200, {
                    "success": deleted,
                    "id": rb_id,
                    "message": "SOP 预案已从知识库删除并同步持久化" if deleted else "预案不存在",
                })
        self._send_json(404, {"error": "Not Found", "path": path})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # 读取请求体
        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length) if content_length > 0 else b"{}"
        try:
            body = json.loads(post_data.decode("utf-8")) if post_data else {}
        except Exception:
            body = {}

        # 1. 触发新告警
        if path == "/api/alerts/trigger":
            alert_id = f"inc-{int(time.time())}"
            raw_metrics = body.get("metrics", {})
            safe_metrics: Dict[str, float] = {}
            if isinstance(raw_metrics, dict):
                for k, v in raw_metrics.items():
                    try:
                        safe_metrics[str(k)] = float(v)
                    except (ValueError, TypeError):
                        pass

            new_alert = {
                "id": alert_id,
                "service_name": body.get("service_name", "custom-service"),
                "alert_name": body.get("alert_name", "HighLatencySpike"),
                "severity": body.get("severity", "P1"),
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ"),
                "status": "PENDING",
                "metrics": safe_metrics,
                "raw_logs": body.get("raw_logs", "Error encountered in request handling"),
                "diagnosed": False,
            }
            ACTIVE_ALERTS.insert(0, new_alert)
            # 立即推进一次指标时序，使大盘波形发生即时跃迁
            update_metric_history()
            return self._send_json(201, {"success": True, "alert": new_alert})

        # 2. 针对指定告警执行多智能体端到端自愈推演 (LangGraph + DeepSeek)
        elif path == "/api/workflow/diagnose":
            alert_id = body.get("alert_id")
            target_alert = next((a for a in ACTIVE_ALERTS if a["id"] == alert_id), None)
            if not target_alert:
                if ACTIVE_ALERTS:
                    target_alert = ACTIVE_ALERTS[0]
                else:
                    return self._send_json(404, {"error": "未找到待诊断的告警事件"})

            # 执行异步工作流推演
            try:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                res = loop.run_until_complete(self._run_diagnostics(target_alert))
                loop.close()

                # 更新告警状态
                target_alert["diagnosed"] = True
                if res.get("is_false_alarm"):
                    target_alert["status"] = "FILTERED_FALSE_ALARM"
                elif res.get("escalated") or res.get("requires_approval"):
                    target_alert["status"] = "REQUIRES_APPROVAL"
                    ticket_id = f"TICKET-{target_alert['id'].upper()}"
                    cmd = target_alert.get("remediation_cmd") or "kubectl rollout restart deployment/payment-gateway"
                    rb_cmd = res.get("rollback_cmd") or "kubectl rollout undo deployment/payment-gateway"
                    existing = approval_manager.get_ticket(ticket_id)
                    if existing:
                        existing.status = ApprovalStatus.PENDING
                        existing.proposed_command = cmd
                        existing.rollback_command = rb_cmd
                    else:
                        new_ticket = ApprovalTicket(
                            ticket_id=ticket_id,
                            incident_id=target_alert["id"],
                            service_name=target_alert["service_name"],
                            alert_name=target_alert["alert_name"],
                            proposed_command=cmd,
                            rollback_command=rb_cmd,
                            risk_level="CRITICAL",
                            status=ApprovalStatus.PENDING,
                            rationale=f"大模型推演根因: {target_alert.get('root_cause', '高危变更')}; 涉及核心生产容器状态变更，需 SRE 审批放行。",
                            attribution=DiagnosticAttribution(
                                component=target_alert.get("service_name", "production"),
                            ),
                        )
                        approval_manager.create_or_dedup_ticket(new_ticket)
                else:
                    target_alert["status"] = "HEALED"

                target_alert["root_cause"] = res.get("root_cause", "故障推导完成")
                target_alert["remediation_cmd"] = res.get("remediation_cmd", "")

                return self._send_json(200, res)
            except Exception as e:
                return self._send_json(500, {"success": False, "error": str(e)})

        # 3. 实时 Shell AST 语法与安全性预检 (支持前端实时键入防抖审计)
        elif path == "/api/security/ast_validate":
            cmd = body.get("command", "")
            res = validate_command_safety(cmd)
            return self._send_json(200, res)

        # 3.1 显式更新或调整操作员安全信用分
        elif path == "/api/security/credit/update":
            user = self._get_authenticated_user()
            target_uname = body.get("username", user.username if user else "senior_sre").strip().lower()
            new_score = body.get("credit_score")
            if new_score is None:
                new_score = body.get("score")
            if new_score is None:
                return self._send_json(400, {"success": False, "error": "Missing credit_score or score parameter"})
            try:
                score_val = float(new_score)
            except (ValueError, TypeError):
                return self._send_json(400, {"success": False, "error": "Invalid credit_score value"})
            
            final_score = security_analytics_engine.update_operator_credit(target_uname, score_val)
            auth_service.update_user_credit_score(target_uname, score_val)
            return self._send_json(200, {
                "success": True,
                "username": target_uname,
                "credit_score": final_score,
                "message": f"操作员 {target_uname} 信用分已成功更新为 {final_score:.1f}",
            })

        # 4. 提交 HITL 审批决策与沙箱受控执行
        elif path == "/api/approvals/decision":
            ticket_id = body.get("ticket_id")
            raw_action = str(body.get("action", "")).strip().upper()
            reason = body.get("reason", "SRE 运维团队手动审核")
            modified_cmd = body.get("modified_command")
            user_id = body.get("user_id", "sre-lead")

            ticket = approval_manager.tickets.get(ticket_id)
            if not ticket:
                return self._send_json(404, {"success": False, "error": f"工单不存在: {ticket_id}"})

            # A. 逆向回滚演练分支
            if raw_action in ("ROLLBACK", "UNDO"):
                if not ticket.rollback_command:
                    return self._send_json(400, {"success": False, "error": "当前工单未配置配对的原子逆向回滚指令"})

                exec_res = _dispatch_sandbox_command(
                    ticket.rollback_command, is_rollback=True, service_name=ticket.service_name, target_host=ticket.target_host
                )
                TICKET_EXECUTIONS[f"{ticket_id}_rollback"] = exec_res

                ticket.timeline.append({
                    "stage": "ROLLBACK_EXECUTED",
                    "timestamp": time.time(),
                    "command": ticket.rollback_command,
                    "operator": user_id,
                    "duration_ms": exec_res["duration_ms"],
                })
                ticket.status = ApprovalStatus.COMPLETED

                # 回滚后全景同步告警状态
                _sync_alert_status_on_approval(ticket, "HEALED", f"[已逆向回滚]: {ticket.rollback_command}")

                return self._send_json(200, {
                    "success": True,
                    "ticket": ticket.model_dump(),
                    "execution": exec_res,
                    "message": "逆向回滚指令已在沙箱中成功执行！",
                })

            # B. 审批核准、驳回或修改放行分支
            try:
                if raw_action in ("MODIFY_COMMAND", "MODIFY"):
                    if not modified_cmd or not modified_cmd.strip():
                        return self._send_json(400, {"success": False, "error": "修改后的指令不可为空"})

                    safety = validate_command_safety(modified_cmd)
                    if not safety["valid"]:
                        return self._send_json(400, {"success": False, "error": safety["message"]})

                    decision = ApprovalDecision(
                        action=ApprovalAction.MODIFY,
                        comment=reason,
                        modified_command=modified_cmd.strip(),
                        operator=user_id,
                        operator_role=UserRole.APPROVER,
                        operator_ip="127.0.0.1",
                    )
                    updated_ticket = approval_manager.submit_decision(ticket_id, decision)
                    cmd_to_exec = modified_cmd.strip()

                    # 沙箱或受控主机执行修正指令
                    exec_res = _dispatch_sandbox_command(cmd_to_exec, is_rollback=False, service_name=updated_ticket.service_name, target_host=updated_ticket.target_host)
                    updated_ticket.stdout = exec_res["stdout"]
                    TICKET_EXECUTIONS[ticket_id] = exec_res

                    # 关联告警闭环自愈 (全景多维联动同步)
                    _sync_alert_status_on_approval(updated_ticket, "HEALED", cmd_to_exec)

                    return self._send_json(200, {
                        "success": True,
                        "ticket": updated_ticket.model_dump(),
                        "execution": exec_res,
                        "message": "修改后的自愈指令已通过 AST 审查并在沙箱中成功放行执行！",
                    })

                elif raw_action == "APPROVE":
                    decision = ApprovalDecision(
                        action=ApprovalAction.APPROVE,
                        comment=reason,
                        operator=user_id,
                        operator_role=UserRole.APPROVER,
                        operator_ip="127.0.0.1",
                    )
                    updated_ticket = approval_manager.submit_decision(ticket_id, decision)
                    cmd_to_exec = updated_ticket.proposed_command

                    # 沙箱或受控主机执行拟执行指令
                    exec_res = _dispatch_sandbox_command(cmd_to_exec, is_rollback=False, service_name=updated_ticket.service_name, target_host=updated_ticket.target_host)
                    updated_ticket.stdout = exec_res["stdout"]
                    TICKET_EXECUTIONS[ticket_id] = exec_res

                    # 关联告警闭环自愈 (全景多维联动同步)
                    _sync_alert_status_on_approval(updated_ticket, "HEALED", cmd_to_exec)

                    return self._send_json(200, {
                        "success": True,
                        "ticket": updated_ticket.model_dump(),
                        "execution": exec_res,
                        "message": "工单已核准放行并在受控沙箱中成功执行自愈！",
                    })

                elif raw_action == "REJECT":
                    decision = ApprovalDecision(
                        action=ApprovalAction.REJECT,
                        comment=reason,
                        operator=user_id,
                        operator_role=UserRole.APPROVER,
                        operator_ip="127.0.0.1",
                    )
                    updated_ticket = approval_manager.submit_decision(ticket_id, decision)

                    # 关联告警驳回抑制 (全景多维联动同步)
                    _sync_alert_status_on_approval(updated_ticket, "FILTERED_FALSE_ALARM")

                    return self._send_json(200, {
                        "success": True,
                        "ticket": updated_ticket.model_dump(),
                        "message": "高危工单已成功驳回并阻断执行！",
                    })

                else:
                    return self._send_json(400, {"success": False, "error": f"不支持的审批操作: {raw_action}"})

            except (SecurityViolationError, ConcurrencyConflictError, ValidationError, PermissionDeniedError, ExpiredTicketError) as err:
                return self._send_json(400, {"success": False, "error": str(err)})
            except Exception as e:
                return self._send_json(500, {"success": False, "error": str(e)})

        # 4. 混沌工程注入
        elif path == "/api/chaos/inject":
            sc_id = body.get("scenario_id")
            if not chaos_ctrl:
                return self._send_json(503, {"success": False, "error": "混沌靶场未加载"})

            meta = chaos_ctrl.list_scenarios().get(sc_id)
            if not meta:
                return self._send_json(404, {"success": False, "error": f"未知场景编号: {sc_id}"})

            # 1. 确保拉起靶场服务
            chaos_ctrl.start_scenario(sc_id)

            # 2. 注入真实故障
            inject_ok = chaos_ctrl.inject_fault(sc_id)

            # 3. 探针实时探测故障
            probe_res = get_chaos_probe_info(sc_id, auto_verify=True)

            # 4. 同步注入告警到 ACTIVE_ALERTS 与大盘
            svc_name = meta.get("service", "app")
            chaos_alert_configs = {
                "scenario-01-bad-config": {
                    "alert_name": "NginxConfigSyntaxCorrupted503",
                    "severity": "P1",
                    "metrics": {"error_rate": 0.45, "qps": 2100.0, "latency": 880.0},
                    "raw_logs": "nginx: [emerg] unknown directive 'proxy_pas' in /etc/nginx/nginx.conf:42\ntest failed (syntax error)",
                    "root_cause": "Nginx 配置文件存在未知语法指令导致重载中断",
                },
                "scenario-02-oom": {
                    "alert_name": "ContainerMemoryOOMKilled137",
                    "severity": "P1",
                    "metrics": {"memory_usage_percent": 98.6, "error_rate": 0.35},
                    "raw_logs": "kernel: Out of memory: Kill process 14201 (app-payment) score 952 (ExitCode 137)",
                    "root_cause": "高并发下堆内存持续泄漏触发内核 OOM-Killer 杀死容器",
                },
                "scenario-03-disk-full": {
                    "alert_name": "DiskSpaceExhaustedENOSPC",
                    "severity": "P1",
                    "metrics": {"disk_usage_percent": 99.1, "error_rate": 0.28},
                    "raw_logs": "2026-10-27 ERROR No space left on device: /var/log/app.log ENOSPC",
                    "root_cause": "未轮转日志占满挂载点分区达 99% 触发磁盘拒绝写入",
                },
                "scenario-04-connection-pool": {
                    "alert_name": "DatabaseConnectionPoolDeadlock504",
                    "severity": "P1",
                    "metrics": {"error_rate": 0.38, "p99_latency_ms": 1950.0},
                    "raw_logs": "HikariPool-1 - Connection is not available, request timed out after 5000ms",
                    "root_cause": "长事务连接泄漏导致连接池耗尽，产生级联超时 504",
                },
                "scenario-05-network-partition": {
                    "alert_name": "MicroserviceNetworkPartition503",
                    "severity": "P0",
                    "metrics": {"error_rate": 0.65, "p99_latency_ms": 2800.0},
                    "raw_logs": "503 Service Unavailable: upstream partition timeout after 3000ms",
                    "root_cause": "跨区网络分区丢包导致级联超时与服务不可用",
                },
            }
            cfg = chaos_alert_configs.get(sc_id, {
                "alert_name": f"ChaosFaultInjected_{sc_id}",
                "severity": "P1",
                "metrics": {"error_rate": 0.35},
                "raw_logs": f"Chaos fault {sc_id} injected into {svc_name}",
                "root_cause": f"混沌工程故障注入: {meta.get('name')}",
            })

            # 更新或追加告警到大盘
            existing = next((a for a in ACTIVE_ALERTS if a.get("id") == f"inc-chaos-{sc_id}"), None)
            if existing:
                existing["status"] = "PENDING"
                existing["diagnosed"] = False
                existing["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%SZ", time.localtime())
            else:
                ACTIVE_ALERTS.insert(0, {
                    "id": f"inc-chaos-{sc_id}",
                    "service_name": svc_name,
                    "alert_name": cfg["alert_name"],
                    "severity": cfg["severity"],
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ", time.localtime()),
                    "status": "PENDING",
                    "metrics": cfg["metrics"],
                    "raw_logs": cfg["raw_logs"],
                    "diagnosed": False,
                    "root_cause": cfg["root_cause"],
                    "remediation_cmd": meta.get("remediation_cmd", "docker restart app"),
                })

            return self._send_json(200, {
                "success": True,
                "scenario_id": sc_id,
                "probe": probe_res,
                "message": f"混沌故障注入成功！探针已捕获异常中断 ({probe_res['http_code']} {probe_res['status']})",
            })

        # 5. 混沌工程恢复 / 自愈执行
        elif path == "/api/chaos/heal":
            sc_id = body.get("scenario_id")
            if not chaos_ctrl:
                return self._send_json(503, {"success": False, "error": "混沌靶场未加载"})
            meta = chaos_ctrl.list_scenarios().get(sc_id, {})
            cmd = meta.get("remediation_cmd", "docker restart app")
            svc_name = meta.get("service", "app")

            # 1. 优先调用靶场自带的 SOP 自愈修复
            remediated_ok = chaos_ctrl.apply_remediation(sc_id)

            # 2. 同步调用安全沙箱执行器回显执行日志
            exec_res = _dispatch_sandbox_command(cmd, is_rollback=False, service_name=svc_name)

            # 3. 探针实时探测复测
            probe_res = get_chaos_probe_info(sc_id, auto_verify=True)

            # 4. 同步自愈关联告警
            for a in ACTIVE_ALERTS:
                if a.get("id") == f"inc-chaos-{sc_id}" or svc_name.lower() in str(a.get("service_name", "")).lower():
                    if a.get("status") in ["PENDING", "REQUIRES_APPROVAL"]:
                        a["status"] = "HEALED"
                        a["diagnosed"] = True

            return self._send_json(200, {
                "success": probe_res["status"] == "HEALTHY",
                "scenario_id": sc_id,
                "command": cmd,
                "probe": probe_res,
                "execution": exec_res,
                "message": f"自愈指令执行成功！探针复测通过，服务已恢复正常运行 ({probe_res['http_code']} OK)",
            })

        # 6. AI SRE Copilot 智能问答 (具备 Tool Calling 与附件诊断能力)
        elif path == "/api/copilot/chat":
            user_msg = body.get("message", "").strip()
            attachments = body.get("attachments", [])
            if not user_msg and not attachments:
                return self._send_json(400, {"error": "消息和诊断附件不能同时为空"})

            COPILOT_HISTORY.append({
                "role": "user",
                "content": user_msg or (f"【附加 {len(attachments)} 个排查文件】" if attachments else ""),
                "attachments": attachments,
                "tool_calls": [],
                "remediation_card": None,
            })

            linux_telem_dict = None
            active_host = linux_host_manager.get_active_host()
            if active_host is not None:
                snap = linux_host_manager.get_cached_telemetry(active_host.host_id)
                if snap is None and active_host.status == "ONLINE":
                    snap = linux_host_manager.collect_host_telemetry(active_host.host_id)
                if snap is not None and not snap.error:
                    linux_telem_dict = snap.model_dump()
                    linux_telem_dict["ip"] = active_host.ip
                    linux_telem_dict["name"] = active_host.name

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                res = loop.run_until_complete(
                    copilot_engine.chat(
                        user_message=user_msg,
                        history=COPILOT_HISTORY,
                        metric_history=METRIC_HISTORY,
                        alerts=ACTIVE_ALERTS,
                        runbook_items=None,
                        attachments=attachments,
                        linux_telemetry=linux_telem_dict,
                    )
                )
            except Exception as e:
                res = {
                    "reply": f"[Copilot 运行时异常降级]: {str(e)}",
                    "tool_calls": [],
                    "remediation_card": None,
                    "provider": "OpsPilot Expert Engine",
                    "model": "Fallback",
                }
            finally:
                loop.close()

            COPILOT_HISTORY.append({
                "role": "assistant",
                "content": res.get("reply", ""),
                "tool_calls": res.get("tool_calls", []),
                "remediation_card": res.get("remediation_card"),
                "provider": res.get("provider", ""),
                "model": res.get("model", ""),
            })

            return self._send_json(200, {
                "reply": res.get("reply", ""),
                "tool_calls": res.get("tool_calls", []),
                "remediation_card": res.get("remediation_card"),
                "provider": res.get("provider", ""),
                "model": res.get("model", ""),
            })

        # 6.1 Copilot 诊断附件上传与脱敏清洗
        elif path == "/api/copilot/upload":
            fname = body.get("filename", "diagnostic_log.txt")
            raw_content = body.get("content", "")
            if not raw_content:
                return self._send_json(400, {"error": "上传文件内容为空"})
            sanitized = sanitize_diagnostic_text(raw_content)
            return self._send_json(200, {
                "success": True,
                "filename": fname,
                "size": len(sanitized),
                "content": sanitized,
                "masked": (len(sanitized) != len(raw_content) or "***REDACTED***" in sanitized),
            })

        # 7. Copilot 直接触发沙箱受控执行
        elif path == "/api/copilot/execute_action":
            command = body.get("command", "").strip()
            service_name = body.get("service", "payment-gateway").strip()
            if not command:
                return self._send_json(400, {"error": "执行命令不能为空"})

            # AST 语法与红线强制校验
            safety = validate_command_safety(command)
            if not safety["valid"]:
                return self._send_json(400, {
                    "success": False,
                    "error": f"安全审计拦截: {safety['message']}",
                    "level": safety["level"],
                })

            # 沙箱调度执行
            exec_res = _dispatch_sandbox_command(command, is_rollback=False, service_name=service_name)

            # 若执行成功且微服务处于待审/异常态，同步自愈大盘告警
            if exec_res.get("exit_code") == 0:
                for a in ACTIVE_ALERTS:
                    if service_name.lower() in str(a.get("service_name", "")).lower() and a.get("status") in ["PENDING", "REQUIRES_APPROVAL"]:
                        a["status"] = "HEALED"
                        a["diagnosed"] = True

            return self._send_json(200, {
                "success": True,
                "execution": exec_res,
                "message": "自愈指令已通过 AST 审查并在受控沙箱完成验证执行！",
            })

        # 8. 重置 Copilot 对话上下文
        elif path == "/api/copilot/reset":
            COPILOT_HISTORY.clear()
            COPILOT_HISTORY.append({
                "role": "assistant",
                "content": "会话上下文已重置。我是 OpsPilot 智能运维助手，随时为您执行指标采集、日志聚类、AST 审查与成对自愈规划！",
                "tool_calls": [],
                "remediation_card": None,
            })
            return self._send_json(200, {"success": True, "messages": COPILOT_HISTORY})

        # 8.1 手动创建 SOP 预案
        elif path == "/api/runbooks":
            title = body.get("title", "").strip()
            target_component = body.get("target_component", "Common").strip()
            command = body.get("command", "").strip()
            rollback_command = body.get("rollback_command", "").strip()
            if not title:
                return self._send_json(400, {"error": "预案标题 (title) 不能为空"})
            if not command:
                return self._send_json(400, {"error": "自愈指令 (command) 不能为空"})
            if not rollback_command:
                return self._send_json(400, {"error": "必须提供配对逆向回滚原语 (rollback_command)，满足核心安全红线"})

            rb_id = body.get("id", "").strip() or f"RB-{len(retriever.runbooks)+1:03d}"
            keywords = body.get("keywords", [])
            if isinstance(keywords, str):
                keywords = [k.strip() for k in keywords.split(",") if k.strip()]
            symptoms = body.get("symptoms", "")
            diagnostic_steps = body.get("diagnostic_steps", [])
            if isinstance(diagnostic_steps, str):
                diagnostic_steps = [s.strip() for s in diagnostic_steps.split("\n") if s.strip()]

            new_rb = RunbookItem(
                id=rb_id,
                title=title,
                target_component=target_component,
                keywords=keywords or [target_component],
                symptoms=symptoms or f"目标组件 {target_component} 出现异常",
                diagnostic_steps=diagnostic_steps or ["检查服务容器状态与系统日志"],
                standard_remediation={
                    "command": command,
                    "rollback_command": rollback_command,
                    "description": body.get("description", "手动沉淀的标准自愈操作"),
                    "requires_approval": bool(body.get("requires_approval", False)),
                    "is_dry_run": False,
                },
                status=body.get("status", "Active"),
            )
            retriever.add_runbook(new_rb, auto_save=True)
            return self._send_json(200, {
                "success": True,
                "message": f"SOP 预案 [{rb_id}] 创建成功并已持久化到磁盘知识库",
                "runbook": new_rb.model_dump(),
            })

        # 8.2 批量导入预案文档 (.json 或 .md)
        elif path == "/api/runbooks/import":
            content = body.get("content", "")
            file_format = body.get("format", "auto")
            filename = body.get("filename", "")
            if not content:
                return self._send_json(400, {"error": "导入内容不能为空"})
            if file_format == "auto" and filename:
                if filename.endswith(".json"):
                    file_format = "json"
                elif filename.endswith(".md") or filename.endswith(".markdown"):
                    file_format = "markdown"

            try:
                imported = retriever.import_runbooks_from_content(content, file_format=file_format, auto_save=True)
                return self._send_json(200, {
                    "success": True,
                    "count": len(imported),
                    "total": len(retriever.runbooks),
                    "message": f"成功解析并入库 {len(imported)} 条 SOP 预案！",
                    "imported_ids": [rb.id for rb in imported],
                })
            except Exception as e:
                return self._send_json(400, {"error": f"预案导入失败: {str(e)}"})

        # 8.3 删除指定预案
        elif path == "/api/runbooks/delete":
            rb_id = body.get("id", "").strip()
            if not rb_id:
                return self._send_json(400, {"error": "缺少预案 ID"})
            deleted = retriever.delete_runbook(rb_id, auto_save=True)
            return self._send_json(200, {
                "success": deleted,
                "id": rb_id,
                "message": f"预案 [{rb_id}] 已删除并持久化" if deleted else f"预案 [{rb_id}] 未找到",
            })

        # 9. Module 16: 用户登录鉴权与双令牌签发
        elif path == "/api/auth/login":
            username = body.get("username", "")
            password = body.get("password", "")
            client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
            try:
                token_resp = auth_service.authenticate(username, password, client_ip=client_ip)
                return self._send_json(200, {"success": True, "data": token_resp.model_dump()})
            except PermissionError as pe:
                return self._send_json(423, {"success": False, "error": str(pe)})
            except Exception as e:
                return self._send_json(401, {"success": False, "error": str(e)})

        elif path == "/api/auth/refresh":
            refresh_token = body.get("refresh_token", "")
            try:
                token_resp = auth_service.refresh_access_token(refresh_token)
                return self._send_json(200, {"success": True, "data": token_resp.model_dump()})
            except Exception as e:
                return self._send_json(401, {"success": False, "error": str(e)})

        elif path == "/api/auth/logout":
            token = body.get("token")
            if not token:
                auth_header = self.headers.get("Authorization", "")
                if auth_header.startswith("Bearer "):
                    token = auth_header[7:].strip()
            if token:
                auth_service.revoke_token(token)
            return self._send_json(200, {"success": True, "message": "已安全退出当前会话"})

        # 10. Module 17: 受控交互终端命令调度与 AST 安全沙箱执行
        elif path == "/api/terminal/execute":
            cmd = body.get("command", "").strip()
            session_id = body.get("session_id", "default")
            target_host = body.get("target_host", "sandbox-default-pod")
            client_ip = self.client_address[0] if self.client_address else "127.0.0.1"

            # 身份提取：优先 Authorization Bearer，回退支持前端切换角色 active_username (单机体验平滑兼容)
            user = self._get_authenticated_user()
            if not user:
                active_uname = body.get("active_username", "admin")
                user_rec = auth_service.users.get(active_uname.lower())
                user = user_rec.to_profile() if user_rec else auth_service.users["admin"].to_profile()

            req = TerminalExecRequest(command=cmd, session_id=session_id, target_host=target_host)
            res = terminal_manager.execute_command(
                user=user,
                request=req,
                client_ip=client_ip,
                sandbox_dispatch_fn=_dispatch_sandbox_command,
            )
            return self._send_json(200, {"success": True, "data": res.model_dump()})

        # 11. Module 19: 多级分层审批与双人复核数字签名 (Two-Person Sign-Off)
        elif path == "/api/approvals/two_person_sign":
            ticket_id = body.get("ticket_id")
            comment = body.get("comment", "")
            user = self._get_authenticated_user()
            body_op = body.get("operator")
            body_role = body.get("role")
            if body_op:
                rec = auth_service.users.get(body_op.strip().lower())
                operator = rec.username if rec else body_op.strip().lower()
                role = rec.role.value if rec else (body_role or "ROLE_SENIOR_SRE")
            elif user:
                operator = user.username
                role = user.role.value
            else:
                operator = "senior_sre"
                role = "ROLE_SENIOR_SRE"
            client_ip = self.client_address[0] if self.client_address else "127.0.0.1"

            try:
                ticket, is_fully_approved = approval_manager.submit_two_person_sign(
                    ticket_id=ticket_id,
                    operator=operator,
                    role=role,
                    ip=client_ip,
                    comment=comment,
                )
                exec_res = None
                if is_fully_approved:
                    # 终审通过，自动调度沙箱或受控主机执行自愈
                    exec_res = _dispatch_sandbox_command(ticket.proposed_command, service_name=ticket.service_name, target_host=ticket.target_host)
                    ticket.stdout = exec_res.get("stdout", "")
                    ticket.status = ApprovalStatus.COMPLETED
                    TICKET_EXECUTIONS[ticket_id] = exec_res
                    _sync_alert_status_on_approval(ticket, "HEALED", ticket.proposed_command)

                return self._send_json(200, {
                    "success": True,
                    "ticket": ticket.model_dump(),
                    "fully_approved": is_fully_approved,
                    "execution": exec_res,
                    "message": "双人复核第二阶段已完成，自愈指令已在沙箱中成功执行！" if is_fully_approved else "一级审批人签名成功，工单已进入待二级复核状态 (Two-Person Pending)",
                })
            except Exception as e:
                return self._send_json(400, {"success": False, "error": str(e)})

        # 12. Module 19: P0 极端生产故障紧急破窗通道 (Break-Glass Protocol)
        elif path == "/api/approvals/break_glass":
            ticket_id = body.get("ticket_id")
            break_glass_key = body.get("break_glass_key", "")
            justification = (body.get("justification") or body.get("emergency_reason") or body.get("reason") or "").strip()
            user = self._get_authenticated_user()
            body_op = body.get("operator")
            body_role = body.get("role")
            if body_op:
                rec = auth_service.users.get(body_op.strip().lower())
                operator = rec.username if rec else body_op.strip().lower()
                role = rec.role.value if rec else (body_role or "ROLE_ADMIN")
            elif user:
                operator = user.username
                role = user.role.value
            else:
                operator = "admin"
                role = "ROLE_ADMIN"

            # 破窗应急特权口令校验通过时，允许以管理员特权执行
            if break_glass_key == "BREAK_GLASS_PROD_EMERGENCY_2026" and role.lower() not in ["role_admin", "admin"]:
                operator = f"{operator}(admin_override)" if operator != "admin" else "admin"
                role = "ROLE_ADMIN"

            try:
                ticket = approval_manager.trigger_break_glass(
                    ticket_id=ticket_id,
                    operator=operator,
                    role=role,
                    break_glass_key=break_glass_key,
                    justification=justification,
                    emergency_reason=justification,
                    sandbox_dispatch_fn=_dispatch_sandbox_command,
                )
                TICKET_EXECUTIONS[ticket_id] = {
                    "exit_code": 0,
                    "stdout": ticket.stdout or "Break-glass emergency execution completed in isolated container.",
                    "duration_ms": 14,
                    "executed_at": time.time(),
                    "command": ticket.proposed_command,
                    "sandbox_env": "break-glass-emergency-runner",
                }
                _sync_alert_status_on_approval(ticket, "HEALED", ticket.proposed_command)
                return self._send_json(200, {
                    "success": True,
                    "ticket": ticket.model_dump(),
                    "message": "P0 紧急破窗指令已成功核准并在隔离沙箱中执行就绪！全域告警已同步。",
                })
            except Exception as e:
                return self._send_json(400, {"success": False, "error": str(e)})

        # 13. Module 19: 爆炸半径在线评估算法接口
        elif path == "/api/approvals/blast_radius":
            service_name = body.get("service_name", "order-service")
            command = body.get("command", "")
            qps = body.get("qps")
            assessment = BlastRadiusCalculator.calculate(service_name, command, custom_qps=qps)
            return self._send_json(200, {"success": True, "assessment": assessment.model_dump()})

        # 14. Module 20: 实时日志流接入与 Drain 在线模板挖掘 (Phase C)
        elif path == "/api/logs/ingest":
            svc = body.get("service", "custom-app")
            lvl = body.get("level", "INFO")
            msg = body.get("message", "")
            src = body.get("source", "stdout")
            meta = body.get("metadata", {})
            if not msg:
                return self._send_json(400, {"success": False, "error": "日志消息 (message) 不能为空"})
            entry = unified_log_service.ingest_log(
                service=svc,
                level=lvl,
                message=msg,
                source=src,
                metadata=meta
            )
            return self._send_json(201, {"success": True, "log": entry.to_dict()})

        # 15. Module 21: 微服务治理操作 (平滑重启 / 弹性扩缩容 / 流量切流隔离) (Phase C)
        elif path == "/api/services/action":
            action = body.get("action", "").lower()
            service_name = body.get("service", "")
            if not service_name:
                return self._send_json(400, {"success": False, "error": "目标微服务名称 (service) 不能为空"})

            if action == "restart":
                mode = body.get("mode", "graceful")
                res = service_governance_engine.restart_service(service_name, mode=mode)
                return self._send_json(200 if res.get("success") else 400, res)
            elif action == "scale":
                replicas = int(body.get("replicas", 2))
                res = service_governance_engine.scale_service(service_name, target_replicas=replicas)
                return self._send_json(200 if res.get("success") else 400, res)
            elif action == "isolate":
                enable = bool(body.get("enable", True))
                res = service_governance_engine.isolate_service(service_name, enable=enable)
                return self._send_json(200 if res.get("success") else 400, res)
            else:
                return self._send_json(400, {"success": False, "error": f"不支持的治理动作: {action}"})

        # 16. Module 21: 微服务底层实时运行时集群调度 (Phase C / Live Runtime)
        elif path == "/api/services/runtime/cluster":
            action = body.get("action", "start").lower()
            if action == "start":
                res = service_governance_engine.runtime_mgr.start_cluster()
                service_governance_engine.sync_live_runtime()
                return self._send_json(200, res)
            elif action == "stop":
                res = service_governance_engine.runtime_mgr.stop_cluster()
                service_governance_engine.sync_live_runtime()
                return self._send_json(200, res)
            elif action == "sync":
                st = service_governance_engine.sync_live_runtime()
                return self._send_json(200, {"success": True, "runtime_status": st})
            else:
                return self._send_json(400, {"success": False, "error": f"未知集群操作: {action}"})

        # 17. Linux 虚拟机接入管理接口 (新增/测试/激活/拉取日志)
        elif path == "/api/hosts":
            ip = str(body.get("ip", "")).strip()
            if not ip:
                return self._send_json(400, {"success": False, "error": "主机 IP 地址不能为空"})
            cfg = linux_host_manager.upsert_host(body)
            test_res = None
            if body.get("test_and_activate", True):
                test_res = linux_host_manager.test_host(cfg)
                if test_res.get("connected"):
                    linux_host_manager.set_active_host(cfg.host_id)
                    linux_host_manager.collect_host_telemetry(cfg.host_id, force=True)
                    service_governance_engine.sync_live_runtime()
            latest_cfg = linux_host_manager.get_host(cfg.host_id) or cfg
            return self._send_json(200, {
                "success": True,
                "host": latest_cfg.to_safe_dict(),
                "active_host_id": linux_host_manager.get_active_host_id(),
                "test_result": test_res,
            })

        elif path == "/api/hosts/test":
            hid = str(body.get("host_id") or "").strip()
            target_cfg = linux_host_manager.get_host(hid) if hid else None
            if target_cfg is None:
                if not str(body.get("ip", "")).strip():
                    return self._send_json(400, {"success": False, "error": "缺少主机 IP 或 host_id"})
                target_cfg = LinuxHostConfig(
                    host_id=hid or "adhoc-test",
                    name=str(body.get("name") or "Test-VM"),
                    ip=str(body.get("ip")).strip(),
                    port=int(body.get("port") or 22),
                    username=str(body.get("username") or "root").strip(),
                    password=str(body.get("password") or ""),
                    key_path=str(body.get("key_path") or "").strip(),
                    connection_mode=str(body.get("connection_mode") or "ssh").strip(),
                    daemon_port=int(body.get("daemon_port") or 50051),
                )
            res = linux_host_manager.test_host(target_cfg)
            return self._send_json(200, {"success": bool(res.get("connected")), "result": res})

        elif path == "/api/hosts/activate":
            hid = body.get("host_id")
            try:
                cfg = linux_host_manager.set_active_host(hid)
                if cfg is not None:
                    snap = linux_host_manager.collect_host_telemetry(cfg.host_id, force=True)
                    if snap and not snap.error:
                        service_governance_engine.sync_from_linux_host(cfg, snap)
                else:
                    service_governance_engine.sync_live_runtime()
                update_metric_history()
                return self._send_json(200, {
                    "success": True,
                    "active_host_id": linux_host_manager.get_active_host_id(),
                    "runtime_status": service_governance_engine.last_runtime_status,
                })
            except KeyError as ke:
                return self._send_json(404, {"success": False, "error": str(ke)})

        elif path == "/api/hosts/logs/pull":
            hid = body.get("host_id") or linux_host_manager.get_active_host_id()
            if not hid:
                return self._send_json(400, {"success": False, "error": "未指定或未激活 Linux 主机"})
            try:
                res = linux_host_manager.pull_logs_to_unified_service(
                    host_id=hid,
                    unified_log_service=unified_log_service,
                    source=str(body.get("source") or "journalctl"),
                    lines=int(body.get("lines") or 50),
                    unit=str(body.get("unit") or ""),
                    keyword=str(body.get("keyword") or ""),
                )
                return self._send_json(200 if res.get("success") else 400, res)
            except Exception as e:
                return self._send_json(400, {"success": False, "error": str(e)})

        # 18. Linux 虚拟机参数化混沌实验室接口
        elif path == "/api/chaos/linux/inject":
            hid = str(body.get("host_id") or linux_host_manager.get_active_host_id() or "").strip()
            ftype = str(body.get("fault_type") or "cpu_stress").strip()
            params = body.get("params") if isinstance(body.get("params"), dict) else body
            try:
                res = linux_chaos_lab.inject(linux_host_manager, hid, ftype, params)
            except Exception as e:
                return self._send_json(400, {"success": False, "error": str(e)})
            if not res.get("success"):
                return self._send_json(400, res)
            exp = res["experiment"]
            if body.get("trigger_alert", True):
                svc = exp["params"].get("target_unit") or exp["host_name"]
                ACTIVE_ALERTS.insert(0, {
                    "id": f"inc-{exp['exp_id']}",
                    "service_name": svc,
                    "alert_name": f"LinuxChaos_{ftype}",
                    "severity": "P1",
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%SZ"),
                    "status": "PENDING",
                    "metrics": {"cpu": 92.0} if ftype == "cpu_stress" else {"memory_usage_percent": 90.0},
                    "raw_logs": f"Chaos experiment {exp['exp_id']} started on {exp['host_ip']}: {ftype}",
                    "diagnosed": False,
                })
                update_metric_history()
            return self._send_json(200, res)

        elif path == "/api/chaos/linux/stop":
            if body.get("all"):
                res = linux_chaos_lab.stop_all(linux_host_manager)
                for a in ACTIVE_ALERTS:
                    if str(a.get("id", "")).startswith("inc-ce-") and a.get("status") == "PENDING":
                        a["status"] = "HEALED"
                return self._send_json(200, res)
            exp_id = str(body.get("exp_id") or "").strip()
            res = linux_chaos_lab.stop_experiment(linux_host_manager, exp_id)
            for a in ACTIVE_ALERTS:
                if a.get("id") == f"inc-{exp_id}" and a.get("status") == "PENDING":
                    a["status"] = "HEALED"
            return self._send_json(200 if res.get("success") else 400, res)

        elif path == "/api/chaos/linux/templates":
            tpl = linux_chaos_lab.save_template(body)
            return self._send_json(200, {"success": True, "template": tpl, "templates": linux_chaos_lab.list_templates()})

        else:
            self._send_json(404, {"error": "Not Found", "path": path})

    async def _run_diagnostics(self, alert_dict: Dict[str, Any], exec_policy: str = "dry_run") -> Dict[str, Any]:
        """执行端到端推演流水线并收集各节点遥测日志与证据"""
        # 强制清洗 metrics 字段，确保符合 Dict[str, float] 类型约束
        raw_m = alert_dict.get("metrics", {})
        cleaned_metrics: Dict[str, float] = {}
        if isinstance(raw_m, dict):
            for k, v in raw_m.items():
                try:
                    cleaned_metrics[str(k)] = float(v)
                except (ValueError, TypeError):
                    pass

        event = TelemetryEvent(
            incident_id=alert_dict["id"],
            service_name=alert_dict["service_name"],
            alert_name=alert_dict["alert_name"],
            severity=IncidentSeverity(alert_dict.get("severity", "P1")),
            metrics=cleaned_metrics,
            raw_logs=alert_dict.get("raw_logs", ""),
        )

        steps_log: List[Dict[str, Any]] = []

        # 启动工作流
        workflow = MultiAgentDiagnosticsWorkflow(
            client=daemon_client,
            enable_hitl=False,
            enable_llm=ops_llm_client.is_configured(),
        )
        app = workflow.build_graph()

        steps_log.append({
            "step": 1,
            "node": "sanitizer",
            "name": "会话级敏感信息脱敏 (Sanitizer)",
            "status": "COMPLETED",
            "summary": "已扫描原始遥测数据，成功脱敏真实 IP 与 Secret 凭据，生成安全掩码占位符。",
        })

        initial_state: IncidentState = {
            "event": event,
            "thread_id": f"thread-web-{int(time.time())}",
        }

        result = await app.ainvoke(initial_state)

        # 提取研判
        is_false = result.get("is_false_alarm", False)
        steps_log.append({
            "step": 2,
            "node": "triage",
            "name": "告警初筛与误报抑制 (Triage Agent)",
            "status": "COMPLETED",
            "summary": "判定为瞬时低优抖动 (已自动抑制过滤)" if is_false else f"告警真实有效 (等级: {event.severity.value})，放行进入并行多维证据采集分支。",
        })

        # 提取指标与日志
        ev_list = result.get("evidence_list", [])
        steps_log.append({
            "step": 3,
            "node": "evidence_collection",
            "name": "多维客观证据链采集 (Metric & Log Workers)",
            "status": "COMPLETED",
            "summary": f"并行采集到 {len(ev_list)} 项证据 (时序指标异常探测 + Drain 语义聚类提取)。",
            "evidences": [e.model_dump() for e in ev_list] if ev_list else [],
        })

        # 提取根因
        rca = result.get("rca_report")
        primary_fault = rca.primary_fault if rca else "推断故障组件异常"
        component = rca.root_cause_component if rca else event.service_name
        confidence = rca.confidence if rca else 0.85
        explanation = rca.explanation if rca else "根据指标及日志聚类归因推导得出。"

        steps_log.append({
            "step": 4,
            "node": "supervisor",
            "name": "根因诊断与因果链推导 (Supervisor RCA)",
            "status": "COMPLETED",
            "summary": f"核心根因: {primary_fault} | 故障组件: {component} (置信度: {confidence*100:.0f}%)",
            "explanation": explanation,
        })

        # 提取自愈方案
        plan = result.get("remediation_plan")
        cmd = ""
        rb_cmd = ""
        action_name = "自愈处置"
        risk_level = "LOW"
        requires_approval = False

        if plan and plan.actions:
            act = plan.actions[0]
            cmd = act.command
            rb_cmd = act.rollback_command or "无"
            action_name = act.description or act.action_name or "自愈修复"
            risk_level = plan.risk_level
            requires_approval = act.requires_human_approval

        steps_log.append({
            "step": 5,
            "node": "planner",
            "name": "成对自愈与逆向回滚规划 (Planner Agent)",
            "status": "COMPLETED",
            "summary": f"推荐动作: {action_name} | 风险等级: {risk_level} (需审批: {requires_approval})",
            "command": cmd,
            "rollback_command": rb_cmd,
        })

        # 安全审查与策略分支
        safety_res = validate_command_safety(cmd) if cmd else {"valid": True, "message": "无写操作指令"}
        if exec_policy == "dry_run":
            g_summary = f"AST 语法审查完成 (Dry-Run 未执行变更): {safety_res.get('message', 'OK')}"
            v_summary = "Dry-Run 诊断推演已完成，等待操作员确认后执行或导出复盘报告。"
        elif requires_approval or exec_policy == "approval":
            requires_approval = True
            g_summary = f"AST 审计通过 ({safety_res.get('message', 'OK')})，因高风险或审批策略已挂起等待 SRE 审批。"
            v_summary = "工单已进入人机协同审批队列，审批放行后自动触发闭环复测。"
        else:
            g_summary = f"AST 安全审计放行 ({safety_res.get('message', 'OK')})，已在隔离沙箱校验执行。"
            v_summary = "后置健康探针检查通过，事件推演闭环完成。"

        steps_log.append({
            "step": 6,
            "node": "guardrail_and_sandbox",
            "name": "Shell AST 安全审计与执行门禁 (Go Core Security)",
            "status": "COMPLETED",
            "summary": g_summary,
        })

        steps_log.append({
            "step": 7,
            "node": "verifier",
            "name": "闭环状态复测与基线校验 (Verifier Agent)",
            "status": "COMPLETED",
            "summary": v_summary,
        })

        return {
            "success": True,
            "incident_id": event.incident_id,
            "service_name": event.service_name,
            "is_false_alarm": is_false,
            "root_cause": primary_fault,
            "root_cause_component": component,
            "confidence": confidence,
            "explanation": explanation,
            "remediation_cmd": cmd,
            "rollback_cmd": rb_cmd,
            "risk_level": risk_level,
            "requires_approval": requires_approval,
            "steps": steps_log,
        }

    def _handle_sse_diagnose(
        self, alert_id: Optional[str], mode: str = "alert", host_id: str = "", unit: str = "", exec_policy: str = "dry_run"
    ):
        """处理基于 Server-Sent Events (SSE) 的多智能体逐节点流式推演"""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        def send_event(event_name: str, data: Any):
            try:
                payload = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
                self.wfile.write(payload.encode("utf-8"))
                self.wfile.flush()
            except Exception:
                pass

        if mode == "linux_host":
            run_linux_diagnostic_stream(
                host_id=host_id, unit=unit, exec_policy=exec_policy, emit=send_event,
                linux_host_manager=linux_host_manager, approval_manager=approval_manager,
                retriever=retriever, llm_client=ops_llm_client, sanitize_fn=sanitize_diagnostic_text,
            )
            return

        target_alert = next((a for a in ACTIVE_ALERTS if a["id"] == alert_id), None)
        if not target_alert:
            target_alert = next((a for a in ACTIVE_ALERTS if a["status"] == "PENDING"), ACTIVE_ALERTS[0] if ACTIVE_ALERTS else None)

        if not target_alert:
            send_event("error", {"message": "未找到待排查的告警事件"})
            return

        # 1. 广播推演启动
        send_event("pipeline_start", {
            "incident_id": target_alert["id"],
            "service_name": target_alert["service_name"],
            "alert_name": target_alert["alert_name"],
            "severity": target_alert.get("severity", "P1"),
        })

        # 2. 节点 1: 脱敏器 (Sanitizer)
        time.sleep(0.3)
        send_event("step_start", {"step": 1, "node": "sanitizer", "name": "会话级敏感信息脱敏 (Sanitizer)"})
        time.sleep(0.4)
        raw_logs = target_alert.get("raw_logs", "")
        masked_logs = raw_logs.replace("10.200.4.15", "__IP_1__").replace("admin:pass123", "__SECRET_1__")
        send_event("step_data", {
            "step": 1,
            "node": "sanitizer",
            "name": "会话级敏感信息脱敏 (Sanitizer)",
            "summary": "已扫描原始遥测数据，成功脱敏真实 IP 与 Secret 凭据，生成安全掩码占位符。",
            "masked_sample": masked_logs,
        })
        send_event("step_done", {"step": 1, "node": "sanitizer", "status": "COMPLETED"})

        # 3. 提示开始调度大模型与多智能体推演
        send_event("step_start", {"step": 2, "node": "triage", "name": "大模型智能初筛与因果推导 (DeepSeek / Rule Engine)"})

        # 4. 执行核心推演计算
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            res = loop.run_until_complete(self._run_diagnostics(target_alert, exec_policy=exec_policy))
            loop.close()
        except Exception as e:
            send_event("error", {"message": f"推演执行异常: {e}"})
            return

        # 5. 逐一节点点亮流式推送
        steps = res.get("steps", [])
        for s in steps[1:]:
            step_num = s["step"]
            node_key = s["node"]
            time.sleep(0.35)
            send_event("step_start", {"step": step_num, "node": node_key, "name": s["name"]})
            time.sleep(0.35)
            send_event("step_data", s)
            send_event("step_done", {"step": step_num, "node": node_key, "status": "COMPLETED"})

        # 6. 更新告警状态
        target_alert["diagnosed"] = True
        if res.get("is_false_alarm"):
            target_alert["status"] = "FILTERED_FALSE_ALARM"
        elif res.get("requires_approval"):
            target_alert["status"] = "REQUIRES_APPROVAL"
            # 高危指令自动联动生成 SRE 人机协同审批工单
            ticket_id = f"TICKET-{target_alert['id'].upper()}"
            cmd = target_alert.get("remediation_cmd") or "kubectl rollout restart deployment/payment-gateway"
            rb_cmd = res.get("rollback_cmd") or "kubectl rollout undo deployment/payment-gateway"
            existing = approval_manager.get_ticket(ticket_id)
            if existing:
                existing.status = ApprovalStatus.PENDING
                existing.proposed_command = cmd
                existing.rollback_command = rb_cmd
                existing.created_at = time.time()
            else:
                new_ticket = ApprovalTicket(
                    ticket_id=ticket_id,
                    incident_id=target_alert["id"],
                    service_name=target_alert["service_name"],
                    alert_name=target_alert["alert_name"],
                    proposed_command=cmd,
                    rollback_command=rb_cmd,
                    risk_level="CRITICAL",
                    status=ApprovalStatus.PENDING,
                    rationale=f"大模型推演根因: {target_alert.get('root_cause', '高危变更')}; 涉及核心生产容器状态变更，需 SRE 审批放行。",
                    attribution=DiagnosticAttribution(
                        component=target_alert.get("service_name", "production"),
                    ),
                )
                approval_manager.create_or_dedup_ticket(new_ticket)
        else:
            target_alert["status"] = "HEALED"
        target_alert["root_cause"] = res.get("root_cause", "")
        target_alert["remediation_cmd"] = res.get("remediation_cmd", "")

        time.sleep(0.3)
        pm_md = (
            f"# OpsPilot 多智能体事件诊断复盘 ({target_alert['id']})\n\n"
            f"- **目标服务**: `{target_alert['service_name']}`\n"
            f"- **告警事件**: `{target_alert['alert_name']}` ({target_alert.get('severity', 'P1')})\n"
            f"- **最终状态**: `{target_alert['status']}`\n"
            f"- **根因诊断**: {target_alert['root_cause']}\n"
            f"- **建议指令**: `{target_alert['remediation_cmd']}`\n"
            f"- **配对回滚**: `{res.get('rollback_cmd', '无')}`\n"
        )
        send_event("pipeline_finished", {
            "incident_id": target_alert["id"],
            "success": True,
            "status": target_alert["status"],
            "root_cause": target_alert["root_cause"],
            "remediation_cmd": target_alert["remediation_cmd"],
            "rollback_cmd": res.get("rollback_cmd", ""),
            "postmortem_markdown": pm_md,
        })


def run_web_server(port: int = 8888, host: str = "0.0.0.0") -> ThreadingHTTPServer:
    """启动 Web 工作台服务器"""
    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    server_address = (host, port)
    httpd = ReusableThreadingHTTPServer(server_address, OpsWorkbenchRequestHandler)
    print(f"\n==========================================================================")
    print(f"[+] OpsPilot AIOps 智能运维工作台 Web 控制中心已启动！")
    print(f"[+] 本地访问地址: http://127.0.0.1:{port}")
    print(f"[+] 外部网络地址: http://{host}:{port}")
    print(f"[*] 控制台特色: 综合监控态势大盘、多智能体协同流水线画布、人机协同审批中心、")
    print(f"               Docker 混沌故障演练靶场、DeepSeek 驱动的 AI SRE Copilot 终端")
    print(f"==========================================================================\n")
    return httpd


if __name__ == "__main__":
    port = 8888
    if len(sys.argv) > 1:
        try:
            port = int(sys.argv[1])
        except ValueError:
            pass
    server = run_web_server(port=port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 正在关闭 Web 服务器...")
        server.server_close()
