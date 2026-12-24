import os
import json
import time
import uuid
import asyncio
import urllib.parse
from typing import Dict, Any, List, Optional

from web.state import (
    PROJECT_ROOT,
    ACTIVE_ALERTS,
    METRIC_HISTORY,
    CHAOS_PROBE_STATE,
    CHAOS_CONTROLLER_AVAILABLE,
    chaos_ctrl,
    get_chaos_probe_info,
    get_system_status,
    get_service_metrics,
    update_metric_history,
    retriever,
    daemon_client,
    copilot_engine,
    approval_manager,
    auth_service,
    terminal_manager,
    security_analytics_engine,
    unified_log_service,
    service_governance_engine,
    linux_host_manager,
    linux_chaos_lab,
    PROTECTED_SERVICES,
    ops_llm_client,
    sanitize_diagnostic_text,
    ApprovalTicket,
    ApprovalStatus,
    ApprovalAction,
    ApprovalDecision,
    UserRole,
    calculate_action_hash,
    SecurityViolationError,
    ConcurrencyConflictError,
    ValidationError,
    PermissionDeniedError,
    ExpiredTicketError,
    UserProfile,
    AuthUserRole,
    Permission,
    TerminalExecRequest,
    SECURITY_VIOLATIONS,
    ViolationSeverity,
    OperatorSecurityStatus,
    BlastRadiusCalculator,
    BlastRadiusLevel,
    LogEntry,
    LogTemplate,
    LogQueryResult,
    ContainerLifecycleState,
    LinuxHostConfig,
    RunbookItem,
    get_standard_scenarios,
    TelemetryEvent,
    IncidentSeverity,
    RemediationAction,
    RemediationPlan,
    MultiAgentDiagnosticsWorkflow,
    IncidentState,
    run_linux_diagnostic_stream,
)
from web.sandbox_ops import (
    validate_command_safety,
    _dispatch_sandbox_command,
    _sync_alert_status_on_approval,
)
from agent.security.http_policy import apply_cors_headers


def handle_get(handler, path: str, parsed) -> bool:
    if path == "/api/status":
        return handler._send_json(200, get_system_status())

    elif path == "/api/metrics":
        return handler._send_json(200, get_service_metrics())

    elif path == "/api/alerts":
        return handler._send_json(200, {"alerts": ACTIVE_ALERTS})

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
        return handler._send_json(200, {"success": True, "data": res.to_dict()})

    elif path == "/api/logs/templates":
        tpls = unified_log_service.get_templates_summary()
        return handler._send_json(200, {"success": True, "templates": tpls})

    # 7. Module 21: 微服务精细化状态与拓扑治理 (Phase C)
    elif path == "/api/services/topology":
        topo = service_governance_engine.get_topology()
        return handler._send_json(200, {"success": True, "data": topo.to_dict()})

    elif path == "/api/services/status":
        statuses = service_governance_engine.get_service_status_list()
        return handler._send_json(200, {
            "success": True,
            "services": statuses,
            "runtime_status": service_governance_engine.last_runtime_status
        })

    # 8. Linux 虚拟机接入与实时遥测查询
    elif path == "/api/hosts":
        return handler._send_json(200, {
            "success": True,
            "hosts": linux_host_manager.list_hosts(),
            "active_host_id": linux_host_manager.get_active_host_id(),
        })

    elif path == "/api/hosts/telemetry":
        qp = urllib.parse.parse_qs(parsed.query)
        host_id = qp.get("host_id", [None])[0] or linux_host_manager.get_active_host_id()
        force = qp.get("force", ["0"])[0] in ("1", "true", "yes")
        if not host_id:
            return handler._send_json(200, {"success": True, "telemetry": None, "message": "当前处于隔离沙箱模式"})
        snap = linux_host_manager.collect_host_telemetry(host_id, force=force)
        if not snap:
            return handler._send_json(404, {"success": False, "error": f"主机不存在: {host_id}"})
        return handler._send_json(200, {"success": not bool(snap.error), "telemetry": snap.model_dump(), "error": snap.error})

    else:
        return False


def handle_post(handler, path: str, body: Dict[str, Any]) -> bool:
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
        return handler._send_json(201, {"success": True, "alert": new_alert})

    # 2. 针对指定告警执行多智能体端到端自愈推演 (LangGraph + DeepSeek)
    elif path == "/api/logs/ingest":
        svc = body.get("service", "custom-app")
        lvl = body.get("level", "INFO")
        msg = body.get("message", "")
        src = body.get("source", "stdout")
        meta = body.get("metadata", {})
        if not msg:
            return handler._send_json(400, {"success": False, "error": "日志消息 (message) 不能为空"})
        entry = unified_log_service.ingest_log(
            service=svc,
            level=lvl,
            message=msg,
            source=src,
            metadata=meta
        )
        return handler._send_json(201, {"success": True, "log": entry.to_dict()})

    # 15. Module 21: 微服务治理操作 (平滑重启 / 弹性扩缩容 / 流量切流隔离) (Phase C)
    elif path == "/api/services/action":
        action = body.get("action", "").lower()
        service_name = body.get("service", "")
        if not service_name:
            return handler._send_json(400, {"success": False, "error": "目标微服务名称 (service) 不能为空"})

        if bool(body.get("require_approval")) and action in ("restart", "scale", "isolate"):
            if action == "restart":
                cmd = f"docker restart {service_name}"
                rb_cmd = f"docker start {service_name}"
            elif action == "scale":
                replicas = int(body.get("replicas", 2))
                cmd = f"kubectl scale deployment/{service_name} --replicas={replicas}"
                rb_cmd = f"kubectl scale deployment/{service_name} --replicas=1"
            else:
                cmd = f"kubectl patch svc {service_name} -p '{{\"spec\":{{\"selector\":{{\"isolated\":\"true\"}}}}}}'"
                rb_cmd = f"kubectl patch svc {service_name} -p '{{\"spec\":{{\"selector\":{{\"isolated\":\"false\"}}}}}}'"
            ticket_id = f"TKT-SVC-{uuid.uuid4().hex[:6].upper()}"
            blast = BlastRadiusCalculator.calculate(service_name, cmd).model_dump()
            ticket = ApprovalTicket(
                ticket_id=ticket_id,
                incident_id=f"inc-svc-{uuid.uuid4().hex[:6]}",
                service_name=service_name,
                alert_name=f"ServiceGovernance:{action}",
                severity="P2",
                proposed_command=cmd,
                rollback_command=rb_cmd,
                action_description=f"微服务治理动作申请: {action} ({service_name})",
                root_cause_summary=f"来自微服务治理控制台的 {action} 变更申请",
                blast_radius=blast,
                risk_level=str(blast.get("level") or "HIGH"),
                source_type="service_governance",
                source_ref=f"services:{service_name}",
                external_id=ticket_id,
                environment=str(body.get("environment") or "production"),
                status=ApprovalStatus.PENDING,
            )
            res_ticket, _ = approval_manager.create_or_dedup_ticket(ticket)
            return handler._send_json(201, {
                "success": True,
                "queued_for_approval": True,
                "ticket_id": res_ticket.ticket_id,
                "message": f"服务治理操作已转入审批中心: #{res_ticket.ticket_id}",
            })

        if action == "restart":
            mode = body.get("mode", "graceful")
            res = service_governance_engine.restart_service(service_name, mode=mode)
            return handler._send_json(200 if res.get("success") else 400, res)
        elif action == "scale":
            replicas = int(body.get("replicas", 2))
            res = service_governance_engine.scale_service(service_name, target_replicas=replicas)
            return handler._send_json(200 if res.get("success") else 400, res)
        elif action == "isolate":
            enable = bool(body.get("enable", True))
            res = service_governance_engine.isolate_service(service_name, enable=enable)
            return handler._send_json(200 if res.get("success") else 400, res)
        else:
            return handler._send_json(400, {"success": False, "error": f"不支持的治理动作: {action}"})

    # 16. Module 21: 微服务底层实时运行时集群调度 (Phase C / Live Runtime)
    elif path == "/api/services/runtime/cluster":
        action = body.get("action", "start").lower()
        if action == "start":
            res = service_governance_engine.runtime_mgr.start_cluster()
            service_governance_engine.sync_live_runtime()
            return handler._send_json(200, res)
        elif action == "stop":
            res = service_governance_engine.runtime_mgr.stop_cluster()
            service_governance_engine.sync_live_runtime()
            return handler._send_json(200, res)
        elif action == "sync":
            st = service_governance_engine.sync_live_runtime()
            return handler._send_json(200, {"success": True, "runtime_status": st})
        else:
            return handler._send_json(400, {"success": False, "error": f"未知集群操作: {action}"})

    # 17. Linux 虚拟机接入管理接口 (新增/测试/激活/拉取日志)
    elif path == "/api/hosts":
        ip = str(body.get("ip", "")).strip()
        if not ip:
            return handler._send_json(400, {"success": False, "error": "主机 IP 地址不能为空"})
        cfg = linux_host_manager.upsert_host(body)
        test_res = None
        if body.get("test_and_activate", True):
            test_res = linux_host_manager.test_host(cfg)
            if test_res.get("connected"):
                linux_host_manager.set_active_host(cfg.host_id)
                linux_host_manager.collect_host_telemetry(cfg.host_id, force=True)
                service_governance_engine.sync_live_runtime()
        latest_cfg = linux_host_manager.get_host(cfg.host_id) or cfg
        return handler._send_json(200, {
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
                return handler._send_json(400, {"success": False, "error": "缺少主机 IP 或 host_id"})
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
        return handler._send_json(200, {"success": bool(res.get("connected")), "result": res})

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
            return handler._send_json(200, {
                "success": True,
                "active_host_id": linux_host_manager.get_active_host_id(),
                "runtime_status": service_governance_engine.last_runtime_status,
            })
        except KeyError as ke:
            return handler._send_json(404, {"success": False, "error": str(ke)})

    elif path == "/api/hosts/logs/pull":
        hid = body.get("host_id") or linux_host_manager.get_active_host_id()
        if not hid:
            return handler._send_json(400, {"success": False, "error": "未指定或未激活 Linux 主机"})
        try:
            res = linux_host_manager.pull_logs_to_unified_service(
                host_id=hid,
                unified_log_service=unified_log_service,
                source=str(body.get("source") or "journalctl"),
                lines=int(body.get("lines") or 50),
                unit=str(body.get("unit") or ""),
                keyword=str(body.get("keyword") or ""),
            )
            return handler._send_json(200 if res.get("success") else 400, res)
        except Exception as e:
            return handler._send_json(400, {"success": False, "error": str(e)})

    # 18. Linux 虚拟机参数化混沌实验室接口
    else:
        return False


def handle_delete(handler, path: str) -> bool:
    if path.startswith("/api/hosts/"):
        hid = path.replace("/api/hosts/", "").strip()
        if hid:
            deleted = linux_host_manager.delete_host(hid)
            service_governance_engine.sync_live_runtime()
            handler._send_json(200 if deleted else 404, {
                "success": deleted,
                "host_id": hid,
                "message": "Linux 主机已移除" if deleted else "主机不存在",
            })
            return True
    return False
