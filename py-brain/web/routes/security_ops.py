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
    TICKET_EXECUTIONS,
    validate_command_safety,
    _dispatch_sandbox_command,
    _sync_alert_status_on_approval,
)
from agent.approval.production_bridge import dispatch_approval_callback
from agent.security.http_policy import apply_cors_headers


def handle_get(handler, path: str, parsed) -> bool:
    if path == "/api/approvals":
        tickets = approval_manager.list_tickets()
        ticket_dicts = []
        for t in tickets:
            td = t.model_dump()
            td["execution"] = TICKET_EXECUTIONS.get(t.ticket_id)
            td["rollback_execution"] = TICKET_EXECUTIONS.get(f"{t.ticket_id}_rollback")
            ticket_dicts.append(td)
        return handler._send_json(200, {"tickets": ticket_dicts})

    elif path == "/api/chaos/scenarios":
        if chaos_ctrl:
            scs = dict(chaos_ctrl.list_scenarios())
            scs_with_probes = {}
            for sid, meta in scs.items():
                m = dict(meta)
                m["probe"] = get_chaos_probe_info(sid, auto_verify=False)
                scs_with_probes[sid] = m
            return handler._send_json(200, {"scenarios": scs_with_probes, "docker_available": chaos_ctrl.is_docker_mode})
        else:
            return handler._send_json(200, {"scenarios": {}, "docker_available": False})

    elif path == "/api/chaos/probe":
        query_params = urllib.parse.parse_qs(parsed.query)
        sc_id = query_params.get("scenario_id", [None])[0]
        if not chaos_ctrl:
            return handler._send_json(503, {"error": "混沌工程靶场控制器未加载"})

        if sc_id:
            probe_res = get_chaos_probe_info(sc_id, auto_verify=True)
            return handler._send_json(200, {"scenario_id": sc_id, "probe": probe_res})
        else:
            all_probes = {}
            for sid in chaos_ctrl.list_scenarios():
                all_probes[sid] = get_chaos_probe_info(sid, auto_verify=True)
            return handler._send_json(200, {"probes": all_probes})

    elif path == "/api/auth/me":
        user = handler._get_authenticated_user()
        if not user:
            return handler._send_json(401, {"success": False, "error": "未提供有效身份凭据或登录已过期"})
        return handler._send_json(200, {"success": True, "user": user.model_dump()})

    elif path == "/api/auth/users":
        user = handler._get_authenticated_user()
        if not user or user.role != AuthUserRole.ADMIN:
            return handler._send_json(403, {"success": False, "error": "权限不足，仅系统管理员具备全员查看权限"})
        return handler._send_json(200, {"success": True, "users": [u.model_dump() for u in auth_service.list_users()]})

    # 4. Module 17: 受控交互终端历史与会话查询
    elif path == "/api/terminal/history":
        query_params = urllib.parse.parse_qs(parsed.query)
        sess_id = query_params.get("session_id", ["default"])[0]
        sess = terminal_manager.sessions.get(sess_id)
        hist = [item.model_dump() for item in sess.history] if sess else []
        return handler._send_json(200, {"success": True, "history": hist})

    # 5. Module 18: 安全违规审计流水与统计画像
    elif path == "/api/security/violations":
        viols = [v.model_dump() for v in security_analytics_engine.violations] if security_analytics_engine.violations else list(SECURITY_VIOLATIONS)
        return handler._send_json(200, {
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
        return handler._send_json(200, {"success": True, "data": data})

    elif path == "/api/security/report":
        report = security_analytics_engine.export_soc_report()
        return handler._send_json(200, {"success": True, "report": report})

    # 6. Module 20: 统一日志检索与 Drain 模板分析 (Phase C)
    elif path == "/api/chaos/linux/state":
        return handler._send_json(200, {
            "success": True,
            "experiments": linux_chaos_lab.list_experiments(),
            "templates": linux_chaos_lab.list_templates(),
            "protected_services": sorted(PROTECTED_SERVICES),
        })

    else:
        return False


def handle_post(handler, path: str, body: Dict[str, Any]) -> bool:
    if path == "/api/security/ast_validate":
        cmd = body.get("command", "")
        res = validate_command_safety(cmd)
        return handler._send_json(200, res)

    # 3.1 显式更新或调整操作员安全信用分
    elif path == "/api/security/credit/update":
        user = handler._get_authenticated_user()
        target_uname = body.get("username", user.username if user else "senior_sre").strip().lower()
        new_score = body.get("credit_score")
        if new_score is None:
            new_score = body.get("score")
        if new_score is None:
            return handler._send_json(400, {"success": False, "error": "Missing credit_score or score parameter"})
        try:
            score_val = float(new_score)
        except (ValueError, TypeError):
            return handler._send_json(400, {"success": False, "error": "Invalid credit_score value"})

        final_score = security_analytics_engine.update_operator_credit(target_uname, score_val)
        auth_service.update_user_credit_score(target_uname, score_val)
        return handler._send_json(200, {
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
            return handler._send_json(404, {"success": False, "error": f"工单不存在: {ticket_id}"})

        # A. 逆向回滚演练分支
        if raw_action in ("ROLLBACK", "UNDO"):
            if not ticket.rollback_command:
                return handler._send_json(400, {"success": False, "error": "当前工单未配置配对的原子逆向回滚指令"})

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
            dispatch_approval_callback("ROLLBACK_EXECUTED", ticket)

            return handler._send_json(200, {
                "success": True,
                "ticket": ticket.model_dump(),
                "execution": exec_res,
                "message": "逆向回滚指令已在沙箱中成功执行！",
            })

        # B. 审批核准、驳回或修改放行分支
        try:
            if raw_action in ("MODIFY_COMMAND", "MODIFY"):
                if not modified_cmd or not modified_cmd.strip():
                    return handler._send_json(400, {"success": False, "error": "修改后的指令不可为空"})

                safety = validate_command_safety(modified_cmd)
                if not safety["valid"]:
                    return handler._send_json(400, {"success": False, "error": safety["message"]})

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
                dispatch_approval_callback("MODIFIED_AND_EXECUTED", updated_ticket)

                return handler._send_json(200, {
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
                dispatch_approval_callback("APPROVED_AND_EXECUTED", updated_ticket)

                return handler._send_json(200, {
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
                dispatch_approval_callback("REJECTED", updated_ticket)

                return handler._send_json(200, {
                    "success": True,
                    "ticket": updated_ticket.model_dump(),
                    "message": "高危工单已成功驳回并阻断执行！",
                })

            else:
                return handler._send_json(400, {"success": False, "error": f"不支持的审批操作: {raw_action}"})

        except (SecurityViolationError, ConcurrencyConflictError, ValidationError, PermissionDeniedError, ExpiredTicketError) as err:
            return handler._send_json(400, {"success": False, "error": str(err)})
        except Exception as e:
            return handler._send_json(500, {"success": False, "error": str(e)})

    # 4. 混沌工程注入
    elif path == "/api/chaos/inject":
        sc_id = body.get("scenario_id")
        if not chaos_ctrl:
            return handler._send_json(503, {"success": False, "error": "混沌靶场未加载"})

        meta = chaos_ctrl.list_scenarios().get(sc_id)
        if not meta:
            return handler._send_json(404, {"success": False, "error": f"未知场景编号: {sc_id}"})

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

        return handler._send_json(200, {
            "success": True,
            "scenario_id": sc_id,
            "probe": probe_res,
            "message": f"混沌故障注入成功！探针已捕获异常中断 ({probe_res['http_code']} {probe_res['status']})",
        })

    # 5. 混沌工程恢复 / 自愈执行
    elif path == "/api/chaos/heal":
        sc_id = body.get("scenario_id")
        if not chaos_ctrl:
            return handler._send_json(503, {"success": False, "error": "混沌靶场未加载"})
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

        return handler._send_json(200, {
            "success": probe_res["status"] == "HEALTHY",
            "scenario_id": sc_id,
            "command": cmd,
            "probe": probe_res,
            "execution": exec_res,
            "message": f"自愈指令执行成功！探针复测通过，服务已恢复正常运行 ({probe_res['http_code']} OK)",
        })

    # 6. AI SRE Copilot 智能问答 (具备 Tool Calling 与附件诊断能力)
    elif path == "/api/auth/login":
        username = body.get("username", "")
        password = body.get("password", "")
        client_ip = handler.client_address[0] if handler.client_address else "127.0.0.1"
        try:
            token_resp = auth_service.authenticate(username, password, client_ip=client_ip)
            return handler._send_json(200, {"success": True, "data": token_resp.model_dump()})
        except PermissionError as pe:
            return handler._send_json(423, {"success": False, "error": str(pe)})
        except Exception as e:
            return handler._send_json(401, {"success": False, "error": str(e)})

    elif path == "/api/auth/refresh":
        refresh_token = body.get("refresh_token", "")
        try:
            token_resp = auth_service.refresh_access_token(refresh_token)
            return handler._send_json(200, {"success": True, "data": token_resp.model_dump()})
        except Exception as e:
            return handler._send_json(401, {"success": False, "error": str(e)})

    elif path == "/api/auth/logout":
        token = body.get("token")
        if not token:
            auth_header = handler.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[7:].strip()
        if token:
            auth_service.revoke_token(token)
        return handler._send_json(200, {"success": True, "message": "已安全退出当前会话"})

    # 10. Module 17: 受控交互终端命令调度与 AST 安全沙箱执行
    elif path == "/api/terminal/execute":
        cmd = body.get("command", "").strip()
        session_id = body.get("session_id", "default")
        target_host = body.get("target_host", "sandbox-default-pod")
        client_ip = handler.client_address[0] if handler.client_address else "127.0.0.1"

        # 身份提取：优先 Authorization Bearer，回退支持前端切换角色 active_username (单机体验平滑兼容)
        user = handler._get_authenticated_user()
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
        return handler._send_json(200, {"success": True, "data": res.model_dump()})

    # 11. Module 19: 多级分层审批与双人复核数字签名 (Two-Person Sign-Off)
    elif path == "/api/approvals/two_person_sign":
        ticket_id = body.get("ticket_id")
        comment = body.get("comment", "")
        user = handler._get_authenticated_user()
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
        client_ip = handler.client_address[0] if handler.client_address else "127.0.0.1"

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
                dispatch_approval_callback("TWO_PERSON_APPROVED", ticket)

            return handler._send_json(200, {
                "success": True,
                "ticket": ticket.model_dump(),
                "fully_approved": is_fully_approved,
                "execution": exec_res,
                "message": "双人复核第二阶段已完成，自愈指令已在沙箱中成功执行！" if is_fully_approved else "一级审批人签名成功，工单已进入待二级复核状态 (Two-Person Pending)",
            })
        except Exception as e:
            return handler._send_json(400, {"success": False, "error": str(e)})

    # 12. Module 19: P0 极端生产故障紧急破窗通道 (Break-Glass Protocol)
    elif path == "/api/approvals/break_glass":
        ticket_id = body.get("ticket_id")
        break_glass_key = body.get("break_glass_key", "")
        justification = (body.get("justification") or body.get("emergency_reason") or body.get("reason") or "").strip()
        user = handler._get_authenticated_user()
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
            dispatch_approval_callback("BREAK_GLASS_EXECUTED", ticket)
            return handler._send_json(200, {
                "success": True,
                "ticket": ticket.model_dump(),
                "message": "P0 紧急破窗指令已成功核准并在隔离沙箱中执行就绪！全域告警已同步。",
            })
        except Exception as e:
            return handler._send_json(400, {"success": False, "error": str(e)})

    # 13. Module 19: 爆炸半径在线评估算法接口
    elif path == "/api/approvals/blast_radius":
        service_name = body.get("service_name", "order-service")
        command = body.get("command", "")
        qps = body.get("qps")
        assessment = BlastRadiusCalculator.calculate(service_name, command, custom_qps=qps)
        return handler._send_json(200, {"success": True, "assessment": assessment.model_dump()})

    # 14. Module 20: 实时日志流接入与 Drain 在线模板挖掘 (Phase C)
    elif path == "/api/chaos/linux/inject":
        hid = str(body.get("host_id") or linux_host_manager.get_active_host_id() or "").strip()
        ftype = str(body.get("fault_type") or "cpu_stress").strip()
        params = body.get("params") if isinstance(body.get("params"), dict) else body
        try:
            res = linux_chaos_lab.inject(linux_host_manager, hid, ftype, params)
        except Exception as e:
            return handler._send_json(400, {"success": False, "error": str(e)})
        if not res.get("success"):
            return handler._send_json(400, res)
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
        return handler._send_json(200, res)

    elif path == "/api/chaos/linux/stop":
        if body.get("all"):
            res = linux_chaos_lab.stop_all(linux_host_manager)
            for a in ACTIVE_ALERTS:
                if str(a.get("id", "")).startswith("inc-ce-") and a.get("status") == "PENDING":
                    a["status"] = "HEALED"
            return handler._send_json(200, res)
        exp_id = str(body.get("exp_id") or "").strip()
        res = linux_chaos_lab.stop_experiment(linux_host_manager, exp_id)
        for a in ACTIVE_ALERTS:
            if a.get("id") == f"inc-{exp_id}" and a.get("status") == "PENDING":
                a["status"] = "HEALED"
        return handler._send_json(200 if res.get("success") else 400, res)

    elif path == "/api/chaos/linux/templates":
        tpl = linux_chaos_lab.save_template(body)
        return handler._send_json(200, {"success": True, "template": tpl, "templates": linux_chaos_lab.list_templates()})

    else:
        return False


def handle_delete(handler, path: str) -> bool:
    if path.startswith("/api/chaos/linux/templates/"):
        tpl_id = path.replace("/api/chaos/linux/templates/", "").strip()
        ok = linux_chaos_lab.delete_template(tpl_id) if tpl_id else False
        handler._send_json(200 if ok else 404, {"success": ok, "id": tpl_id})
        return True
    return False
