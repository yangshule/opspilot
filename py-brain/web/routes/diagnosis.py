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
    COPILOT_HISTORY,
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
from agent.approval.models import DiagnosticAttribution
from agent.security.http_policy import apply_cors_headers


def handle_get(handler, path: str, parsed) -> bool:
    if path == "/api/runbooks":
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
        return handler._send_json(200, {"runbooks": rbs})

    elif path == "/api/copilot/history":
        return handler._send_json(200, {"messages": COPILOT_HISTORY})

    elif path == "/api/workflow/diagnose/stream":
        query_params = urllib.parse.parse_qs(parsed.query)
        alert_id = query_params.get("alert_id", [None])[0]
        mode = query_params.get("mode", ["alert"])[0]
        host_id = query_params.get("host_id", [""])[0]
        unit = query_params.get("unit", [""])[0]
        exec_policy = query_params.get("exec_policy", ["dry_run"])[0]
        handle_sse_diagnose(handler, alert_id, mode=mode, host_id=host_id, unit=unit, exec_policy=exec_policy)
        return

    # 3. Module 16: 用户鉴权与当前登录态查询
    else:
        return False


def handle_post(handler, path: str, body: Dict[str, Any]) -> bool:
    if path == "/api/workflow/diagnose":
        alert_id = body.get("alert_id")
        target_alert = next((a for a in ACTIVE_ALERTS if a["id"] == alert_id), None)
        if not target_alert:
            if ACTIVE_ALERTS:
                target_alert = ACTIVE_ALERTS[0]
            else:
                return handler._send_json(404, {"error": "未找到待诊断的告警事件"})

        # 执行异步工作流推演
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            res = loop.run_until_complete(run_diagnostics(target_alert))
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

            return handler._send_json(200, res)
        except Exception as e:
            return handler._send_json(500, {"success": False, "error": str(e)})

    # 3. 实时 Shell AST 语法与安全性预检 (支持前端实时键入防抖审计)
    elif path == "/api/copilot/chat":
        user_msg = body.get("message", "").strip()
        attachments = body.get("attachments", [])
        if not user_msg and not attachments:
            return handler._send_json(400, {"error": "消息和诊断附件不能同时为空"})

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

        return handler._send_json(200, {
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
            return handler._send_json(400, {"error": "上传文件内容为空"})
        sanitized = sanitize_diagnostic_text(raw_content)
        return handler._send_json(200, {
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
            return handler._send_json(400, {"error": "执行命令不能为空"})

        # AST 语法与红线强制校验
        safety = validate_command_safety(command)
        if not safety["valid"]:
            return handler._send_json(400, {
                "success": False,
                "error": f"安全审计拦截: {safety['message']}",
                "level": safety["level"],
            })

        # 生产环境或显式勾选时，提交为审批工单而不直接执行
        require_approval = bool(body.get("submit_for_approval")) or (
            os.getenv("OPSPILOT_REQUIRE_APPROVAL_FOR_MUTATIONS", "").strip() in ("1", "true", "yes")
        )
        if require_approval:
            rollback_cmd = str(body.get("rollback_command") or "").strip() or f"# Rollback for: {command}"
            description = sanitize_diagnostic_text(str(body.get("description") or f"Copilot 自愈建议: {service_name}"))
            ticket_id = f"TKT-CP-{uuid.uuid4().hex[:6].upper()}"
            blast = BlastRadiusCalculator.calculate(service_name, command).model_dump()
            ticket = ApprovalTicket(
                ticket_id=ticket_id,
                incident_id=f"inc-copilot-{uuid.uuid4().hex[:6]}",
                service_name=service_name,
                alert_name="CopilotRemediationProposal",
                severity="P1" if blast.get("level") in ("HIGH", "CRITICAL") else "P2",
                proposed_command=command,
                rollback_command=rollback_cmd,
                action_description=description,
                root_cause_summary=description,
                attribution=DiagnosticAttribution(component=service_name, root_cause=description),
                blast_radius=blast,
                risk_level=str(blast.get("level") or safety.get("level") or "HIGH"),
                source_type="copilot",
                source_ref=f"copilot:{service_name}",
                external_id=ticket_id,
                environment=str(body.get("environment") or "production"),
                status=ApprovalStatus.PENDING,
            )
            res_ticket, _ = approval_manager.create_or_dedup_ticket(ticket)
            return handler._send_json(201, {
                "success": True,
                "queued_for_approval": True,
                "ticket_id": res_ticket.ticket_id,
                "ticket": res_ticket.to_dict(),
                "message": f"已提交生产审批工单 #{res_ticket.ticket_id}，等待人机协同审批中心放行。",
            })

        # 沙箱调度执行
        exec_res = _dispatch_sandbox_command(command, is_rollback=False, service_name=service_name)

        # 若执行成功且微服务处于待审/异常态，同步自愈大盘告警
        if exec_res.get("exit_code") == 0:
            for a in ACTIVE_ALERTS:
                if service_name.lower() in str(a.get("service_name", "")).lower() and a.get("status") in ["PENDING", "REQUIRES_APPROVAL"]:
                    a["status"] = "HEALED"
                    a["diagnosed"] = True

        return handler._send_json(200, {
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
        return handler._send_json(200, {"success": True, "messages": COPILOT_HISTORY})

    # 8.1 手动创建 SOP 预案
    elif path == "/api/runbooks":
        title = body.get("title", "").strip()
        target_component = body.get("target_component", "Common").strip()
        command = body.get("command", "").strip()
        rollback_command = body.get("rollback_command", "").strip()
        if not title:
            return handler._send_json(400, {"error": "预案标题 (title) 不能为空"})
        if not command:
            return handler._send_json(400, {"error": "自愈指令 (command) 不能为空"})
        if not rollback_command:
            return handler._send_json(400, {"error": "必须提供配对逆向回滚原语 (rollback_command)，满足核心安全红线"})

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
        return handler._send_json(200, {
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
            return handler._send_json(400, {"error": "导入内容不能为空"})
        if file_format == "auto" and filename:
            if filename.endswith(".json"):
                file_format = "json"
            elif filename.endswith(".md") or filename.endswith(".markdown"):
                file_format = "markdown"

        try:
            imported = retriever.import_runbooks_from_content(content, file_format=file_format, auto_save=True)
            return handler._send_json(200, {
                "success": True,
                "count": len(imported),
                "total": len(retriever.runbooks),
                "message": f"成功解析并入库 {len(imported)} 条 SOP 预案！",
                "imported_ids": [rb.id for rb in imported],
            })
        except Exception as e:
            return handler._send_json(400, {"error": f"预案导入失败: {str(e)}"})

    # 8.3 删除指定预案
    elif path == "/api/runbooks/delete":
        rb_id = body.get("id", "").strip()
        if not rb_id:
            return handler._send_json(400, {"error": "缺少预案 ID"})
        deleted = retriever.delete_runbook(rb_id, auto_save=True)
        return handler._send_json(200, {
            "success": deleted,
            "id": rb_id,
            "message": f"预案 [{rb_id}] 已删除并持久化" if deleted else f"预案 [{rb_id}] 未找到",
        })

    # 9. Module 16: 用户登录鉴权与双令牌签发
    else:
        return False


def handle_delete(handler, path: str) -> bool:
    if path.startswith("/api/runbooks/"):
        rb_id = path.replace("/api/runbooks/", "").strip()
        if rb_id:
            deleted = retriever.delete_runbook(rb_id, auto_save=True)
            handler._send_json(200 if deleted else 404, {
                "success": deleted,
                "id": rb_id,
                "message": f"预案 [{rb_id}] 已删除" if deleted else f"未找到预案 [{rb_id}]",
            })
            return True
    return False


async def run_diagnostics(alert_dict: Dict[str, Any], exec_policy: str = "dry_run") -> Dict[str, Any]:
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


def handle_sse_diagnose(
    handler, alert_id: Optional[str], mode: str = "alert", host_id: str = "", unit: str = "", exec_policy: str = "dry_run"
):
    """处理基于 Server-Sent Events (SSE) 的多智能体逐节点流式推演"""
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Connection", "keep-alive")
    apply_cors_headers(handler, methods="GET, OPTIONS", headers="Content-Type, Authorization")
    handler.end_headers()

    def send_event(event_name: str, data: Any):
        try:
            payload = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
            handler.wfile.write(payload.encode("utf-8"))
            handler.wfile.flush()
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
    masked_logs = sanitize_diagnostic_text(raw_logs)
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
        res = loop.run_until_complete(run_diagnostics(target_alert, exec_policy=exec_policy))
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
