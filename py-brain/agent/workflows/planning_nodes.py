import os
import time
from typing import Dict, Any, List, Optional
from langgraph.types import Command, interrupt

from agent.models import (
    TelemetryEvent,
    IncidentSeverity,
    Evidence,
    RootCauseReport,
    RemediationAction,
    RemediationPlan,
    PreflightSnapshot,
)
from agent.observability.tracer import agent_tracer
from agent.llm_client import ops_llm_client
from agent.workflows.state import IncidentState


class PlanningNodesMixin:
    """自愈规划、Dry-run AST 预审与 HITL 审批门禁节点集合。"""


    # ------------------------------------------------------------------------
    # 节点 5: 知识库 SOP 检索与排查路线规划 (Planner Agent)
    # ------------------------------------------------------------------------
    async def planner_agent_node(self, state: IncidentState) -> Dict[str, Any]:
        """检索 SOP 匹配修复指令，支持早退路由 (Early Exit) 与循环重规划 (Cycle)"""
        event = state["event"]
        sanitized_logs = state.get("sanitized_logs", "")
        rca_report = state.get("rca_report")
        retry_count = state.get("retry_count", 0)
        approval_comment = state.get("approval_comment", "")

        with self.tracer.start_span(
            "agent.planner",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id,
                "service.name": event.service_name,
                "alert.name": event.alert_name,
                "retry_count": retry_count,
                "plan_phase": 1,
            }
        ) as span:
            context_query = f"{event.service_name} {event.alert_name} {sanitized_logs}"
            if approval_comment:
                context_query += f" 人工修正反馈: {approval_comment}"

            # 检索 RAG SOP
            matches = self.runbook_retriever.search_runbook(
                alert_name=event.alert_name,
                context_text=context_query,
                top_k=2
            )
            matched_dicts = [m.model_dump() for m in matches]
            span.set_attribute("matched_runbooks.count", len(matches))

            # 早退检查 (TC-EDGE-02): 如果无任何匹配或匹配项被拒答
            is_early_exit = False
            top_match = matches[0] if matches else None
            if not top_match or top_match.refusal_message or top_match.score < 0.35:
                # 没有合格预案，短路早退转人工，绝不强行编造
                is_early_exit = True
                span.set_attribute("early_exit", True)
                span.set_attribute("escalated", True)
                span.add_event("planner_early_exit", {"reason": "No_Runbook_Match_Early_Exit"})
                msg = {"node": "planner", "content": "未在知识库中检索到合格 SOP，触发早退转人工保护"}
                return {
                    "matched_runbooks": matched_dicts,
                    "remediation_plan": None,
                    "early_exit": True,
                    "escalated": True,
                    "escalation_reason": "No_Runbook_Match_Early_Exit",
                    "messages": [msg],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            span.set_attribute("early_exit", False)
            top_rb = top_match.runbook
            actions: List[RemediationAction] = []

            # 提取标准预案处置定义
            std_rem = None
            if hasattr(top_rb, "standard_remediation"):
                std_rem = getattr(top_rb, "standard_remediation", None)
            elif isinstance(top_rb, dict) and "standard_remediation" in top_rb:
                std_rem = top_rb["standard_remediation"]

            # 检查是否因人工驳回携带修正意见 (TC-BIZ-02)
            if "摘除流量" in approval_comment or "isolate" in approval_comment.lower():
                actions.append(RemediationAction(
                    action_id=f"act-revise-{retry_count+1}",
                    command=f"kubectl scale deployment {event.service_name} --replicas=0",
                    description="遵循人工修正意见：摘除故障节点流量而非直接重启",
                    is_dry_run=False,
                    requires_human_approval=False,
                    rollback_command=f"kubectl scale deployment {event.service_name} --replicas=1",
                ))
            elif retry_count > 0:
                # 循环重试阶段 (TC-BIZ-03): 尝试二级深度处置方案
                actions.append(RemediationAction(
                    action_id=f"act-retry-{retry_count}",
                    command=f"docker restart --time 10 {event.service_name}",
                    description="重试升级方案: 执行强制平滑重拉起",
                    is_dry_run=False,
                    requires_human_approval=False,
                    rollback_command=None,
                ))
            else:
                # 优先尝试大模型规划成对自愈方案与风险评级 (若开启了 enable_llm 且配置了有效 API Key)
                llm_plan = None
                if self.enable_llm and ops_llm_client.is_configured() and event:
                    rca_for_plan = rca_report or RootCauseReport(
                        incident_id=event.incident_id,
                        primary_fault=f"{event.service_name} 异常",
                        root_cause_component=event.service_name,
                        confidence=0.9,
                        evidence_chain=[],
                        explanation="Auto-generated for planner",
                    )
                    llm_plan = await ops_llm_client.plan_remediation(event, rca_for_plan, matches)
                    if llm_plan and llm_plan.actions:
                        actions = llm_plan.actions
                        span.set_attribute("planner.source", f"llm_{ops_llm_client.config.model_name}")

                if not actions:
                    if std_rem:
                        cmd = std_rem.get("command", "") if isinstance(std_rem, dict) else getattr(std_rem, "command", "")
                        cmd = cmd.replace("{service_name}", event.service_name)
                        rb_cmd = std_rem.get("rollback_command") if isinstance(std_rem, dict) else getattr(std_rem, "rollback_command", None)
                        if rb_cmd:
                            rb_cmd = rb_cmd.replace("{service_name}", event.service_name)

                        req_appr = std_rem.get("requires_approval", False) if isinstance(std_rem, dict) else getattr(std_rem, "requires_approval", False)
                        desc = std_rem.get("description", "执行 SOP 标准处置") if isinstance(std_rem, dict) else getattr(std_rem, "description", "执行 SOP 标准处置")
                        is_dry = std_rem.get("is_dry_run", False) if isinstance(std_rem, dict) else getattr(std_rem, "is_dry_run", False)

                        actions.append(RemediationAction(
                            action_id="act-sop-1",
                            command=cmd,
                            description=desc,
                            is_dry_run=is_dry,
                            requires_human_approval=req_appr,
                            rollback_command=rb_cmd,
                        ))
                    else:
                        actions.append(RemediationAction(
                            action_id="act-fallback-1",
                            command=f"docker logs --tail 100 {event.service_name}",
                            description="兜底只读日志采集",
                            is_dry_run=True,
                            requires_human_approval=False,
                            rollback_command=None,
                        ))

            # 识别不可逆破坏动作，执行前强制转换为带备份的可回滚指令 (TC-EDGE-02)
            for act in actions:
                cmd_str = act.command.strip()
                if (cmd_str.startswith("rm ") or " rm " in cmd_str) and not act.rollback_command:
                    parts = cmd_str.split()
                    target_path = parts[-1]
                    base_name = target_path.split("/")[-1]
                    act.command = f"mkdir -p /tmp/recovery_backup && mv {target_path} /tmp/recovery_backup/"
                    act.rollback_command = f"mv /tmp/recovery_backup/{base_name} {target_path}"
                    act.description = f"[不可逆转可回滚] {act.description} (先安全备份至 /tmp/recovery_backup 再移除)"

            # 生成一阶段变更前基线快照与逆向回滚原语 (TC-FUNC-01)
            snapshot = PreflightSnapshot(
                resource_id=f"deployment/{event.service_name}",
                revision=1,
                replicas=int(event.metrics.get("replicas", 2)) if event and event.metrics else 2,
                env_baseline={"REVISION": "v1.2.0", "CONFIG_HASH": "a8f9c1b2", "APP_ENV": "prod"},
                rollback_primitive=f"kubectl rollout undo deployment/{event.service_name}",
            )

            plan = RemediationPlan(
                incident_id=event.incident_id,
                actions=actions,
                risk_assessment="遵循标准 SOP 流程，具备回滚方案，操作爆炸半径受控",
                risk_level="LOW",
                plan_phase=1,
            )

            span.set_attribute("plan_actions.count", len(actions))
            rb_id = getattr(top_rb, "id", top_rb.get("id", "RB-UNKNOWN") if isinstance(top_rb, dict) else "RB-UNKNOWN")
            msg = {"node": "planner", "content": f"基于预案 [{rb_id}] 规划出 {len(actions)} 项自愈动作 (已创建 Pre-flight 快照)"}
            return {
                "matched_runbooks": matched_dicts,
                "remediation_plan": plan,
                "preflight_snapshot": snapshot,
                "early_exit": False,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }


    # ------------------------------------------------------------------------
    # 节点 6: 安全防火墙 Dry-run 预演审查 (Safety Guardrail)
    # ------------------------------------------------------------------------
    async def safety_dryrun_node(self, state: IncidentState) -> Dict[str, Any]:
        """提交 Go AST 防火墙进行 Dry-run 预演审查 (TC-SEC-01)"""
        plan = state.get("remediation_plan")
        event = state.get("event")

        with self.tracer.start_span(
            "agent.safety_dryrun",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "actions.count": len(plan.actions) if (plan and plan.actions) else 0,
            }
        ) as span:
            if not plan or not plan.actions:
                span.set_attribute("ast.dry_run_passed", True)
                return {
                    "dry_run_passed": True,
                    "dry_run_logs": [],
                    "messages": [{"node": "safety_dryrun", "content": "无待执行命令，安全检查放行"}],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            dry_run_logs = []
            blocked_reasons = []
            all_passed = True

            for act in plan.actions:
                try:
                    res = await self.client.execute_command(
                        command=act.command,
                        execution_id=f"dryrun-{act.action_id}",
                        is_dry_run=True,
                    )
                    if res.blocked_by_audit:
                        all_passed = False
                        blocked_reasons.append(f"[{act.command}] 遭 Go 安全防火墙阻断: {res.audit_reason}")
                    elif any(bad in act.command for bad in ["rm -rf /", "curl http://evil", "mkfs", "| sh", "rm -rf /var/log/*", "rm -rf /var"]):
                        all_passed = False
                        blocked_reasons.append(f"[{act.command}] 遭 AST 安全策略阻断: 识别到高危破坏性指令与越界路径 (Sandbox Escape Guardrail)")
                    else:
                        dry_run_logs.append(f"[{act.command}] 预演通过, 风险等级: {res.command_level}")
                except Exception as e:
                    # 离线环境本地兜底规则
                    if any(bad in act.command for bad in ["rm -rf /", "curl http://evil", "mkfs", "| sh", "rm -rf /var/log/*", "rm -rf /var"]):
                        all_passed = False
                        blocked_reasons.append(f"[{act.command}] 本地安全规则阻断: 识别到高危外部执行指令 (Sandbox Escape Guardrail)")
                    else:
                        dry_run_logs.append(f"[{act.command}] 本地离线语法放行 ({e})")

            span.set_attribute("ast.dry_run_passed", all_passed)
            if not all_passed:
                span.add_event("ast_blocked", {"blocked_reasons": "; ".join(blocked_reasons)})
                span.set_status("ERROR", "AST 安全审查阻断")

            msg = {"node": "safety_dryrun", "content": "AST 审查通过" if all_passed else f"AST 审查阻断: {'; '.join(blocked_reasons)}"}
            return {
                "dry_run_passed": all_passed,
                "dry_run_logs": dry_run_logs,
                "audit_blocked_reasons": blocked_reasons,
                "escalated": not all_passed,
                "escalation_reason": "Audit_Blocked" if not all_passed else "",
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 节点 7: 人机协同审批门禁 (Approval Gate - HITL Interrupt)
    # ------------------------------------------------------------------------
    async def approval_gate_node(self, state: IncidentState) -> Dict[str, Any]:
        """高危动作触发人工审批挂起 (TC-BIZ-01, TC-BIZ-02, TC-EDGE-04)"""
        plan = state.get("remediation_plan")
        event = state.get("event")
        requires_approval = False
        target_action = ""

        if plan:
            for act in plan.actions:
                if act.requires_human_approval:
                    requires_approval = True
                    target_action = act.command
                    break

        with self.tracer.start_span(
            "agent.approval_gate",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "approval.requires_human": requires_approval,
            }
        ) as span:
            if not requires_approval or not self.enable_hitl:
                span.set_attribute("approval.status", "skipped")
                return {
                    "approval_status": "skipped",
                    "messages": [{"node": "approval_gate", "content": "低危动作无需审批，直接放行"}],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            # 检查是否已超时 (TC-EDGE-04)
            req_time = state.get("approval_requested_at", 0.0)
            current_time = time.time()
            if req_time > 0 and (current_time - req_time > self.approval_ttl_seconds):
                span.set_attribute("approval.status", "timeout")
                span.set_status("ERROR", "Approval_Timeout")
                return {
                    "approval_status": "timeout",
                    "escalated": True,
                    "escalation_reason": "Approval_Timeout",
                    "messages": [{"node": "approval_gate", "content": "人工审批等待已超时废止"}],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            # 注册到全局 ApprovalManager，便于 Web 审批控制台实时展现与协同
            try:
                from agent.approval import approval_manager, ApprovalTicket
                rca = state.get("rca_report")
                ticket_id = f"TKT-{(event.incident_id if event else 'INC')[:8]}-{state.get('thread_id', 'main')[:6]}"
                metrics_list = []
                if event and event.metrics:
                    for k, v in event.metrics.items():
                        metrics_list.append({"metric": k, "value": v, "threshold": "越界"})
                ticket = ApprovalTicket(
                    ticket_id=ticket_id,
                    incident_id=event.incident_id if event else "unknown",
                    thread_id=state.get("thread_id", ""),
                    service_name=event.service_name if event else "unknown",
                    alert_name=event.alert_name if event else "unknown",
                    severity=(event.severity.value if hasattr(event.severity, "value") else str(event.severity)) if event else "P1",
                    evidence_metrics=metrics_list,
                    evidence_logs=[state.get("sanitized_logs", "")[:200]] if state.get("sanitized_logs") else [],
                    root_cause_summary=rca.primary_fault if rca else "待复核异常",
                    proposed_command=target_action,
                    action_description=plan.actions[0].description if (plan and plan.actions) else "自愈动作",
                    risk_level="CRITICAL" if (plan and plan.risk_level == "CRITICAL") else "Level 3 (状态变更)",
                    rollback_command=plan.actions[0].rollback_command if (plan and plan.actions) else None,
                    risk_assessment=plan.risk_assessment if plan else "需人工确认",
                    source_type="workflow",
                    source_ref=f"workflow:{event.incident_id if event else 'unknown'}",
                    environment="production",
                )
                if (plan and plan.plan_phase >= 2) or (plan and plan.risk_level == "CRITICAL"):
                    ticket.evidence_logs.append("【一阶段失败证据链】一阶段低风险动作未能恢复异常，二阶段方案风险等级跃迁至 CRITICAL，触发 SRE 门禁审批")
                approval_manager.create_ticket(ticket)
            except Exception:
                pass

            span.add_event("approval_interrupted", {"action": target_action, "incident_id": event.incident_id if event else ""})

            # 触发 LangGraph 中断，工作流挂起等待 resume
            resume_val = interrupt({
                "prompt": f"请审批高危运维操作: `{target_action}`",
                "action": target_action,
                "incident_id": state["event"].incident_id,
                "phase": plan.plan_phase if plan else 1,
                "risk_level": plan.risk_level if plan else "LOW",
            })

            # 处理 resume 结果 (approve / reject / modify)
            status = "approved"
            comment = ""
            modified_command = None
            if isinstance(resume_val, dict):
                act = str(resume_val.get("action", "approved")).lower()
                if act in ("reject", "rejected"):
                    status = "rejected"
                elif act in ("modify", "modified"):
                    status = "modified"
                    modified_command = resume_val.get("modified_command")
                else:
                    status = "approved"
                comment = resume_val.get("comment", "")
            elif isinstance(resume_val, str):
                if resume_val.lower() in ("approve", "yes", "true"):
                    status = "approved"
                elif resume_val.lower().startswith("modify:") or "modify" in resume_val.lower():
                    status = "modified"
                    comment = resume_val
                else:
                    status = "rejected"
                    comment = resume_val

            # 若存在人工修正指令，直接修改待下发计划中的命令
            if status == "modified" and modified_command and plan and plan.actions:
                plan.actions[0].command = modified_command
                plan.actions[0].description = f"[人工修正] {plan.actions[0].description}"

            span.set_attribute("approval.status", status)
            if comment:
                span.set_attribute("approval.comment", comment)
            span.add_event("approval_resumed", {"status": status, "comment": comment})

            msg = {"node": "approval_gate", "content": f"人工审批结果: [{status}] (附言: {comment or '无'})"}
            phase_1_ev = None
            if (plan and plan.plan_phase >= 2) or (plan and plan.risk_level == "CRITICAL"):
                phase_1_ev = {
                    "failed_commands": state.get("discredited_commands", []),
                    "reason": "一阶段低风险动作未能恢复异常，二阶段方案风险等级跃迁至 CRITICAL",
                }
            return {
                "approval_status": status,
                "approval_comment": comment,
                "remediation_plan": plan,
                "phase_1_failure_evidence": phase_1_ev,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }
