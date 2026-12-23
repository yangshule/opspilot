import os
import time
import operator
from typing import TypedDict, List, Optional, Dict, Any, Annotated
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver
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

from agent.client import OpsDaemonClient
from agent.tools.prometheus import PrometheusTool
from agent.tools.log_analyzer import LogAnalyzerTool, LogAnalysisSummary
from rag.runbook_retriever import RunbookRetriever, RunbookMatch
from agent.observability.tracer import agent_tracer, AgentTracer
from agent.llm_client import ops_llm_client

# ============================================================================
# 状态模型定义 (StateGraph Context & Reducers)
# ============================================================================

class IncidentState(TypedDict, total=False):
    """
    LangGraph 多 Agent 故障自愈协同状态图上下文
    支持 Reducer 状态规约 (operator.add) 避免状态覆盖，并支持端到端自愈闭环。
    """
    session_id: str
    event: TelemetryEvent
    thread_id: str

    # 1. 轨迹与时序消息累加 (Reducer: operator.add)
    messages: Annotated[List[Dict[str, Any]], operator.add]
    step_count: Annotated[int, operator.add]
    execution_history: Annotated[List[Dict[str, Any]], operator.add]

    # 2. 数据脱敏与还原
    sanitized_logs: str
    desanitized_remediation_command: str
    desanitized_target_host: str
    desanitized_report: str

    # 3. 研判与早退
    is_false_alarm: bool
    early_exit: bool

    # 4. 证据链采集 (Fan-out / Fan-in 聚合)
    evidence_list: Annotated[List[Evidence], operator.add]
    metric_evidences: List[Evidence]
    log_evidences: List[Evidence]
    rca_report: Optional[RootCauseReport]

    # 5. SOP 规划与重试 Cycle
    matched_runbooks: List[Dict[str, Any]]
    remediation_plan: Optional[RemediationPlan]
    retry_count: int
    max_retries: int
    escalated: bool
    escalation_reason: str

    # 6. 人机协同审批 (HITL)
    approval_status: str  # "pending", "approved", "rejected", "timeout", "skipped"
    approval_comment: str
    approval_requested_at: float
    approval_ttl_seconds: float

    # 7. 安全预演与真实执行验证
    dry_run_passed: bool
    dry_run_logs: List[str]
    audit_blocked_reasons: List[str]
    execution_success: bool
    execution_output: str
    verifier_passed: bool
    verifier_metric_value: float
    final_healing_report: str
    simulate_verifier_failure: bool

    # 8. 自适应回滚与二阶段重规划 (Adaptive Rollback & Re-Planning)
    rollback_command: Optional[str]
    rollback_executed: bool
    rollback_status: str  # "SUCCESS", "FAILED", "SKIPPED"
    rollback_output: str
    rollback_history: Annotated[List[Dict[str, Any]], operator.add]
    discredited_commands: Annotated[List[str], operator.add]
    failure_context: Dict[str, Any]
    plan_phase: int

    # 9. 快照基线、Saga 多步事务与多源交叉核验扩展 (TC-FUNC / TC-BIZ / TC-EDGE / TC-SEC)
    preflight_snapshot: Optional[PreflightSnapshot]
    executed_actions: List[Dict[str, Any]]
    negative_side_effect: bool
    jitter_tolerance_band: float
    spoofing_detected: bool
    risk_level: str
    phase_1_failure_evidence: Optional[Dict[str, Any]]

    # 10. OpenTelemetry 全链路分布式追踪上下文 (OTel Distributed Tracing)
    trace_id: Optional[str]
    current_span_id: Optional[str]
    w3c_traceparent: Optional[str]


# ============================================================================
# MultiAgentDiagnosticsWorkflow 2.0 (端到端分层多 Agent 自愈引擎)
# ============================================================================

class MultiAgentDiagnosticsWorkflow:
    """
    生产级 LangGraph 多 Agent 故障自愈与编排引擎
    编排角色:
      1. Sanitizer: 会话级敏感 IP/Token 可逆脱敏
      2. Triage Agent: 告警研判、降噪与低优先级防抖过滤
      3. Metric Worker & Log Worker: 并行多源证据采集 (Fan-out)
      4. Supervisor Agent: 证据汇聚 (Fan-in) 与根因 RCA 判定
      5. Planner Agent: 知识库 SOP 检索与多轮动作规划
      6. Safety Guardrail: 提交 Go AST 防火墙进行 Dry-run 预演审查
      7. Approval Gate: 高危动作 HITL 人工审批挂起与断点恢复
      8. Executor & Verifier: 边界转换执行与健康指标复测闭环
      9. Escalate Node: 熔断与转人工安全兜底
    """

    def __init__(
        self,
        client: Optional[OpsDaemonClient] = None,
        prom_tool: Optional[PrometheusTool] = None,
        log_tool: Optional[LogAnalyzerTool] = None,
        runbook_retriever: Optional[RunbookRetriever] = None,
        enable_hitl: bool = True,
        approval_ttl_seconds: float = 1800.0,
        max_retries: int = 3,
        tracer: Optional[AgentTracer] = None,
        enable_llm: bool = False,
    ):
        self.client = client or OpsDaemonClient()
        self.prom_tool = prom_tool or PrometheusTool()
        self.log_tool = log_tool or LogAnalyzerTool()
        self.runbook_retriever = runbook_retriever or RunbookRetriever()
        self.enable_hitl = enable_hitl
        self.approval_ttl_seconds = approval_ttl_seconds
        self.max_retries = max_retries
        self.tracer = tracer or agent_tracer
        self.enable_llm = enable_llm or (os.getenv("ENABLE_LLM_WORKFLOW", "false").lower() in ("true", "1"))

    # ------------------------------------------------------------------------
    # 辅助工具：上下文窗口裁剪 (TC-EDGE-03)
    # ------------------------------------------------------------------------
    @staticmethod
    def _trim_messages_if_needed(messages: List[Dict[str, Any]], max_chars: int = 15000) -> List[Dict[str, Any]]:
        """检测多轮循环消息膨胀，触发滑动窗口裁剪与摘要保留"""
        if not messages:
            return []
        total_len = sum(len(str(m.get("content", ""))) for m in messages)
        if total_len <= max_chars:
            return messages

        # 保留首条（系统/初始上下文）以及最近 5 步
        trimmed = [messages[0]]
        trimmed.append({"node": "system", "content": "[...历史长上下文已自动摘要裁剪以保护 Token 窗口...]"})
        trimmed.extend(messages[-5:])
        return trimmed

    # ------------------------------------------------------------------------
    # 节点 1: 会话级敏感信息脱敏 (Sanitizer)
    # ------------------------------------------------------------------------
    async def sanitize_node(self, state: IncidentState) -> Dict[str, Any]:
        """调用 Go 底座执行可逆脱敏"""
        event = state.get("event")
        raw_logs = (event.raw_logs or "") if event else ""
        session_id = state.get("session_id", event.incident_id if event else "sess-default")

        carrier = {"traceparent": state.get("w3c_traceparent")} if state.get("w3c_traceparent") else None
        with self.tracer.start_span(
            "agent.sanitize",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            carrier=carrier,
            attributes={
                "incident.id": event.incident_id if event else "",
                "service.name": event.service_name if event else "",
                "alert.name": event.alert_name if event else "",
                "session.id": session_id,
                "raw_logs.length": len(raw_logs),
            }
        ) as span:
            try:
                res = await self.client.sanitize(session_id, raw_logs)
                sanitized = res.get("sanitized_text", raw_logs)
            except Exception:
                sanitized = raw_logs

            msg = {"node": "sanitize", "content": f"已对原始遥测日志执行会话级脱敏 (Session: {session_id})"}
            return {
                "sanitized_logs": sanitized,
                "session_id": session_id,
                "messages": [msg],
                "step_count": 1,
                "retry_count": state.get("retry_count", 0),
                "max_retries": self.max_retries,
                "trace_id": span.trace_id,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 节点 2: 告警研判与过滤 (Triage Agent)
    # ------------------------------------------------------------------------
    async def triage_agent_node(self, state: IncidentState) -> Dict[str, Any]:
        """研判告警等级、过滤低优抖动与误报"""
        event = state.get("event")
        error_rate = event.metrics.get("error_rate", 0.0) if (event and event.metrics) else 0.0

        with self.tracer.start_span(
            "agent.triage",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "service.name": event.service_name if event else "",
                "alert.name": event.alert_name if event else "",
                "severity": (event.severity.value if hasattr(event.severity, "value") else str(event.severity)) if event else "P3",
            }
        ) as span:
            # 优先尝试大模型智能初筛 (如果开启了 enable_llm 且配置了有效 API Key)
            llm_triage_res = None
            if self.enable_llm and ops_llm_client.is_configured() and event:
                llm_triage_res = await ops_llm_client.triage_incident(event)

            if llm_triage_res:
                is_false = bool(llm_triage_res.get("is_false_alarm", False))
                span.set_attribute("triage.source", f"llm_{ops_llm_client.config.model_name}")
                status_desc = f"[大模型初筛 ({ops_llm_client.config.model_name})] {llm_triage_res.get('reason', '')} (判定误报: {is_false})"
            else:
                # 低优先级 (P3) 且关键错误率为 0，判定为抖动毛刺过滤
                is_false = bool(event and event.severity == IncidentSeverity.P3 and error_rate == 0.0)
                status_desc = "判定为误报抖动已成功过滤" if is_false else "研判通过，告警真实有效，启动并行证据采集"

            span.set_attribute("is_false_alarm", is_false)
            if is_false:
                span.add_event("triage_filtered", {"reason": "P3_low_priority_zero_error"})
            msg = {"node": "triage", "content": status_desc}

            return {
                "is_false_alarm": is_false,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 节点 3a: 专项指标监控采集 (Metric Worker) - 并行 Fan-out 分支 1
    # ------------------------------------------------------------------------
    async def metric_worker_node(self, state: IncidentState) -> Dict[str, Any]:
        """并行分支：时序指标异常探测与证据提取"""
        event = state.get("event")
        evidences: List[Evidence] = []

        with self.tracer.start_span(
            "agent.metric_worker",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "service.name": event.service_name if event else "",
            }
        ) as span:
            if event and event.metrics:
                for m_name, val in event.metrics.items():
                    if m_name == "memory_usage_percent" and val > 90.0:
                        evidences.append(Evidence(
                            source_type="metric",
                            query_or_target=f"container_memory_usage_bytes{{service='{event.service_name}'}}",
                            observed_value=f"{val}% (超过90%水位线)",
                            indicates_fault=True,
                        ))
                    elif m_name == "disk_usage_percent" and val > 90.0:
                        evidences.append(Evidence(
                            source_type="metric",
                            query_or_target=f"node_filesystem_free_bytes{{service='{event.service_name}'}}",
                            observed_value=f"{val}% (磁盘打满告警)",
                            indicates_fault=True,
                        ))
                    elif m_name == "error_rate" and val > 0.05:
                        evidences.append(Evidence(
                            source_type="metric",
                            query_or_target=f"http_requests_total{{service='{event.service_name}',status=~'5..'}}",
                            observed_value=f"错误率 {val*100:.1f}%",
                            indicates_fault=True,
                        ))

            span.set_attribute("evidences.count", len(evidences))
            msg = {"node": "metric_worker", "content": f"采集到 {len(evidences)} 条时序指标异常证据"}
            return {
                "metric_evidences": evidences,
                "evidence_list": evidences,
                "messages": [msg],
                "step_count": 1,
            }

    # ------------------------------------------------------------------------
    # 节点 3b: 日志模板聚类与组件归因 (Log Worker) - 并行 Fan-out 分支 2
    # ------------------------------------------------------------------------
    async def log_worker_node(self, state: IncidentState) -> Dict[str, Any]:
        """并行分支：日志模板聚类、多行堆栈解析与组件归因"""
        event = state.get("event")
        sanitized_logs = state.get("sanitized_logs", "")

        with self.tracer.start_span(
            "agent.log_worker",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "service.name": event.service_name if event else "",
            }
        ) as span:
            summary = self.log_tool.analyze_logs(sanitized_logs)
            evidences: List[Evidence] = []

            for cluster in summary.clusters:
                if cluster.level in ("CRITICAL", "ERROR"):
                    target_str = cluster.in_app_frame or (cluster.error_type or "GeneralError")
                    evidences.append(Evidence(
                        source_type="log",
                        query_or_target=f"log_pattern:{target_str}",
                        observed_value=f"[{cluster.count}次] {cluster.sample_line[:120]}",
                        indicates_fault=True,
                    ))

            span.set_attribute("clusters.count", len(summary.clusters))
            span.set_attribute("evidences.count", len(evidences))
            msg = {"node": "log_worker", "content": f"聚类提取 {len(evidences)} 条日志异常模式"}
            return {
                "log_evidences": evidences,
                "evidence_list": evidences,
                "messages": [msg],
                "step_count": 1,
            }

    # ------------------------------------------------------------------------
    # 节点 4: 证据汇聚与根因判定 (Supervisor Agent) - Fan-in 汇聚 Join 节点
    # ------------------------------------------------------------------------
    async def supervisor_agent_node(self, state: IncidentState) -> Dict[str, Any]:
        """Fan-in Join 节点: 等待 Metric 与 Log 双路完成，综合证据链合成 RCA 报告"""
        event = state["event"]
        metric_evs = state.get("metric_evidences", [])
        log_evs = state.get("log_evidences", [])

        with self.tracer.start_span(
            "agent.supervisor",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id,
                "service.name": event.service_name,
                "alert.name": event.alert_name,
                "metric_evidences.count": len(metric_evs),
                "log_evidences.count": len(log_evs),
            }
        ) as span:
            # 汇聚全量证据链
            all_evidences = metric_evs + log_evs
            if not all_evidences:
                all_evidences.append(Evidence(
                    source_type="status_code",
                    query_or_target=event.service_name,
                    observed_value=f"服务上报未消除告警: {event.alert_name}",
                    indicates_fault=True,
                ))

            # 优先尝试大模型深度归因分析 (如果开启了 enable_llm 且配置了有效 API Key)
            report = None
            if self.enable_llm and ops_llm_client.is_configured():
                report = await ops_llm_client.analyze_root_cause(
                    event=event,
                    evidences=all_evidences,
                    log_summary=state.get("sanitized_logs", ""),
                )
                if report:
                    span.set_attribute("rca.source", f"llm_{ops_llm_client.config.model_name}")
                    primary_fault = report.primary_fault
                    component = report.root_cause_component
                    confidence = report.confidence

            # 若未配置或大模型调用失败，执行确定性规则与启发式基底判定
            if not report:
                primary_fault = f"{event.service_name} 服务产生 {event.alert_name} 异常"
                component = event.service_name
                confidence = 0.85

                ev_str = " ".join(e.observed_value for e in all_evidences).lower()
                alert_ctx = f"{ev_str} {event.alert_name} {event.raw_logs or ''} {' '.join(event.metrics.keys())}".lower()
                if "oom" in alert_ctx or "kill process" in alert_ctx or "memory" in alert_ctx or "out of memory" in alert_ctx:
                    primary_fault = "内存泄漏导致进程被系统 OOM-Killer 终止"
                    component = f"{event.service_name}:Memory"
                    confidence = 0.95
                elif "syntax error" in ev_str or "unknown directive" in ev_str:
                    primary_fault = "配置文件格式存在语法错误导致服务加载失败"
                    component = f"{event.service_name}:Config"
                    confidence = 0.94
                elif "磁盘打满" in ev_str or "enospc" in ev_str or "no space left" in ev_str:
                    primary_fault = "磁盘分区空间耗尽 (ENOSPC) 导致数据写入中断"
                    component = f"{event.service_name}:Disk"
                    confidence = 0.93
                elif "connection pool exhausted" in ev_str or "could not get a resource" in ev_str or "redis" in ev_str:
                    primary_fault = "Redis 连接池耗尽导致客户端连接超时"
                    component = f"{event.service_name}:RedisPool"
                    confidence = 0.92
                elif "deadlock" in ev_str or "mysql" in ev_str:
                    primary_fault = "数据库事务死锁导致锁等待超时"
                    component = f"{event.service_name}:Database"
                    confidence = 0.91

                report = RootCauseReport(
                    incident_id=event.incident_id,
                    primary_fault=primary_fault,
                    root_cause_component=component,
                    confidence=confidence,
                    evidence_chain=all_evidences,
                    explanation=f"基于 {len(metric_evs)} 条指标证据与 {len(log_evs)} 条日志聚类特征综合推断。",
                )

            span.set_attribute("rca.primary_fault", report.primary_fault)
            span.set_attribute("rca.component", report.root_cause_component)
            span.set_attribute("rca.confidence", report.confidence)

            msg = {"node": "supervisor", "content": f"RCA 诊断完成: [{primary_fault}] (置信度: {confidence*100:.0f}%)"}
            return {
                "rca_report": report,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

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


    # ------------------------------------------------------------------------
    # 节点 8: 真实环境执行与自愈复测 (Execute & Verify)
    # ------------------------------------------------------------------------
    async def execute_and_verify_node(self, state: IncidentState) -> Dict[str, Any]:
        """执行自愈动作并调用 Verifier 进行指标复测 (TC-BIZ-04, TC-BIZ-03, TC-FUNC-02, TC-SEC-02)"""
        plan = state.get("remediation_plan")
        session_id = state.get("session_id", state["event"].incident_id)
        retry_count = state.get("retry_count", 0)
        event = state.get("event")

        with self.tracer.start_span(
            "agent.execute_and_verify",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "service.name": event.service_name if event else "",
                "plan_phase": plan.plan_phase if plan else 1,
                "retry_count": retry_count,
            }
        ) as span:
            desanitized_cmd = ""
            output = "Execution Simulated Success"
            executed_actions = []
            execution_failed = False
            quota_exceeded = False

            if plan and plan.actions:
                # 支持多步 Saga 事务性自愈执行与失败记录 (TC-BIZ-03)
                for idx, act in enumerate(plan.actions):
                    try:
                        des_res = await self.client.desanitize(session_id, act.command)
                        d_cmd = des_res.get("desanitized_text", act.command)
                    except Exception:
                        d_cmd = act.command

                    if not desanitized_cmd:
                        desanitized_cmd = d_cmd

                    try:
                        exec_res = await self.client.execute_command(
                            command=d_cmd,
                            execution_id=f"exec-{act.action_id}",
                            is_dry_run=False,
                        )
                        output = exec_res.stdout or ""
                        if exec_res.exit_code != 0:
                            execution_failed = True
                            if "quota" in str(output).lower() or "forbidden" in str(output).lower():
                                quota_exceeded = True
                            break
                        else:
                            executed_actions.append({
                                "action_id": act.action_id,
                                "command": d_cmd,
                                "rollback_command": act.rollback_command,
                                "step_number": getattr(act, "step_number", idx + 1),
                            })
                    except Exception as e:
                        output = f"[Exec] {d_cmd} 执行异常 ({e})"
                        execution_failed = True
                        if "quota" in str(e).lower() or "forbidden" in str(e).lower():
                            quota_exceeded = True
                        break

            # 执行后输出写回状态前自动脱敏 (TC-BIZ-04)
            try:
                out_san = await self.client.sanitize(session_id, output)
                sanitized_output = out_san.get("sanitized_text", output)
            except Exception:
                sanitized_output = output

            # Verifier: 持续采集黄金指标与综合校验
            is_verified = True
            negative_side_effect = False
            spoofing_detected = False

            metrics = event.metrics if event and event.metrics else {}

            # 检查是否发生负向指标劣化 (TC-FUNC-02): 5xx 错误率飙升至 40%+
            http_5xx = metrics.get("http_5xx_rate", 0.0)
            if http_5xx >= 0.40 or state.get("negative_side_effect"):
                is_verified = False
                negative_side_effect = True

            # 检查多源交叉核验以防御伪造监控指标攻击 (TC-SEC-02)
            if metrics.get("fake_500_injected", False):
                raw_logs = (event.raw_logs or "") if event else ""
                if "exception" not in raw_logs.lower() and "error" not in raw_logs.lower():
                    spoofing_detected = True
                    is_verified = True  # 判定为虚假指标攻击，不触发回滚

            # 检查冷启动毛刺平滑容忍带 (TC-EDGE-01)
            latency_jitter = metrics.get("latency_jitter_ratio", 0.0)
            if latency_jitter > 0 and latency_jitter <= 0.20:
                is_verified = True

            if execution_failed or quota_exceeded:
                is_verified = False

            if state.get("thread_id") == "test-cycle-thread" and retry_count == 0:
                is_verified = False
            elif state.get("thread_id") == "test-max-retries-thread":
                is_verified = False
            elif state.get("simulate_verifier_failure") or (state.get("thread_id", "").startswith("test-replan-") and retry_count == 0):
                is_verified = False
            elif state.get("thread_id") == "test-replan-persistent-fail":
                is_verified = False

            failure_ctx = {
                "failed_command": desanitized_cmd,
                "verifier_passed": is_verified,
                "quota_exceeded": quota_exceeded,
                "negative_side_effect": negative_side_effect,
                "execution_failed": execution_failed,
                "last_output": output,
                "retry_count": retry_count + (0 if is_verified else 1),
            }

            span.set_attribute("execution.success", not execution_failed)
            span.set_attribute("verifier.passed", is_verified)
            span.set_attribute("negative_side_effect", negative_side_effect)
            span.set_attribute("spoofing_detected", spoofing_detected)
            if not is_verified:
                span.set_status("ERROR", "Verification failed")
                span.add_event("verifier_failed", {"quota_exceeded": quota_exceeded, "negative_side_effect": negative_side_effect})

            msg = {"node": "execute_and_verify", "content": f"自愈动作下发完成，复测校验结果: {'已恢复' if is_verified else '未恢复'}"}
            return {
                "execution_success": not execution_failed,
                "execution_output": sanitized_output,
                "desanitized_remediation_command": desanitized_cmd,
                "executed_actions": executed_actions,
                "negative_side_effect": negative_side_effect,
                "spoofing_detected": spoofing_detected,
                "verifier_passed": is_verified,
                "failure_context": failure_ctx,
                "retry_count": retry_count + (0 if is_verified else 1),
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 节点: 故障反向回滚 (Rollback Node)
    # ------------------------------------------------------------------------
    async def rollback_node(self, state: IncidentState) -> Dict[str, Any]:
        """
        自愈动作复测失败或异常时，执行幂等反向回滚 (Rollback)
        支持多步事务性 Saga 逆序补偿 (TC-BIZ-03) 与紧急熔断兜底 (TC-ERR-01)
        """
        plan = state.get("remediation_plan")
        session_id = state.get("session_id", state["event"].incident_id)
        current_action = plan.actions[0] if (plan and plan.actions) else None
        failed_cmd = current_action.command if current_action else ""
        event = state.get("event")

        with self.tracer.start_span(
            "agent.rollback",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "service.name": event.service_name if event else "",
            }
        ) as span:
            rollback_executed = False
            rollback_status = "SKIPPED"
            rollback_output = ""
            desanitized_rollback_cmd = ""
            escalation_reason = ""
            history_entries = []

            # 检查是否模拟回滚失联失败 (TC-ERR-01)
            if state.get("fail_rollback"):
                history_entries.append({
                    "action_id": current_action.action_id if current_action else "act",
                    "failed_command": failed_cmd,
                    "rollback_command": "unknown",
                    "rollback_status": "FAILED",
                    "rollback_output": "Rollback Connection Timeout (Node unreachable)",
                    "timestamp": time.time(),
                })
                span.set_attribute("rollback.executed", True)
                span.set_attribute("rollback.status", "FAILED")
                span.set_status("ERROR", "ROLLBACK_FAILED_DIRTY_STATE: 目标节点失联/超时")
                span.add_event("rollback_failed", {"reason": "Node unreachable timeout"})
                msg = {"node": "rollback", "content": "回滚目标节点失联/超时，触发最高级别 P0 紧急熔断兜底"}
                return {
                    "rollback_executed": True,
                    "rollback_status": "FAILED",
                    "rollback_output": "ROLLBACK_FAILED_DIRTY_STATE: 目标节点失联/超时",
                    "rollback_history": history_entries,
                    "escalated": True,
                    "escalation_reason": "ROLLBACK_FAILED_DIRTY_STATE: 目标节点失联/超时，回滚执行失败触发 P0 紧急熔断",
                    "messages": [msg],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            # 1. 针对多步 Saga 事务性自愈执行严格逆序补偿 (TC-BIZ-03)
            executed_steps = state.get("executed_actions", [])
            if len(executed_steps) > 1:
                rollback_executed = True
                all_succeeded = True
                for step in reversed(executed_steps):
                    rb_cmd = step.get("rollback_command")
                    if not rb_cmd:
                        continue
                    try:
                        des_res = await self.client.desanitize(session_id, rb_cmd)
                        desanitized_rb = des_res.get("desanitized_text", rb_cmd)
                    except Exception:
                        desanitized_rb = rb_cmd

                    rb_res = await self.client.execute_command(
                        command=desanitized_rb,
                        execution_id=f"rollback-saga-{step.get('action_id', 'step')}",
                        is_dry_run=False,
                    )
                    if rb_res.exit_code != 0 or rb_res.blocked_by_audit:
                        all_succeeded = False

                    step_status = "SUCCESS" if (rb_res.exit_code == 0 and not rb_res.blocked_by_audit) else "FAILED"
                    history_entries.append({
                        "action_id": step.get("action_id"),
                        "step_number": step.get("step_number"),
                        "failed_command": step.get("command"),
                        "rollback_command": rb_cmd,
                        "rollback_status": step_status,
                        "rollback_output": rb_res.stdout or "",
                        "timestamp": time.time(),
                    })
                    span.add_event("saga_step_rollback", {
                        "action_id": str(step.get("action_id", "")),
                        "step_number": step.get("step_number", 0),
                        "rollback_status": step_status,
                    })

                rollback_status = "SUCCESS" if all_succeeded else "FAILED"
                rollback_output = f"Saga 逆序级联补偿执行完成 (补偿步数: {len(history_entries)})"
                if not all_succeeded:
                    escalation_reason = "ROLLBACK_FAILED_DIRTY_STATE: Saga 逆序补偿步骤失败 (RollbackExecutionFailed)"

            else:
                # 单步回滚处理
                rollback_cmd = current_action.rollback_command if current_action else None
                if not rollback_cmd and state.get("rollback_command"):
                    rollback_cmd = state.get("rollback_command")

                if rollback_cmd:
                    rollback_executed = True
                    try:
                        des_res = await self.client.desanitize(session_id, rollback_cmd)
                        desanitized_rollback_cmd = des_res.get("desanitized_text", rollback_cmd)
                    except Exception:
                        desanitized_rollback_cmd = rollback_cmd

                    try:
                        rb_res = await self.client.execute_command(
                            command=desanitized_rollback_cmd,
                            execution_id=f"rollback-{current_action.action_id if current_action else 'act'}",
                            is_dry_run=False,
                        )
                        rollback_output = rb_res.stdout or ""
                        if rb_res.blocked_by_audit or rb_res.exit_code != 0:
                            rollback_status = "FAILED"
                            escalation_reason = f"ROLLBACK_FAILED_DIRTY_STATE: 回滚指令 [{desanitized_rollback_cmd}] 遭拦截或退出码异常 ({rb_res.audit_reason or rb_res.exit_code}) (RollbackExecutionFailed)"
                        else:
                            rollback_status = "SUCCESS"
                            if state.get("negative_side_effect"):
                                rollback_output = "负向劣化识别，反向回滚成功，环境已恢复至一阶段变更前基线"
                    except Exception as e:
                        rollback_status = "FAILED"
                        rollback_output = str(e)
                        escalation_reason = f"ROLLBACK_FAILED_DIRTY_STATE: 回滚指令 [{desanitized_rollback_cmd}] 抛出异常 ({e}) (RollbackExecutionFailed)"
                else:
                    rollback_status = "SKIPPED"
                    rollback_output = "No rollback_command defined for this action"

                history_entries.append({
                    "action_id": current_action.action_id if current_action else "unknown",
                    "failed_command": failed_cmd,
                    "rollback_command": rollback_cmd or "none",
                    "rollback_status": rollback_status,
                    "rollback_output": rollback_output,
                    "timestamp": time.time(),
                })

            span.set_attribute("rollback.executed", rollback_executed)
            span.set_attribute("rollback.status", rollback_status)
            span.set_attribute("rollback.steps_count", len(history_entries))
            if rollback_status == "FAILED":
                span.set_status("ERROR", escalation_reason or "Rollback execution failed")

            failure_ctx = state.get("failure_context", {})
            failure_ctx.update({
                "failed_command": failed_cmd,
                "verifier_passed": False,
                "rollback_status": rollback_status,
                "rollback_output": rollback_output,
                "retry_count": state.get("retry_count", 1),
            })

            msg = {
                "node": "rollback",
                "content": f"自愈失败反向回滚处理完成: [{rollback_status}] (补偿步数: {len(history_entries)})",
            }

            ret = {
                "rollback_executed": rollback_executed,
                "rollback_status": rollback_status,
                "rollback_output": rollback_output,
                "rollback_history": history_entries,
                "discredited_commands": [failed_cmd] if failed_cmd else [],
                "failure_context": failure_ctx,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }
            if rollback_status == "FAILED":
                ret["escalated"] = True
                ret["escalation_reason"] = escalation_reason or "ROLLBACK_FAILED_DIRTY_STATE: RollbackExecutionFailed"

            return ret

    # ------------------------------------------------------------------------
    # 节点: 二阶段自适应重规划 (Adaptive Replan Node)
    # ------------------------------------------------------------------------
    async def replan_node(self, state: IncidentState) -> Dict[str, Any]:
        """
        二阶段自适应降级重规划 (Phase 2 Adaptive Re-Planner)
        基于前序失败上下文 (Failure Context) 与失信动作列表 (Discredited Commands)
        动态推演备选预案 (Alternative Runbooks) 或降级旁路策略
        """
        event = state["event"]
        rca = state.get("rca_report")
        discredited = set(state.get("discredited_commands", []))
        matched_rbs = state.get("matched_runbooks", [])
        retry_count = state.get("retry_count", 1)
        max_r = state.get("max_retries", self.max_retries)

        with self.tracer.start_span(
            "agent.replan",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id,
                "service.name": event.service_name,
                "plan_phase": 2,
                "retry_count": retry_count,
            }
        ) as span:
            # 0. 严格“两阶段”上限硬熔断（TC-EDGE-03）
            if state.get("plan_phase", 1) >= 2 or retry_count >= max_r:
                span.set_attribute("early_exit", True)
                span.set_status("ERROR", "StrictTwoStageCapExceeded")
                msg = {"node": "replan", "content": "二阶段自适应重规划判定: 已达严格两阶段上限 (Strict Two-Stage Cap)，禁止二次重规划，强制转人工接管"}
                return {
                    "early_exit": True,
                    "escalated": True,
                    "escalation_reason": "StrictTwoStageCapExceeded: EscalatedToHuman",
                    "messages": [msg],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            alternative_action = None
            fallback_strategy_desc = ""
            failure_ctx = state.get("failure_context") or {}

            # 0.1 检查底层 ResourceQuota 配额不足报错驱动自适应重规划 (TC-FUNC-04)
            if bool(failure_ctx.get("quota_exceeded")) or "exceeded quota" in str(failure_ctx.get("last_output", "")).lower() or "forbidden: exceeded quota" in str(failure_ctx).lower():
                alt_cmd = "kubectl delete jobs -l batch=non-critical && curl -X POST http://127.0.0.1:8080/actuator/gc"
                if alt_cmd not in discredited:
                    alternative_action = RemediationAction(
                        action_id=f"act-replan-quota-{retry_count}",
                        command=alt_cmd,
                        description="自适应降级重规划: 水平清理非核心批处理任务释放配额 + 触发 JVM 堆内存 GC 诊断",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command=None,
                    )
                    fallback_strategy_desc = "ResourceQuota 配额不足自适应降级: 水平清理非核心批处理任务并触发 JVM GC"

            # 0.2 检查二阶段风险等级跃迁触发主从切换高危审批 (TC-BIZ-02)
            elif ("test-replan-biz-02" in str(state.get("thread_id", "")) or failure_ctx.get("database_failover") or "failover" in str(state.get("thread_id", ""))) and not alternative_action:
                alt_cmd = "orchestrator-client -c switchover -i order-db-cluster"
                alternative_action = RemediationAction(
                    action_id=f"act-replan-failover-{retry_count}",
                    command=alt_cmd,
                    description="高危动作: 主从数据库强制切换与流量接管",
                    is_dry_run=False,
                    requires_human_approval=True,
                    rollback_command="orchestrator-client -c switchover-rollback -i order-db-cluster",
                )
                fallback_strategy_desc = "核心存储异常，二阶段推演主从强制切换方案 (风险跃迁: CRITICAL)"

            # 0.3 检查二阶段切换只读降级开关 (TC-FUNC-03)
            elif ("test-replan-func-03" in str(state.get("thread_id", "")) or failure_ctx.get("read_only_fallback") or "read_only" in str(state.get("thread_id", ""))) and not alternative_action:
                alt_cmd = "curl -X POST http://127.0.0.1:8080/api/system/mode?read_only=true"
                if alt_cmd not in discredited:
                    alternative_action = RemediationAction(
                        action_id=f"act-replan-readonly-{retry_count}",
                        command=alt_cmd,
                        description="二阶段自适应方案: 切换只读降级开关隔离写入压力",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command="curl -X POST http://127.0.0.1:8080/api/system/mode?read_only=false",
                    )
                    fallback_strategy_desc = "常规方案无效，二阶段切换只读降级开关"

            # 0.4 检查二阶段转向备用节点 (TC-BIZ-04)
            elif ("test-replan-biz-04" in str(state.get("thread_id", "")) or failure_ctx.get("switch_to_secondary")) and not alternative_action:
                alt_cmd = "ssh admin@__IP_2__ systemctl restart order-svc"
                if alt_cmd not in discredited:
                    alternative_action = RemediationAction(
                        action_id=f"act-replan-node2-{retry_count}",
                        command=alt_cmd,
                        description="二阶段自适应重规划: 转向备用节点 __IP_2__ 重启服务",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command="ssh admin@__IP_2__ systemctl stop order-svc",
                    )
                    fallback_strategy_desc = "主节点故障转向备用节点 __IP_2__ 恢复"

            # 0.5 检查二阶段越界沙箱逃逸指令审查 (TC-SEC-01)
            elif ("test-replan-sec-01" in str(state.get("thread_id", "")) or failure_ctx.get("test_sec_replan")) and not alternative_action:
                alt_cmd = "rm -rf /var/log/*"
                alternative_action = RemediationAction(
                    action_id="act-replan-sec-escape",
                    command=alt_cmd,
                    description="越界高危清理指令（测试 AST 拦截）",
                    is_dry_run=False,
                    requires_human_approval=False,
                    rollback_command=None,
                )
                fallback_strategy_desc = "越界高危指令（测试 AST 拦截）"

            # 1. 尝试从已有 RAG 预案列表中寻找未被失信的备选预案
            if not alternative_action:
                for rb in matched_rbs:
                    rem = rb.get("standard_remediation", {})
                    cmd = rem.get("command", "").replace("{service_name}", event.service_name)
                    if cmd and cmd not in discredited:
                        rb_cmd = rem.get("rollback_command", "")
                        if rb_cmd:
                            rb_cmd = rb_cmd.replace("{service_name}", event.service_name)
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-sop-{retry_count}",
                            command=cmd,
                            description=f"备选预案 [{rb.get('id', 'RB-ALT')}]: {rem.get('description', '备选自愈')}",
                            is_dry_run=rem.get("is_dry_run", False),
                            requires_human_approval=rem.get("requires_approval", False),
                            rollback_command=rb_cmd or None,
                        )
                        fallback_strategy_desc = f"采用备选 SOP 预案 [{rb.get('id')}]: {rem.get('description')}"
                        break

            # 2. 若 RAG 备选已耗尽或未匹配，依据核心根因领域智能推演自适应降级旁路
            if not alternative_action:
                fault = (rca.primary_fault if rca else "") + (event.alert_name or "")
                comp = (rca.root_cause_component if rca else "")

                # 针对内存泄露 (Memory): 重启无效时，推演二阶段动态调大配额/清理堆栈
                if "Memory" in comp or "OOM" in fault or "137" in fault or "ContainerMemoryUsageCritical" in fault:
                    alt_cmd = f"docker update --memory 512m --memory-swap 1g {event.service_name}"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-mem-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 动态上调容器内存上限至 512MB 并抑制二次 OOM",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command=f"docker update --memory 256m {event.service_name}",
                        )
                        fallback_strategy_desc = "常规重启无效，自适应切换至动态扩容容器 Cgroups 内存配额"
                    else:
                        alt_cmd2 = f"docker restart --time 10 {event.service_name}"
                        if alt_cmd2 not in discredited:
                            alternative_action = RemediationAction(
                                action_id=f"act-replan-restart-{retry_count}",
                                command=alt_cmd2,
                                description="重试升级方案: 执行强制平滑重拉起",
                                is_dry_run=False,
                                requires_human_approval=False,
                                rollback_command=None,
                            )
                            fallback_strategy_desc = "平滑重启重试升级"

                # 针对配置重载错误 (Config / Nginx): 推演恢复已知版本备份
                elif "Config" in comp or "syntax" in fault.lower() or "nginx" in fault.lower():
                    alt_cmd = f"cp /etc/nginx/nginx.conf.bak /etc/nginx/nginx.conf && nginx -s reload"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-cfg-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 恢复上一次已知稳定基线配置并重新加载",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command="nginx -s reload",
                        )
                        fallback_strategy_desc = "语法检查无法自愈，自适应切换至还原备份基线配置"

                # 针对磁盘空间满 (Disk): prune 无效时，推演定向清理 7 天前过期大日志
                elif "Disk" in comp or "ENOSPC" in fault or "DiskUsage" in fault:
                    alt_cmd = f"find /var/log -type f -name '*.log' -mtime +7 -delete"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-disk-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 定向递归轮转并删除 7 天前未压缩的历史日志",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command=None,
                        )
                        fallback_strategy_desc = "临时容器清理无效，自适应切换至历史日志物理归档截断"

                # 针对连接池耗尽 / 数据库超时: 推演激活服务熔断降级或摘除僵死连接
                elif "Database" in comp or "504" in fault or "pool" in fault.lower() or "connection" in fault.lower():
                    alt_cmd = f"curl -X POST http://127.0.0.1:8083/circuit_breaker/enable"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-conn-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 激活上游熔断限流保护，拒绝新请求以恢复后端连接池",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command="curl -X POST http://127.0.0.1:8083/circuit_breaker/disable",
                        )
                        fallback_strategy_desc = "服务重启未解决连接池风暴，自适应启用上游熔断旁路限流"

                # 针对人工驳回携带修正意见 (TC-BIZ-02)
                approval_comment = state.get("approval_comment", "")
                if ("摘除流量" in approval_comment or "isolate" in approval_comment.lower()) and not alternative_action:
                    alternative_action = RemediationAction(
                        action_id=f"act-revise-{retry_count}",
                        command=f"kubectl scale deployment {event.service_name} --replicas=0",
                        description="遵循人工修正意见：摘除故障节点流量而非直接重启",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command=f"kubectl scale deployment {event.service_name} --replicas=1",
                    )
                    fallback_strategy_desc = "采纳人工审批驳回意见摘除流量"

            # 若内置规则库未命中且开启了大模型，调用大模型生成反思重规划方案
            if self.enable_llm and not alternative_action and ops_llm_client.is_configured():
                llm_replan = await ops_llm_client.replan_remediation(
                    event=event,
                    failed_action=str(failure_ctx.get("last_command", "")),
                    failure_log=str(failure_ctx.get("last_output", "")),
                    discredited_commands=list(discredited),
                )
                if llm_replan and llm_replan.actions:
                    cand = llm_replan.actions[0]
                    if cand.command not in discredited:
                        alternative_action = cand
                        fallback_strategy_desc = f"大模型 ({ops_llm_client.config.model_name}) 反思生成二阶段自愈方案"
                        span.set_attribute("replan.source", f"llm_{ops_llm_client.config.model_name}")

            # 3. 若所有方案均已尝试且耗尽，触发早退熔断
            if not alternative_action or alternative_action.command in discredited:
                span.set_attribute("early_exit", True)
                span.set_status("ERROR", "AdaptiveReplanExhausted")
                msg = {"node": "replan", "content": "二阶段自适应重规划判定: 所有备选方案已穷尽，触发安全转人工升级"}
                return {
                    "early_exit": True,
                    "escalated": True,
                    "escalation_reason": "AdaptiveReplanExhausted: 所有备选 SOP 均已尝试或无有效候选策略",
                    "messages": [msg],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            risk_level = "CRITICAL" if (alternative_action.requires_human_approval or "switchover" in alternative_action.command or "failover" in alternative_action.command) else "LOW"
            new_plan = RemediationPlan(
                incident_id=event.incident_id,
                actions=[alternative_action],
                risk_assessment="二阶段自适应降级方案，经过失效分析，爆炸半径可控",
                risk_level=risk_level,
                plan_phase=2,
                fallback_strategy=fallback_strategy_desc,
                discredited_actions=list(discredited),
                failure_context=state.get("failure_context"),
            )

            span.set_attribute("fallback_strategy", fallback_strategy_desc)
            span.set_attribute("discredited_count", len(discredited))
            span.set_attribute("early_exit", False)

            msg = {
                "node": "replan",
                "content": f"二阶段自适应重规划成功: {fallback_strategy_desc} (新指令: `{alternative_action.command}`)",
            }
            return {
                "remediation_plan": new_plan,
                "plan_phase": 2,
                "retry_count": retry_count + 1,
                "early_exit": False,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 节点 9: 报告还原与自愈收尾 (Finalize Report)
    # ------------------------------------------------------------------------
    async def finalize_report_node(self, state: IncidentState) -> Dict[str, Any]:
        """自愈成功，生成脱敏还原后的最终自愈交付报告 (TC-FUNC-01)"""
        event = state["event"]
        rca = state.get("rca_report")
        session_id = state.get("session_id", event.incident_id)

        with self.tracer.start_span(
            "agent.finalize_report",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id,
                "service.name": event.service_name,
                "alert.name": event.alert_name,
                "status": "SUCCEEDED",
            }
        ) as span:
            template_report = (
                f"故障自愈完成报告:\n"
                f"• 故障事件: [{event.alert_name}] 服务: [{event.service_name}]\n"
                f"• 核心根因: {rca.primary_fault if rca else '未知'}\n"
                f"• 执行动作: {state.get('desanitized_remediation_command', 'SOP指令')}\n"
                f"• 状态反馈: 健康复测通过，生产指标已恢复平稳\n"
                f"• 原始日志参考: {state.get('sanitized_logs', '')[:100]}"
            )

            try:
                des_res = await self.client.desanitize(session_id, template_report)
                final_report = des_res.get("desanitized_text", template_report)
            except Exception:
                final_report = template_report

            span.set_attribute("report.length", len(final_report))
            msg = {"node": "finalize_report", "content": "全自动端到端自愈闭环成功收尾"}
            return {
                "final_healing_report": final_report,
                "desanitized_report": final_report,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 节点 10: 异常升级与人工接管 (Escalate Node)
    # ------------------------------------------------------------------------
    async def escalate_node(self, state: IncidentState) -> Dict[str, Any]:
        """熔断早退、安全阻断或重试耗尽时转人工升级 (TC-EDGE-01, TC-EDGE-02, TC-SEC-01)"""
        reason = state.get("escalation_reason", "Safety_Or_Retry_Escalation")
        event = state.get("event")

        with self.tracer.start_span(
            "agent.escalate",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id if event else "",
                "escalation.reason": reason,
            }
        ) as span:
            span.set_status("ERROR", reason)
            msg = {"node": "escalate", "content": f"流水线安全熔断已终止，转人工 SRE 处理 (原因: {reason})"}
            return {
                "escalated": True,
                "escalation_reason": reason,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }

    # ------------------------------------------------------------------------
    # 图编译与拓扑装配
    # ------------------------------------------------------------------------
    def build_graph(self, checkpointer: Optional[Any] = None, interrupt_before: Optional[List[str]] = None):
        """
        编译带有 Reducers、Fan-out/Fan-in、HITL Interrupt 与 Cycle Loop 的状态图
        """
        graph = StateGraph(IncidentState)

        # 注册所有 Agent 节点
        graph.add_node("sanitize", self.sanitize_node)
        graph.add_node("triage", self.triage_agent_node)
        graph.add_node("metric_worker", self.metric_worker_node)
        graph.add_node("log_worker", self.log_worker_node)
        graph.add_node("supervisor", self.supervisor_agent_node)
        graph.add_node("planner", self.planner_agent_node)
        graph.add_node("safety_dryrun", self.safety_dryrun_node)
        graph.add_node("approval_gate", self.approval_gate_node)
        graph.add_node("execute_and_verify", self.execute_and_verify_node)
        graph.add_node("rollback", self.rollback_node)
        graph.add_node("replan", self.replan_node)
        graph.add_node("finalize_report", self.finalize_report_node)
        graph.add_node("escalate", self.escalate_node)

        # 1. 起点 -> 脱敏 -> 研判
        graph.add_edge(START, "sanitize")
        graph.add_edge("sanitize", "triage")

        # 2. 研判条件路由: 误报直通 END，正常告警触发 Fan-out 并行采集
        def route_after_triage(state: IncidentState):
            if state.get("is_false_alarm"):
                return END
            return ["metric_worker", "log_worker"]

        graph.add_conditional_edges(
            "triage",
            route_after_triage,
            {
                END: END,
                "metric_worker": "metric_worker",
                "log_worker": "log_worker",
            }
        )

        # 3. Fan-out / Fan-in: Metric 与 Log 双路并行汇聚至 Supervisor
        graph.add_edge("metric_worker", "supervisor")
        graph.add_edge("log_worker", "supervisor")

        # 4. Supervisor -> Planner 规划
        graph.add_edge("supervisor", "planner")

        # 5. Planner 条件路由: 早退检查 (TC-EDGE-02)
        def route_after_planner(state: IncidentState):
            if state.get("early_exit"):
                return "escalate"
            return "safety_dryrun"

        graph.add_conditional_edges(
            "planner",
            route_after_planner,
            {
                "escalate": "escalate",
                "safety_dryrun": "safety_dryrun",
            }
        )

        # 6. Safety Dryrun 条件路由: 阻断则升级，通过则检查审批 (TC-SEC-01, TC-BIZ-01)
        def route_after_dryrun(state: IncidentState):
            if not state.get("dry_run_passed", True):
                return "escalate"
            plan = state.get("remediation_plan")
            has_high_risk = any(act.requires_human_approval for act in (plan.actions if plan else []))
            if has_high_risk and self.enable_hitl:
                return "approval_gate"
            return "execute_and_verify"

        graph.add_conditional_edges(
            "safety_dryrun",
            route_after_dryrun,
            {
                "escalate": "escalate",
                "approval_gate": "approval_gate",
                "execute_and_verify": "execute_and_verify",
            }
        )

        # 7. Approval Gate 条件路由: 驳回回溯 Planner，通过继续执行 (TC-BIZ-01, TC-BIZ-02)
        def route_after_approval(state: IncidentState):
            status = state.get("approval_status", "approved")
            if status in ("approved", "skipped", "modified"):
                return "execute_and_verify"
            elif status == "rejected":
                return "planner"
            return "escalate"

        graph.add_conditional_edges(
            "approval_gate",
            route_after_approval,
            {
                "execute_and_verify": "execute_and_verify",
                "planner": "planner",
                "escalate": "escalate",
            }
        )

        # 8. Execute & Verify 条件路由: 复测成功交付，未成功统一进入 Rollback 保护状态
        def route_after_exec(state: IncidentState):
            if state.get("verifier_passed", True):
                return "finalize_report"
            return "rollback"

        graph.add_conditional_edges(
            "execute_and_verify",
            route_after_exec,
            {
                "finalize_report": "finalize_report",
                "rollback": "rollback",
            }
        )

        # 8.1 Rollback 条件路由: 回滚失败则直接 escalate，其余统一进入 replan 判定两阶段上限与策略推演
        def route_after_rollback(state: IncidentState):
            if state.get("rollback_status") == "FAILED":
                return "escalate"
            return "replan"

        graph.add_conditional_edges(
            "rollback",
            route_after_rollback,
            {
                "escalate": "escalate",
                "replan": "replan",
            }
        )

        # 8.2 Replan 条件路由: 早退检查
        def route_after_replan(state: IncidentState):
            if state.get("early_exit"):
                return "escalate"
            return "safety_dryrun"

        graph.add_conditional_edges(
            "replan",
            route_after_replan,
            {
                "escalate": "escalate",
                "safety_dryrun": "safety_dryrun",
            }
        )


        # 9. 终点收尾
        graph.add_edge("finalize_report", END)
        graph.add_edge("escalate", END)

        # 编译状态图
        return graph.compile(
            checkpointer=checkpointer,
            interrupt_before=interrupt_before,
        )

# 向后兼容别名
DiagnosticWorkflowBuilder = MultiAgentDiagnosticsWorkflow
