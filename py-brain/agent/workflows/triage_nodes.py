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


class TriageNodesMixin:
    """数据脱敏、初筛、并发采集与监督仲裁节点集合。"""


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
