import os
from typing import Optional, List, Dict, Any
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver

from agent.client import OpsDaemonClient
from agent.tools.prometheus import PrometheusTool
from agent.tools.log_analyzer import LogAnalyzerTool
from rag.runbook_retriever import RunbookRetriever
from agent.observability.tracer import agent_tracer, AgentTracer
from agent.workflows.state import IncidentState
from agent.workflows.triage_nodes import TriageNodesMixin
from agent.workflows.planning_nodes import PlanningNodesMixin
from agent.workflows.execution_nodes import ExecutionNodesMixin
from agent.workflows.replan_nodes import ReplanNodesMixin


class MultiAgentDiagnosticsWorkflow(
    TriageNodesMixin,
    PlanningNodesMixin,
    ExecutionNodesMixin,
    ReplanNodesMixin,
):
    """
    OpsPilot 多智能体协同故障诊断与自愈状态图编排器。
    节点按职责拆分为 Triage / Planning / Execution / Replan 四个 Mixin 模块，
    本类负责依赖装配、消息裁剪与 LangGraph 状态图编译。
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
