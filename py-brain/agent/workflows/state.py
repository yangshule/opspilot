import operator
from typing import TypedDict, List, Optional, Dict, Any, Annotated

from agent.models import (
    TelemetryEvent,
    IncidentSeverity,
    Evidence,
    RootCauseReport,
    RemediationPlan,
    PreflightSnapshot,
)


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
