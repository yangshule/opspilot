"""
人机协同审批数据模型 (Human-in-the-Loop Approval Models)
满足 17 项全景测试规范：
- 4 维证据链上下文 (告警源/日志归因/Runbook RAG/变更动作)
- CAS 乐观并发控制版本号 (version)
- 动作意图防篡改指纹 (action_hash)
- 链式中断时间轴 (timeline) 与脱敏敏感字段控制
"""

from enum import Enum
from typing import List, Dict, Any, Optional
import time
import hashlib
from pydantic import BaseModel, Field


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTING = "executing"
    COMPLETED = "completed"
    REJECTED = "rejected"
    MODIFIED = "modified"
    RESUMING = "resuming"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"
    # Module 19: 多级分层与双人复核状态
    PENDING_REVIEW_1 = "pending_review_1"
    PENDING_REVIEW_2 = "pending_review_2"
    BREAK_GLASS_APPROVED = "break_glass_approved"


class ApprovalAction(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"
    MODIFY = "modify"


class UserRole(str, Enum):
    VIEWER = "viewer"
    APPROVER = "approver"


def calculate_action_hash(target_host: str, command: str) -> str:
    """计算意图防篡改 SHA-256 摘要哈希 (TC-SEC-02)"""
    payload = f"{target_host.strip()}::{command.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class MatchedRunbookInfo(BaseModel):
    """命中的 SOP 依据预案 (TC-FUNC-02)"""
    runbook_id: str = Field(default="RB-UNKNOWN", description="SOP 编号")
    title: str = Field(default="", description="预案标题")
    chapter_snapshot: str = Field(default="", description="预案标准章节快照")
    similarity_score: float = Field(default=0.92, description="RAG 语义检索匹配度得分")


class DiagnosticAttribution(BaseModel):
    """诊断归因核心堆栈与组件 (TC-FUNC-02)"""
    component: str = Field(default="", description="责任组件")
    error_stack: str = Field(default="", description="Log Analyzer 提取的核心异常堆栈")
    root_cause: str = Field(default="", description="根因研判结论")


class ApprovalDecision(BaseModel):
    """SRE 审批决策明细"""
    action: ApprovalAction
    comment: str = Field(default="", description="审批附言或驳回原因")
    modified_command: Optional[str] = Field(default=None, description="修正后的拟执行指令")
    operator: str = Field(default="SRE-OnCall", description="审批人标识")
    operator_role: UserRole = Field(default=UserRole.APPROVER, description="审批人角色 (TC-SEC-04)")
    operator_ip: str = Field(default="127.0.0.1", description="审批人来源 IP")
    decided_at: float = Field(default_factory=time.time, description="决策时间戳")
    action_hash: Optional[str] = Field(default=None, description="提交的意图校验哈希 (TC-SEC-02)")


class ApprovalTicket(BaseModel):
    """人机协同审批工单 (Approval Ticket)"""
    ticket_id: str = Field(..., description="工单唯一流水号")
    incident_id: str = Field(..., description="绑定的故障事件ID")
    interrupt_id: str = Field(default="", description="LangGraph 单次挂起唯一标识 (TC-EDGE-01, TC-BIZ-04)")
    thread_id: str = Field(default="", description="绑定的 LangGraph 执行线程ID")
    service_name: str = Field(..., description="受影响的服务名称")
    alert_name: str = Field(..., description="告警事件名称")
    severity: str = Field(default="P1", description="事件紧急等级 P1/P2/P3")
    created_at: float = Field(default_factory=time.time, description="工单创建时间戳")
    ttl_seconds: float = Field(default=300.0, description="工单存活有效期(秒)")

    # 并发乐观锁版本控制 (TC-BIZ-02)
    version: int = Field(default=1, description="CAS 乐观锁版本号")

    # 1. 四维证据链上下文 (Evidence Dossier - TC-FUNC-02)
    # 维度一: 告警源 (原始指标与触发时间)
    evidence_metrics: List[Dict[str, Any]] = Field(default_factory=list, description="指标越界证据")
    alert_trigger_time: str = Field(default="", description="告警触发时间戳")
    # 维度二: 诊断归因 (堆栈与组件)
    attribution: DiagnosticAttribution = Field(default_factory=DiagnosticAttribution, description="诊断归因")
    evidence_logs: List[str] = Field(default_factory=list, description="脱敏后的关键日志摘要")
    root_cause_summary: str = Field(default="", description="Supervisor RCA 根因诊断摘要")
    # 维度三: 依据预案 (Runbook RAG 快照与得分)
    matched_runbook: Optional[MatchedRunbookInfo] = Field(default=None, description="命中预案")
    # 维度四: 待执行动作与安全审查 (主机、指令、影响范围)
    target_host: str = Field(default="10.0.1.88", description="目标主机 (脱敏展示或真实还原)")
    target_host_real: str = Field(default="10.0.1.88", description="目标主机真实内网 IP (TC-BIZ-03)")
    proposed_command: str = Field(..., description="AI Agent 拟执行的 Shell 自愈指令")
    action_description: str = Field(default="", description="处置动作描述")
    risk_level: str = Field(default="Level 3 (状态变更)", description="Go AST 风险评级")
    rollback_command: Optional[str] = Field(default=None, description="标准应急回滚指令")
    risk_assessment: str = Field(default="", description="爆炸半径与风险评估结论")

    # 意图防篡改 SHA-256 摘要哈希 (TC-SEC-02)
    action_hash: str = Field(default="", description="意图 SHA-256 哈希")

    # 敏感机密脱敏字段 (TC-BIZ-03)
    masked_secrets: Dict[str, str] = Field(default_factory=dict, description="敏感机密真实值字典 (需鉴权查看)")

    # 2. 审批状态、执行回显与 Diff 记录 (TC-FUNC-03, TC-FUNC-05)
    status: ApprovalStatus = Field(default=ApprovalStatus.PENDING, description="当前审批状态")
    decision: Optional[ApprovalDecision] = Field(default=None, description="审批裁决详情")
    diff_original_vs_modified: Optional[Dict[str, str]] = Field(default=None, description="原始与修正指令 Diff (TC-FUNC-05)")
    stdout: Optional[str] = Field(default=None, description="底层执行回显输出 (TC-FUNC-03)")
    completed_at: Optional[float] = Field(default=None, description="工单完结时间戳")

    # 3. 链式中断时间轴 (Timeline - TC-BIZ-04)
    timeline: List[Dict[str, Any]] = Field(default_factory=list, description="多阶段连续中断时间轴")

    # 4. 容错与重推支持 (TC-ERR-01)
    resuming_error: Optional[str] = Field(default=None, description="下发恢复异常信息")
    can_retry: bool = Field(default=False, description="是否支持一键重推")

    # 5. Module 19: 爆炸半径与双人复核签名链
    blast_radius: Optional[Dict[str, Any]] = Field(default=None, description="爆炸半径量化评估")
    signatures: List[Dict[str, Any]] = Field(default_factory=list, description="多阶段双人复核数字签名记录")
    break_glass_info: Optional[Dict[str, Any]] = Field(default=None, description="P0 紧急破窗协议触发元数据")

    # 6. 生产级来源溯源、环境隔离与出站回调投递记录
    source_type: str = Field(default="workflow", description="工单来源: alertmanager/itsm_change/copilot/service_governance/terminal_rbac/linux_inspector/workflow/demo")
    source_ref: str = Field(default="", description="来源链接或引证标识 (如 Prometheus generatorURL 或 ITSM 工单号)")
    external_id: str = Field(default="", description="外部幂等主键 (如 Alertmanager fingerprint 或 CR ID)")
    environment: str = Field(default="production", description="目标环境: production/staging/chaos_lab")
    callback_url: Optional[str] = Field(default=None, description="审批状态变更后的出站回调 Webhook 地址")
    notification_deliveries: List[Dict[str, Any]] = Field(default_factory=list, description="出站通知/回调投递审计记录")

    def model_post_init(self, __context: Any) -> None:
        if not self.action_hash:
            self.action_hash = calculate_action_hash(self.target_host, self.proposed_command)
        if not self.alert_trigger_time:
            self.alert_trigger_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created_at))

    @property
    def is_expired(self) -> bool:
        if self.status != ApprovalStatus.PENDING:
            return False
        return (time.time() - self.created_at) > self.ttl_seconds

    @property
    def remaining_ttl(self) -> float:
        if self.status != ApprovalStatus.PENDING:
            return 0.0
        rem = self.ttl_seconds - (time.time() - self.created_at)
        return max(0.0, round(rem, 1))

    def to_dict(self) -> Dict[str, Any]:
        data = self.model_dump()
        data["remaining_ttl"] = self.remaining_ttl
        data["is_expired"] = self.is_expired
        return data


class ApprovalStats(BaseModel):
    """审批看板宏观统计指标"""
    pending_count: int = 0
    approved_count: int = 0
    executing_count: int = 0
    completed_count: int = 0
    rejected_count: int = 0
    modified_count: int = 0
    resuming_count: int = 0
    timeout_count: int = 0
    total_count: int = 0
    avg_review_seconds: float = 0.0
