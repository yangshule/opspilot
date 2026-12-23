import time
from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class IncidentSeverity(str, Enum):
    P0 = "P0"  # 核心服务瘫痪
    P1 = "P1"  # 核心功能降级/大量报错
    P2 = "P2"  # 次要服务异常
    P3 = "P3"  # 告警抖动或轻微指标毛刺

class TelemetryEvent(BaseModel):
    """原始告警与遥测事件模型"""
    incident_id: str = Field(description="故障唯一标识流水号")
    service_name: str = Field(description="触发告警的服务名称")
    alert_name: str = Field(description="告警规则名称")
    severity: IncidentSeverity = Field(default=IncidentSeverity.P2)
    timestamp: str = Field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ"), description="告警触发时间戳")
    raw_logs: Optional[str] = Field(default="", description="随告警附带的原始日志片段")
    metrics: Dict[str, float] = Field(default_factory=dict, description="采集到的关联指标数值")

class Evidence(BaseModel):
    """支持根因分析的客观证据项（强制证据链绑定）"""
    source_type: str = Field(description="证据类型: metric / log / status_code / container_state")
    query_or_target: str = Field(description="查询语句或目标文件, 如 PromQL 或日志路径")
    observed_value: str = Field(description="观测到的客观值或日志原文行")
    indicates_fault: bool = Field(default=True, description="该证据是否指向存在异常")

class RootCauseReport(BaseModel):
    """根因分析诊断结论"""
    incident_id: str
    primary_fault: str = Field(description="推断的核心根因总结")
    root_cause_component: str = Field(description="故障发生的根本组件或配置")
    confidence: float = Field(ge=0.0, le=1.0, description="置信度评分 (0.0-1.0)")
    evidence_chain: List[Evidence] = Field(min_length=1, description="支撑该诊断的证据链列表（严禁为空）")
    explanation: str = Field(description="诊断推导链条说明")

class PreflightSnapshot(BaseModel):
    """一阶段变更前基线快照模型 (TC-FUNC-01)"""
    resource_id: str = Field(description="目标资源唯一标识")
    revision: int = Field(default=1, description="K8s 资源配置版本 Revision")
    replicas: int = Field(default=1, description="当前运行副本数基线")
    env_baseline: Dict[str, str] = Field(default_factory=dict, description="环境变量基线快照")
    rollback_primitive: str = Field(default="", description="预先生成的逆向回滚原语")
    created_at: float = Field(default_factory=time.time, description="快照创建时间戳")

class RemediationAction(BaseModel):
    """运维处置与修复操作"""
    action_id: str = Field(default_factory=lambda: f"act-{int(time.time()*1000)}")
    command: str = Field(description="待在受控环境中执行的 Shell 命令")
    description: str = Field(default="自愈处置操作", description="本动作的目的说明")
    action_name: Optional[str] = Field(default="RemediationAction", description="自愈动作名称")
    action_type: Optional[str] = Field(default="remediation", description="动作分类")
    target_service: Optional[str] = Field(default=None, description="目标受影响服务")
    risk_level: str = Field(default="LOW", description="风险等级评定")
    is_dry_run: bool = Field(default=False, description="是否以预演模式运行")
    requires_human_approval: bool = Field(default=False, description="是否属于高危操作需人工审批")
    requires_approval: Optional[bool] = Field(default=None, description="审批兼容别名")
    rollback_command: Optional[str] = Field(default=None, description="操作失败时的幂等回滚命令")
    rollback_description: Optional[str] = Field(default=None, description="回滚命令的作用与影响说明")
    step_number: int = Field(default=1, description="Saga 多步事务中的步骤号")

    def model_post_init(self, __context: Any) -> None:
        if self.requires_approval is not None:
            self.requires_human_approval = bool(self.requires_approval)
        if self.action_name and self.description == "自愈处置操作":
            self.description = self.action_name

class RemediationPlan(BaseModel):
    """处置方案全集"""
    incident_id: str
    plan_id: Optional[str] = Field(default=None, description="方案唯一标识")
    actions: List[RemediationAction] = Field(default_factory=list)
    primary_command: Optional[str] = Field(default=None, description="首选主执行命令")
    rollback_command: Optional[str] = Field(default=None, description="整体逆向回滚命令")
    risk_assessment: str = Field(default="遵循标准 SOP 流程，具备回滚方案", description="操作风险评估")
    risk_level: str = Field(default="LOW", description="方案风险等级: LOW / MEDIUM / CRITICAL")
    plan_phase: int = Field(default=1, description="规划阶段: 1 为首选 SOP，2 为自适应重规划")
    explanation: Optional[str] = Field(default=None, description="规划推导原因或大模型解释")
    requires_approval: Optional[bool] = Field(default=None, description="是否需人工审批")
    fallback_strategy: Optional[str] = Field(default=None, description="二阶段自适应降级策略说明")
    discredited_actions: List[str] = Field(default_factory=list, description="前序失败被废弃的动作指令列表")
    failure_context: Optional[Dict[str, Any]] = Field(default=None, description="前序执行失败上下文与复测指标")

