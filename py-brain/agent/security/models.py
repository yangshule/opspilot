"""
OpsPilot 安全合规分析与操作员画像数据模型 (Security Analytics Models)
Module 18 - 高危命令拦截、信用分衰减/恢复与违规态势
"""

import time
from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class ViolationSeverity(str, Enum):
    """违规严重等级"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class OperatorSecurityStatus(str, Enum):
    """操作员安全信用状态"""
    EXCELLENT = "EXCELLENT"          # >= 85 分: 信用优秀，正常受控操作
    RESTRICTED = "RESTRICTED"        # 60 ~ 84 分: 信用受限，写变更必须双人复核
    CIRCUIT_BROKEN = "CIRCUIT_BROKEN"# < 60 分: 高危熔断，锁定终端执行权限


class SecurityViolationEvent(BaseModel):
    """结构化安全违规事件"""
    violation_id: str = Field(description="违规事件流水号")
    operator: str = Field(description="触发操作员用户名")
    operator_role: str = Field(description="操作员当前角色")
    client_ip: str = Field(default="127.0.0.1", description="来源 IP 地址")
    timestamp: float = Field(default_factory=time.time)
    timestamp_str: str = Field(default="", description="格式化时间")
    raw_command: str = Field(description="被拦截的原始 Shell 命令")
    rule_desc: str = Field(description="触发的 AST 安全规则描述")
    violation_code: str = Field(description="规则标识码 (如 SEC-DESTRUCTIVE-ROOT-DELETE)")
    severity: ViolationSeverity = Field(default=ViolationSeverity.CRITICAL)
    deducted_score: float = Field(default=25.0, description="本次扣除信用分值")
    current_credit_score: float = Field(default=75.0, description="扣除后剩余信用分")
    blocked: bool = Field(default=True, description="是否已被物理阻断")
    context_ticket_id: Optional[str] = Field(default=None, description="关联的工单编号")

    def model_post_init(self, __context: Any) -> None:
        if not self.timestamp_str:
            self.timestamp_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))


class OperatorProfile(BaseModel):
    """操作员行为安全画像"""
    username: str
    role: str
    display_name: str
    credit_score: float
    security_status: OperatorSecurityStatus
    total_commands_executed: int = 0
    total_violations_blocked: int = 0
    last_violation_at: Optional[float] = None
    last_violation_rule: Optional[str] = None


class SecurityAnalyticsSummary(BaseModel):
    """安全合规全局大盘汇总统计"""
    today_blocks: int
    total_executions: int
    block_rate: float
    average_credit_score: float
    circuit_broken_users_count: int
    top_violators: List[Dict[str, Any]]
    violation_types_distribution: Dict[str, int]
    recent_violations: List[Dict[str, Any]]
    summary: Optional[Dict[str, Any]] = None
    violation_types: Optional[Dict[str, int]] = None
