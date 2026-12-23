"""
OpsPilot Web 交互式受控终端数据模型 (Web Terminal Models)
Module 17 - 针对 AST 分级、终端会话与沙箱受控执行
"""

import time
from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class CommandRiskLevel(str, Enum):
    """Shell AST 语法审查命令风险分级"""
    LEVEL_1_READONLY = "LEVEL_1_READONLY"        # 只读命令 (ps, top, df, ls, cat, grep)
    LEVEL_2_PROBE = "LEVEL_2_PROBE"              # 受控探测 (curl, netstat, ping, docker ps)
    LEVEL_3_MUTATION = "LEVEL_3_MUTATION"        # 状态变更 (docker restart, systemctl reload)
    LEVEL_4_DESTRUCTIVE = "LEVEL_4_DESTRUCTIVE"  # 破坏性高危命令 (rm -rf /, kill -9 1, mkfs)


class TerminalExecRequest(BaseModel):
    command: str = Field(description="输入的 Shell 命令行内容")
    session_id: Optional[str] = Field(default=None, description="终端会话标识")
    target_host: Optional[str] = Field(default="sandbox-default-pod", description="目标容器或节点")


class TerminalExecResponse(BaseModel):
    session_id: str
    command: str
    exit_code: int
    stdout: str
    stderr: str = ""
    duration_ms: int = 0
    ast_level: CommandRiskLevel
    blocked_by_guardrail: bool = False
    block_reason: Optional[str] = None
    violation_code: Optional[str] = None
    ticket_id: Optional[str] = None
    operator: str
    operator_role: str
    credit_score: float = 100.0
    timestamp: float = Field(default_factory=time.time)


class TerminalHistoryItem(BaseModel):
    command: str
    exit_code: int
    duration_ms: int
    ast_level: CommandRiskLevel
    timestamp: float = Field(default_factory=time.time)
    blocked: bool = False
