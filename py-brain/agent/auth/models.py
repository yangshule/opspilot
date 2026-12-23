"""
OpsPilot 用户鉴权与 RBAC 权限控制数据模型 (Auth & RBAC Models)
Module 16 - 满足企业级多租户与多角色安全访问控制
"""

import time
from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class UserRole(str, Enum):
    """四级企业角色模型"""
    ADMIN = "ROLE_ADMIN"                  # 系统管理员：全量配置、破窗权限、用户管理
    SENIOR_SRE = "ROLE_SENIOR_SRE"        # 资深 SRE 架构师：生产变更、多级审批、混沌演练
    JUNIOR_SRE = "ROLE_JUNIOR_SRE"        # 初级 SRE 运维：日常巡检、只读探测、发起工单
    AUDITOR = "ROLE_AUDITOR"              # 安全审计员：全景审计查看、高危违规分析、合规导出


class Permission(str, Enum):
    """细粒度权限代码"""
    # 终端与命令执行权限
    TERMINAL_READ = "ops:terminal:read"            # 执行 Level 1/2 只读与探测命令
    TERMINAL_EXECUTE = "ops:terminal:execute"      # 访问受控交互终端
    TERMINAL_MUTATE = "ops:terminal:mutate"        # 执行 Level 3 状态变更命令 (重启/重载)
    
    # 审批流权限
    APPROVAL_VIEW = "ops:approval:view"            # 查看审批工单
    APPROVAL_SUBMIT = "ops:approval:submit"        # 提交自愈/变更工单
    APPROVAL_SIGN = "ops:approval:sign"            # 一级/二级终审核准与驳回
    APPROVAL_TWO_PERSON = "ops:approval:two_person"# 参与双人强制复核 (Sign-off)
    
    # 混沌工程与自愈
    CHAOS_VIEW = "ops:chaos:view"                  # 查看混沌演练状态
    CHAOS_INJECT = "ops:chaos:inject"              # 注入真实微服务故障
    
    # 审计与安全画像
    AUDIT_VIEW = "ops:audit:view"                  # 查看操作审计与违规流
    AUDIT_EXPORT = "ops:audit:export"              # 导出 SOC 安全合规报表
    
    # 系统与用户管理
    USER_MANAGE = "ops:user:manage"                # 用户账号增删改查
    SYSTEM_CONFIG = "ops:system:config"            # 全局配置与策略调优
    BREAK_GLASS = "ops:system:break_glass"         # P0 极端灾难紧急破窗通道


# 角色到权限集合的标准映射矩阵
ROLE_PERMISSIONS_MAP: Dict[UserRole, List[str]] = {
    UserRole.ADMIN: [p.value for p in Permission],
    UserRole.SENIOR_SRE: [
        Permission.TERMINAL_READ.value,
        Permission.TERMINAL_EXECUTE.value,
        Permission.TERMINAL_MUTATE.value,
        Permission.APPROVAL_VIEW.value,
        Permission.APPROVAL_SUBMIT.value,
        Permission.APPROVAL_SIGN.value,
        Permission.APPROVAL_TWO_PERSON.value,
        Permission.CHAOS_VIEW.value,
        Permission.CHAOS_INJECT.value,
        Permission.AUDIT_VIEW.value,
        Permission.AUDIT_EXPORT.value,
    ],
    UserRole.JUNIOR_SRE: [
        Permission.TERMINAL_READ.value,
        Permission.TERMINAL_EXECUTE.value,
        Permission.APPROVAL_VIEW.value,
        Permission.APPROVAL_SUBMIT.value,
        Permission.CHAOS_VIEW.value,
        Permission.AUDIT_VIEW.value,
    ],
    UserRole.AUDITOR: [
        Permission.APPROVAL_VIEW.value,
        Permission.CHAOS_VIEW.value,
        Permission.AUDIT_VIEW.value,
        Permission.AUDIT_EXPORT.value,
    ],
}


class UserProfile(BaseModel):
    """用户完整安全画像"""
    user_id: str = Field(description="用户唯一 ID")
    username: str = Field(description="用户名/登录账号")
    display_name: str = Field(description="用户显示名称")
    email: str = Field(description="企业工作邮箱")
    role: UserRole = Field(description="RBAC 角色")
    permissions: List[str] = Field(default_factory=list, description="具备的细粒度权限列表")
    is_active: bool = Field(default=True, description="账号是否启用")
    credit_score: float = Field(default=100.0, ge=0.0, le=100.0, description="安全信用分")
    created_at: float = Field(default_factory=time.time)
    last_login_at: Optional[float] = Field(default=None)
    last_login_ip: Optional[str] = Field(default=None)


class TokenPayload(BaseModel):
    """JWT 令牌标准负载数据 (RFC 7519)"""
    sub: str = Field(description="用户 ID")
    username: str = Field(description="用户名")
    role: str = Field(description="用户角色")
    permissions: List[str] = Field(default_factory=list)
    token_type: str = Field(description="令牌类型: access 或 refresh")
    jti: str = Field(description="令牌唯一流水号 (用于防重放与主动吊销)")
    iat: int = Field(description="签发时间戳")
    exp: int = Field(description="过期时间戳")


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 900       # Access Token 默认 15 分钟 (900秒)
    refresh_expires_in: int = 604800 # Refresh Token 默认 7 天
    user: UserProfile


class RefreshTokenRequest(BaseModel):
    refresh_token: str
