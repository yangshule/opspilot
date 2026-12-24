"""
OpsPilot Python -> Go 跨语言安全底座通信客户端。
契约真相源：proto/ops_service.proto (OpsSecurityService)，当前通过 :50051 HTTP JSON 映射：
  - POST /api/v1/execute    (CommandRequest -> CommandResponse)
  - POST /api/v1/sanitize   (SanitizeRequest -> SanitizeResponse)
  - POST /api/v1/desanitize (DesanitizeRequest -> DesanitizeResponse)
  - GET  /healthz           (HealthResponse)
"""

import logging
import os
from typing import Optional, List, Dict, Any
import httpx
from pydantic import BaseModel, Field, field_validator

# 配置客户端日志记录器
logger = logging.getLogger("ops_client")


# ============================================================================
# 1. 数据模型定义 (Pydantic Response Model)
# ============================================================================

class CommandExecutionResult(BaseModel):
    """
    命令执行结果数据模型 (基于 Pydantic V2)
    对应 Go 守护进程返回的 CommandResp JSON 结构体：
    包含标准输出、标准错误、进程退出码以及 Go AST 语法树安全审计结果。
    """
    execution_id: str = ""           # 全链路执行流水号（用于追踪与复盘）
    exit_code: int = 0               # 进程退出码 (0 表示成功, 126 表示被安全策略静态阻断)
    stdout: str = ""                 # 进程标准输出 (Standard Output)
    stderr: str = ""                 # 进程标准错误 (Standard Error)
    duration_ms: int = 0             # 命令执行耗时（毫秒）
    blocked_by_audit: bool = False   # 核心标志位：是否被 Go 层的 Shell AST 防火墙静态拦截
    audit_reason: str = ""           # 拦截理由（例如 "禁止删除系统关键路径" 或 "命中国防级高危黑名单"）
    command_level: str = ""          # 命令安全等级: "ReadOnly", "Mutating", "Dangerous", "Disallowed"
    
    # Field(default_factory=list): 默认值工厂函数
    # 作用：在 Python 中切忌使用 mutable 默认值 (如 detected_commands: List[str] = [])，
    # 使用 default_factory=list 能保证每次实例化都创建独立的新列表对象。
    detected_commands: List[str] = Field(default_factory=list)

    # @field_validator: Pydantic 字段预处理器
    # mode="before": 在 Pydantic 进行类型转换与校验前执行
    # 背景：Go 语言中如果切片为空且未显式初始化，序列化成 JSON 会变成 null。
    # 如果 Python 端收到 None，该校验器会将其安全修正为空列表 []，防止抛出类型不匹配异常。
    @field_validator("detected_commands", mode="before")
    def ensure_list(cls, v):
        if v is None:
            return []
        return v


# ============================================================================
# 2. 跨语言通信客户端 (Python -> Go Bridge)
# ============================================================================

class OpsDaemonClient:
    """
    与 Go 模块 ops-daemon 安全底座通信的异步 HTTP 客户端
    
    架构定位：
    Python 端（LangGraph 多智能体）拥有大模型的推理与决策能力，
    但根据安全红线，Python 端绝不能直接在宿主机调用 os.system 或 subprocess。
    所有命令执行、数据脱敏与反向还原，必须通过本客户端发送给 Go 守护进程处理。
    """

    def __init__(self, base_url: Optional[str] = None, timeout: float = 30.0):
        """
        初始化客户端配置
        :param base_url: Go 守护进程监听的服务地址（默认读取 OPS_DAEMON_URL，兜底 http://127.0.0.1:50051）
        :param timeout: 网络请求默认超时时间（秒）
        """
        resolved_url = base_url or os.getenv("OPS_DAEMON_URL") or "http://127.0.0.1:50051"
        # rstrip("/"): 去除末尾多余的斜杠，防止拼接 URL 时出现类似 "http://127.0.0.1:50051//api" 的路径错误
        self.base_url = resolved_url.rstrip("/")
        self.timeout = timeout

    async def is_healthy(self) -> bool:
        """
        探针检查：探测 Go 守护进程是否处于健康存活状态
        供 LangGraph 启动前进行前置依赖检查 (Preflight Check)
        """
        try:
            # trust_env=False: 非常关键的配置！
            # 作用：强制忽略系统中的 HTTP_PROXY / HTTPS_PROXY 代理环境变量。
            # 防止在开启 VPN 或系统代理时，发往 127.0.0.1 本地回环地址的请求被错误代理而导致连接超时。
            async with httpx.AsyncClient(timeout=1.0, trust_env=False) as client:
                resp = await client.get(f"{self.base_url}/healthz")
                return resp.status_code == 200
        except Exception as e:
            logger.warning(f"Ops-Daemon healthcheck failed: {e}")
            return False

    def is_healthy_sync(self) -> bool:
        """同步探针检查：供 Web 服务与后台线程快速探测 Go 守护进程状态"""
        try:
            resp = httpx.get(f"{self.base_url}/healthz", timeout=1.0, trust_env=False)
            return resp.status_code == 200
        except Exception as e:
            logger.debug(f"Ops-Daemon sync healthcheck failed: {e}")
            return False

    async def execute_command(
        self,
        command: str,
        execution_id: str = "exec-auto",
        is_dry_run: bool = False,
        timeout_seconds: int = 30,
        work_dir: str = "",
    ) -> CommandExecutionResult:
        """
        发送 Shell 命令至 Go 模块进行 AST 静态安全审计与受限沙箱执行
        
        :param command: 待审计/执行的原始 Shell 命令行（例如 "ps aux" 或 "rm -rf /"）
        :param execution_id: 全链路追踪流水号
        :param is_dry_run: 是否仅做预演校验（为 True 时仅验证语法与权限等级，绝不真正执行）
        :param timeout_seconds: 执行超时时间（秒），防止命令陷入无尽等待
        :param work_dir: 工作目录路径
        :return: CommandExecutionResult 包含执行结果与审计研判
        """
        payload = {
            "execution_id": execution_id,
            "command": command,
            "timeout_seconds": timeout_seconds,
            "is_dry_run": is_dry_run,
            "work_dir": work_dir,
        }

        # 设置比命令超时时间稍长（+5.0s）的 HTTP 请求超时，确保能够完整接收到子进程因超时产生的报错响应
        async with httpx.AsyncClient(timeout=self.timeout + 5.0, trust_env=False) as client:
            resp = await client.post(f"{self.base_url}/api/v1/execute", json=payload)
            # resp.raise_for_status(): 如果 HTTP 响应码为 4xx 或 5xx，直接抛出异常
            resp.raise_for_status()
            data = resp.json()
            # **data: 字典解包语法，将 JSON 反序列化字典直接传入 Pydantic 模型实例化
            return CommandExecutionResult(**data)

    async def sanitize(self, session_id: str, raw_text: str) -> Dict[str, Any]:
        """
        将原始日志或遥测文本发送给 Go 端进行可逆数据脱敏
        在把日志送入外部大模型 (LLM) 前必须调用本方法，将真实内网 IP 与密码替换为安全占位符
        
        :param session_id: 会话 ID（保证同一会话内代号指代一致）
        :param raw_text: 包含敏感信息的原始日志/配置文本
        :return: 包含 sanitized_text (脱敏文本) 和 masked_count (替换数量) 的字典
        """
        payload = {
            "session_id": session_id,
            "raw_text": raw_text,
        }
        async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
            resp = await client.post(f"{self.base_url}/api/v1/sanitize", json=payload)
            resp.raise_for_status()
            return resp.json()

    async def desanitize(self, session_id: str, text: str) -> str:
        """
        在本地受控环境中逆向还原脱敏占位符
        当大模型返回自愈处置方案后调用，将文本中的占位符（如 __IP_1__）还原成真实的内网 IP
        
        :param session_id: 会话 ID（定位对应的 SessionVault 金库）
        :param text: 包含占位符的大模型输出文本
        :return: 已经还原真实敏感资产的最终文本
        """
        payload = {
            "session_id": session_id,
            "text": text,
        }
        async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
            resp = await client.post(f"{self.base_url}/api/v1/desanitize", json=payload)
            resp.raise_for_status()
            # 如果接口没有返回 restored_text，则兜底返回原字符串 text
            return resp.json().get("restored_text", text)
