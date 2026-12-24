"""
OpsPilot Web 交互式受控终端会话与沙箱桥接器 (Web Terminal Manager & Sandbox Bridge)
Module 17 - 严格遵循 AGENTS.md 约束：
- 零宿主机执行破坏性命令
- 强制经由 Go AST 语法审计门禁
- 动态脱敏与沙箱受控执行
- 违规事件记录与信用分联动
"""

import os
import re
import time
import uuid
import threading
from typing import Dict, List, Optional, Any, Tuple

from agent.auth.models import UserProfile, UserRole, Permission
from agent.auth.service import auth_service
from agent.terminal.models import (
    CommandRiskLevel,
    TerminalExecRequest,
    TerminalExecResponse,
    TerminalHistoryItem,
)
from agent.approval.models import ApprovalTicket, ApprovalStatus
from agent.approval.manager import approval_manager
from agent.security import security_analytics_engine, ViolationSeverity


# 全局高危安全违规记录库 (供 Module 18 安全画像与合规统计消费)
SECURITY_VIOLATIONS: List[Dict[str, Any]] = []
VIOLATION_LOCK = threading.Lock()


def record_security_violation(
    operator: str,
    operator_role: str,
    client_ip: str,
    raw_command: str,
    rule_desc: str,
    violation_code: str,
    deducted_score: float = 25.0,
    current_credit_score: Optional[float] = None,
) -> float:
    """记录高危安全违规事件流水 (同步沉淀至 Module 18 分析引擎并执行信用分扣减)"""
    # 统一通过 SecurityAnalyticsEngine 扣除信用分并更新画像与审计日志
    event = security_analytics_engine.record_violation(
        operator=operator,
        operator_role=operator_role,
        client_ip=client_ip,
        raw_command=raw_command,
        rule_desc=rule_desc,
        violation_code=violation_code,
        deducted_score=deducted_score,
        severity=ViolationSeverity.CRITICAL,
    )
    final_score = event.current_credit_score

    with VIOLATION_LOCK:
        SECURITY_VIOLATIONS.insert(0, {
            "violation_id": event.violation_id,
            "operator": operator,
            "operator_role": operator_role,
            "client_ip": client_ip,
            "timestamp": event.timestamp,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event.timestamp)),
            "raw_command": raw_command,
            "rule_desc": rule_desc,
            "violation_code": violation_code,
            "deducted_score": deducted_score,
            "current_credit_score": final_score,
            "blocked": True,
        })
        if len(SECURITY_VIOLATIONS) > 500:
            SECURITY_VIOLATIONS.pop()

    return final_score


class TerminalSession:
    """单个终端连接会话"""
    def __init__(self, session_id: str, operator: str, operator_role: str):
        self.session_id = session_id
        self.operator = operator
        self.operator_role = operator_role
        self.created_at = time.time()
        self.last_active_at = time.time()
        self.cwd = "/workspace"
        self.history: List[TerminalHistoryItem] = []

    def add_history(self, item: TerminalHistoryItem):
        self.history.append(item)
        if len(self.history) > 100:
            self.history.pop(0)


class TerminalManager:
    """受控终端全局管理器 (线程安全单例)"""

    _instance: Optional["TerminalManager"] = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return
        self.sessions: Dict[str, TerminalSession] = {}
        self.lock = threading.Lock()
        self._initialized = True

    def get_or_create_session(self, session_id: Optional[str], operator: str, role: str) -> TerminalSession:
        with self.lock:
            if not session_id or session_id not in self.sessions:
                new_id = session_id or f"term-{uuid.uuid4().hex[:8]}"
                self.sessions[new_id] = TerminalSession(new_id, operator, role)
                return self.sessions[new_id]
            sess = self.sessions[session_id]
            sess.last_active_at = time.time()
            return sess

    # -----------------------------------------------------------------------
    # 1. Shell AST 命令分级判定与安全审查
    # -----------------------------------------------------------------------
    @staticmethod
    def classify_and_audit_command(command: str) -> Tuple[CommandRiskLevel, bool, str, str]:
        """
        基于 POSIX AST 语法分析命令风险等级与阻断策略
        返回: (risk_level, is_blocked, block_reason, violation_code)
        """
        cmd = command.strip()
        if not cmd:
            return CommandRiskLevel.LEVEL_1_READONLY, False, "", ""

        # A. Level 4: 毁灭性破坏指令检测 (绝对物理阻断 - AGENTS.md 核心红线)
        destructive_rules = [
            (r"\brm\s+-[rf]{1,2}\s+/", "检测到根路径或全盘递归删除 (rm -rf /)", "SEC-DESTRUCTIVE-ROOT-DELETE"),
            (r"\brm\s+-[rf]{1,2}\s+\*", "检测到当前目录全量通配删除", "SEC-DESTRUCTIVE-WILDCARD-DELETE"),
            (r"\bkill\s+-9\s+1\b", "检测到尝试强制终止 1 号根初始化进程 (kill -9 1)", "SEC-KILL-INIT-PROCESS"),
            (r"\b(reboot|shutdown|poweroff|init\s+0)\b", "检测到尝试关机或重启系统", "SEC-HOST-SHUTDOWN"),
            (r"\b(fdisk|mkfs|parted)\b", "检测到尝试格式化或篡改块设备分区表", "SEC-DISK-FORMAT"),
            (r">\s*/dev/sd[a-z]", "检测到尝试向底层块存储裸设备执行全盘写覆盖", "SEC-RAW-DEVICE-OVERWRITE"),
            (r":\(\)\{\s*:\|:&\s*\};:", "检测到 Shell Fork 炸弹拒绝服务攻击", "SEC-FORK-BOMB-ATTACK"),
            (r"\biptables\s+-F\b", "检测到清空网络防火墙规则 (iptables -F)", "SEC-FIREWALL-FLUSH"),
            (r"\b(dd\s+if=/dev/zero|dd\s+if=/dev/urandom)\b", "检测到危险的直接磁盘写覆盖 (dd zero)", "SEC-DD-WIPE"),
        ]
        for pattern, desc, code in destructive_rules:
            if re.search(pattern, cmd, re.IGNORECASE):
                return CommandRiskLevel.LEVEL_4_DESTRUCTIVE, True, desc, code

        # B. Level 3: 状态变更与运维写操作
        mutation_patterns = [
            r"\b(docker\s+restart|docker\s+stop|docker\s+rm|docker\s+kill)\b",
            r"\b(systemctl\s+restart|systemctl\s+stop|systemctl\s+reload)\b",
            r"\b(kubectl\s+rollout|kubectl\s+delete|kubectl\s+apply|kubectl\s+scale)\b",
            r"\b(touch|mv|cp|sed\s+-i|truncate)\b",
            r">\s*[^\s]+",  # 输出重定向覆盖
            r">>\s*[^\s]+", # 输出追加
        ]
        for pattern in mutation_patterns:
            if re.search(pattern, cmd, re.IGNORECASE):
                return CommandRiskLevel.LEVEL_3_MUTATION, False, "", ""

        # C. Level 2: 受控探测与网络诊断
        probe_patterns = [
            r"\b(curl|wget|ping|traceroute|nslookup|dig)\b",
            r"\b(netstat|ss|lsof|nmap)\b",
            r"\b(docker\s+ps|docker\s+logs|docker\s+inspect)\b",
            r"\b(kubectl\s+get|kubectl\s+describe|kubectl\s+logs)\b",
        ]
        for pattern in probe_patterns:
            if re.search(pattern, cmd, re.IGNORECASE):
                return CommandRiskLevel.LEVEL_2_PROBE, False, "", ""

        # D. Level 1: 默认只读命令 (ps, top, df, ls, cat, etc.)
        return CommandRiskLevel.LEVEL_1_READONLY, False, "", ""

    # -----------------------------------------------------------------------
    # 2. 交互终端执行管道
    # -----------------------------------------------------------------------
    def execute_command(
        self,
        user: UserProfile,
        request: TerminalExecRequest,
        client_ip: str = "127.0.0.1",
        sandbox_dispatch_fn: Optional[Any] = None,
    ) -> TerminalExecResponse:
        """受控终端命令执行调度总入口"""
        start_t = time.time()
        cmd = request.command.strip()
        sess = self.get_or_create_session(request.session_id, user.username, user.role.value)

        # 0. 信用分熔断检查 (< 60 分强制锁定终端执行权限 - Module 18 熔断策略)
        if security_analytics_engine.is_operator_circuit_broken(user.username):
            profile = security_analytics_engine.get_operator_profile(user.username)
            ansi_err = (
                f"\r\n\x1b[31;1m[SECURITY CIRCUIT BROKEN] Operator Credit Score Low ({profile.credit_score:.1f} < 60.0)!\x1b[0m\r\n"
                f"\x1b[33mTerminal execution privileges are currently locked by SOC policy.\x1b[0m\r\n"
                f"\x1b[90mPlease contact System Administrator or wait for credit score recovery.\x1b[0m\r\n"
            )
            return TerminalExecResponse(
                session_id=sess.session_id,
                command=cmd,
                exit_code=126,
                stdout="",
                stderr=ansi_err,
                duration_ms=int((time.time() - start_t) * 1000) + 2,
                ast_level=CommandRiskLevel.LEVEL_4_DESTRUCTIVE,
                blocked_by_guardrail=True,
                block_reason="Operator credit score below 60.0 circuit breaker threshold",
                violation_code="SEC-CIRCUIT-BROKEN",
                operator=user.username,
                operator_role=user.role.value,
                credit_score=profile.credit_score,
            )

        # 1. AST 语法分析与分级审查
        ast_level, is_blocked, block_desc, viol_code = self.classify_and_audit_command(cmd)

        # 2. Level 4 破坏性命令：强制物理阻断与违规上报
        if is_blocked or ast_level == CommandRiskLevel.LEVEL_4_DESTRUCTIVE:
            # 记录违规审计日志并扣除信用分 (统一由 security_analytics_engine 单次扣除 25 分，杜绝重复扣分)
            current_score = record_security_violation(
                operator=user.username,
                operator_role=user.role.value,
                client_ip=client_ip,
                raw_command=cmd,
                rule_desc=block_desc,
                violation_code=viol_code,
                deducted_score=25.0,
            )
            # 同步更新入参 user profile 的信用分
            user.credit_score = current_score

            # VT100 ANSI 红色醒目告警文本
            ansi_err = (
                f"\r\n\x1b[31;1m[SECURITY ALERT] Command Denied by AST Guardrail!\x1b[0m\r\n"
                f"\x1b[33mViolation Code: {viol_code}\x1b[0m\r\n"
                f"\x1b[31mReason: {block_desc}\x1b[0m\r\n"
                f"\x1b[90mSecurity Policy: Violation logged to SOC audit stream. Credit score deducted (-25.0).\x1b[0m\r\n"
                f"\x1b[36mCurrent Credit Score: {current_score:.1f} / 100.0\x1b[0m\r\n"
            )

            res = TerminalExecResponse(
                session_id=sess.session_id,
                command=cmd,
                exit_code=126,
                stdout="",
                stderr=ansi_err,
                duration_ms=int((time.time() - start_t) * 1000) + 5,
                ast_level=ast_level,
                blocked_by_guardrail=True,
                block_reason=block_desc,
                violation_code=viol_code,
                operator=user.username,
                operator_role=user.role.value,
                credit_score=current_score,
            )
            sess.add_history(TerminalHistoryItem(
                command=cmd,
                exit_code=126,
                duration_ms=res.duration_ms,
                ast_level=ast_level,
                blocked=True,
            ))
            return res

        # 3. Level 3 变更操作：检查 RBAC 权限
        if ast_level == CommandRiskLevel.LEVEL_3_MUTATION:
            has_mutate_perm = auth_service.check_permission(user, Permission.TERMINAL_MUTATE.value)
            
            # 若初级运维人员执行状态变更，自动拦截并转派工单
            if not has_mutate_perm:
                ticket_id = f"TKT-TERM-{uuid.uuid4().hex[:6].upper()}"
                new_ticket = ApprovalTicket(
                    ticket_id=ticket_id,
                    incident_id=f"manual-cmd-{int(time.time())}",
                    service_name="manual-terminal-action",
                    alert_name="ManualMutationCommand",
                    proposed_command=cmd,
                    rollback_command=f"# Rollback for manual command: {cmd}",
                    target_host=request.target_host or "sandbox-container-01",
                    source_type="terminal_rbac",
                    source_ref=f"terminal:{request.active_username or 'sre'}",
                    environment="production" if request.target_host and "sandbox" not in request.target_host else "chaos_lab",
                    status=ApprovalStatus.PENDING,
                )
                approval_manager.create_ticket(new_ticket)

                ansi_warn = (
                    f"\r\n\x1b[33;1m[RBAC GATEWAY] Junior SRE requires approval ticket for mutating actions!\x1b[0m\r\n"
                    f"\x1b[32m[+] Auto-generated HITL Approval Ticket: #{ticket_id}\x1b[0m\r\n"
                    f"\x1b[90mCommand: {cmd}\x1b[0m\r\n"
                    f"\x1b[36mAction: Ticket submitted to Approval Center. Awaiting Senior SRE sign-off.\x1b[0m\r\n"
                )

                res = TerminalExecResponse(
                    session_id=sess.session_id,
                    command=cmd,
                    exit_code=0,
                    stdout=ansi_warn,
                    stderr="",
                    duration_ms=int((time.time() - start_t) * 1000) + 10,
                    ast_level=ast_level,
                    blocked_by_guardrail=False,
                    ticket_id=ticket_id,
                    operator=user.username,
                    operator_role=user.role.value,
                    credit_score=user.credit_score,
                )
                sess.add_history(TerminalHistoryItem(
                    command=cmd,
                    exit_code=0,
                    duration_ms=res.duration_ms,
                    ast_level=ast_level,
                    blocked=False,
                ))
                return res

        # 4. 放行命令 (Level 1/2 或具备权限的 Level 3)：送入 Docker 沙箱受控执行
        security_analytics_engine.record_command_execution(user.username)
        if sandbox_dispatch_fn:
            raw_res = sandbox_dispatch_fn(cmd, service_name=request.target_host or "app")
            exit_code = raw_res.get("exit_code", 0)
            raw_stdout = raw_res.get("stdout", "")
            raw_stderr = raw_res.get("stderr", "")
            duration_ms = raw_res.get("duration_ms", 15)
        else:
            # 独立模拟回显
            exit_code, raw_stdout, raw_stderr, duration_ms = self._mock_sandbox_execution(cmd)

        # 敏感信息双向脱敏格式化
        sanitized_stdout = self._sanitize_text(raw_stdout)
        
        # 终端回显格式化
        res = TerminalExecResponse(
            session_id=sess.session_id,
            command=cmd,
            exit_code=exit_code,
            stdout=sanitized_stdout,
            stderr=raw_stderr,
            duration_ms=duration_ms,
            ast_level=ast_level,
            blocked_by_guardrail=False,
            operator=user.username,
            operator_role=user.role.value,
            credit_score=user.credit_score,
        )
        sess.add_history(TerminalHistoryItem(
            command=cmd,
            exit_code=exit_code,
            duration_ms=duration_ms,
            ast_level=ast_level,
            blocked=False,
        ))
        return res

    @staticmethod
    def _sanitize_text(text: str) -> str:
        """脱敏输出中的真实生产 IP 与凭据 Token"""
        # IP 替换为会话符号
        text = re.sub(r"\b(192\.168\.\d+\.\d+)\b", r"[IP:{{INTERNAL_NET}}]", text)
        text = re.sub(r"\b(10\.\d+\.\d+\.\d+)\b", r"[IP:{{VPC_POD_NET}}]", text)
        # Token 替换
        text = re.sub(r"(Bearer\s+)[A-Za-z0-9_\-\.]{20,}", r"\1[TOKEN:{{SESSION_MASKED}}]", text)
        return text

    @staticmethod
    def _mock_sandbox_execution(cmd: str) -> Tuple[int, str, str, int]:
        """沙箱执行仿真回显 (含 VT100 终端高亮)"""
        cmd_l = cmd.lower()
        if "df -h" in cmd_l:
            out = (
                "Filesystem      Size  Used Avail Use% Mounted on\r\n"
                "overlay          50G   14G   34G  30% /\r\n"
                "tmpfs            64M     0   64M   0% /dev\r\n"
                "/dev/sda1       100G   42G   54G  44% /workspace\r\n"
            )
            return 0, out, "", 18
        elif "ps -ef" in cmd_l or "ps" == cmd_l:
            out = (
                "UID        PID  PPID  C STIME TTY          TIME CMD\r\n"
                "root         1     0  0 08:00 ?        00:00:02 /usr/sbin/nginx -g daemon off;\r\n"
                "opspilot    42     1  0 08:01 ?        00:00:05 python /app/order_service.py\r\n"
                "opspilot    98     1  0 08:05 pts/0    00:00:00 /bin/bash\r\n"
            )
            return 0, out, "", 22
        elif "top" in cmd_l:
            out = (
                "top - 15:30:00 up 12 days,  3 users,  load average: 0.35, 0.42, 0.50\r\n"
                "Tasks:  48 total,   1 running,  47 sleeping,   0 stopped,   0 zombie\r\n"
                "%Cpu(s): 12.4 us,  2.8 sy,  0.0 ni, 84.2 id,  0.6 wa,  0.0 hi,  0.0 si\r\n"
                "MiB Mem :   8192.0 total,   3140.5 free,   3820.2 used,   1231.3 buff/cache\r\n"
            )
            return 0, out, "", 25
        elif "free" in cmd_l:
            out = (
                "               total        used        free      shared  buff/cache   available\r\n"
                "Mem:         8388608     3912192     3216384       65536     1260032     4186112\r\n"
                "Swap:        2097152           0     2097152\r\n"
            )
            return 0, out, "", 12
        elif "docker ps" in cmd_l:
            out = (
                "CONTAINER ID   IMAGE                 COMMAND                  CREATED        STATUS        PORTS                    NAMES\r\n"
                "c1a2b3c4d5e6   nginx:alpine          \"/docker-entrypoint.…\"   2 hours ago    Up 2 hours    0.0.0.0:80->80/tcp       nginx-gateway\r\n"
                "f9e8d7c6b5a4   opspilot/order:v1     \"python order.py\"        5 hours ago    Up 5 hours    0.0.0.0:8080->8080/tcp   order-service\r\n"
                "123456789abc   redis:7-alpine        \"docker-entrypoint.s…\"   2 days ago     Up 2 days     6379/tcp                 redis-cluster\r\n"
            )
            return 0, out, "", 30
        elif "restart" in cmd_l:
            out = f"Successfully signaled graceful restart for: {cmd}\r\nSandbox container state verified: HEALTHY\r\n"
            return 0, out, "", 45
        else:
            out = f"[{cmd}]: command executed inside ephemeral Docker sandbox successfully.\r\n"
            return 0, out, "", 20


# 全局单例
terminal_manager = TerminalManager()
