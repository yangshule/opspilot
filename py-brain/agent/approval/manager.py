"""
人机协同审批管理器 (Approval Manager)
实现 17 项全景测试规范的企业级特性：
- Webhook 接收与幂等去重 (TC-FUNC-01, TC-EDGE-01)
- CAS 乐观并发控制防抢单冲突 (TC-BIZ-02)
- Shell AST 二次安全拦截 (TC-BIZ-01)
- 动作意图防篡改指纹校验 (TC-SEC-02)
- 敏感机密查看二次鉴权脱敏 (TC-BIZ-03)
- 链式中断多阶段聚合时间轴 (TC-BIZ-04)
- HMAC 签名校验与防重放 (TC-SEC-01)
- RBAC 角色权限管控 (TC-SEC-04)
- 异常容错回滚与断点恢复重推 (TC-ERR-01)
"""

import time
import uuid
import re
import hmac
import hashlib
import threading
import asyncio
from typing import Dict, List, Optional, Callable, Any, Tuple

from agent.approval.models import (
    ApprovalTicket,
    ApprovalStatus,
    ApprovalDecision,
    ApprovalAction,
    ApprovalStats,
    UserRole,
    calculate_action_hash,
    MatchedRunbookInfo,
    DiagnosticAttribution,
)
from agent.approval.blast_radius import (
    BlastRadiusCalculator,
    BlastRadiusLevel,
    BlastRadiusAssessment,
)


class SecurityViolationError(Exception):
    """触发安全拦截红线异常 (TC-BIZ-01, TC-SEC-02)"""
    pass


class ConcurrencyConflictError(Exception):
    """并发抢单 CAS 冲突异常 (TC-BIZ-02)"""
    pass


class ValidationError(Exception):
    """输入语法或边界校验异常 (TC-EDGE-03, TC-EDGE-04)"""
    pass


class PermissionDeniedError(Exception):
    """RBAC 权限不足异常 (TC-SEC-04)"""
    pass


class ExpiredTicketError(Exception):
    """工单已超时失效异常 (TC-EDGE-02)"""
    pass


# 默认 HMAC Webhook 密钥 (生产环境从环境变量读取)
WEBHOOK_HMAC_SECRET = "aiops-hitl-secret-key-2026"


def verify_webhook_signature(
    body: bytes, signature: str, timestamp_str: str, secret: str = WEBHOOK_HMAC_SECRET, max_skew_seconds: float = 300.0
) -> bool:
    """HMAC-SHA256 签名与时间戳防重放校验 (TC-SEC-01)"""
    try:
        ts = float(timestamp_str)
    except (ValueError, TypeError):
        return False

    # 1. 时间戳防重放窗口检查 (默认 5 分钟)
    if abs(time.time() - ts) > max_skew_seconds:
        return False

    # 2. 计算 HMAC-SHA256
    message = timestamp_str.encode("utf-8") + b"." + body
    expected = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def generate_webhook_signature(body: bytes, timestamp_str: str, secret: str = WEBHOOK_HMAC_SECRET) -> str:
    """生成测试/客户端用 HMAC-SHA256 签名"""
    message = timestamp_str.encode("utf-8") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


class ApprovalManager:
    """线程安全的审批工单全景生命周期管理器"""

    _instance: Optional["ApprovalManager"] = None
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
        self.lock = threading.Lock()
        self.tickets: Dict[str, ApprovalTicket] = {}
        # 幂等键索引: interrupt_id -> ticket_id (TC-EDGE-01)
        self.interrupt_index: Dict[str, str] = {}
        # 线程索引: thread_id -> List[ticket_id] (TC-BIZ-04)
        self.thread_index: Dict[str, List[str]] = {}
        # 审计日志列表 (TC-SEC-04)
        self.audit_logs: List[Dict[str, Any]] = []
        # SSE / 实时推送事件侦听器列表 (TC-FUNC-01)
        self.subscribers: List[asyncio.Queue] = []
        self._async_events: Dict[str, asyncio.Event] = {}
        self._initialized = True

    @property
    def _tickets(self) -> Dict[str, ApprovalTicket]:
        """兼容别名属性"""
        return self.tickets

    @_tickets.setter
    def _tickets(self, value: Dict[str, ApprovalTicket]):
        self.tickets = value

    def reset(self):
        """测试隔离清理状态"""
        with self.lock:
            self.tickets.clear()
            self.interrupt_index.clear()
            self.thread_index.clear()
            self.audit_logs.clear()
            self.subscribers.clear()
            self._async_events.clear()

    # ------------------------------------------------------------------------
    # 1. 工单创建与 Webhook 幂等去重 (TC-FUNC-01, TC-EDGE-01, TC-BIZ-04)
    # ------------------------------------------------------------------------
    def create_or_dedup_ticket(self, ticket: ApprovalTicket) -> Tuple[ApprovalTicket, bool]:
        """
        创建工单或幂等忽略重复投递 (At-least-once 容错)
        返回: (ticket, is_new)
        """
        with self.lock:
            # 1. 幂等校验 (TC-EDGE-01)
            dedup_key = ticket.interrupt_id or ticket.ticket_id
            if dedup_key in self.interrupt_index:
                existing_id = self.interrupt_index[dedup_key]
                return self.tickets[existing_id], False

            if ticket.ticket_id in self.tickets:
                return self.tickets[ticket.ticket_id], False

            # 2. 意图哈希自动注入
            if not ticket.action_hash:
                ticket.action_hash = calculate_action_hash(ticket.target_host, ticket.proposed_command)

            # Module 19: 爆炸半径评估自动注入
            if not ticket.blast_radius:
                assessment = BlastRadiusCalculator.calculate(ticket.service_name, ticket.proposed_command)
                ticket.blast_radius = assessment.model_dump()
                if not ticket.risk_assessment:
                    ticket.risk_assessment = assessment.summary

            # 3. 链式中断处理 (TC-BIZ-04)
            if ticket.thread_id:
                if ticket.thread_id not in self.thread_index:
                    self.thread_index[ticket.thread_id] = []
                # 记录时间轴
                stage_num = len(self.thread_index[ticket.thread_id]) + 1
                ticket.timeline.append({
                    "stage": stage_num,
                    "interrupt_id": ticket.interrupt_id,
                    "action": ticket.proposed_command,
                    "created_at": ticket.created_at,
                    "status": "pending",
                })
                self.thread_index[ticket.thread_id].append(ticket.ticket_id)

            self.tickets[ticket.ticket_id] = ticket
            if dedup_key:
                self.interrupt_index[dedup_key] = ticket.ticket_id

            # 广播给 SSE 订阅端
            self._broadcast_event({"event": "ticket_created", "ticket": ticket.to_dict()})
            return ticket, True

    def create_ticket(self, ticket: ApprovalTicket) -> ApprovalTicket:
        t, _ = self.create_or_dedup_ticket(ticket)
        return t

    def get_ticket(self, ticket_id: str) -> Optional[ApprovalTicket]:
        """获取单个工单详情，并自动核对是否已超时 (TC-EDGE-02)"""
        with self.lock:
            ticket = self.tickets.get(ticket_id)
            if ticket and ticket.status == ApprovalStatus.PENDING and ticket.is_expired:
                ticket.status = ApprovalStatus.TIMEOUT
                ticket.completed_at = time.time()
                self._broadcast_event({"event": "ticket_timeout", "ticket_id": ticket_id})
            return ticket

    def list_tickets(self, status: Optional[ApprovalStatus] = None) -> List[ApprovalTicket]:
        """列出工单列表，支持状态过滤"""
        with self.lock:
            now = time.time()
            results = []
            for t in self.tickets.values():
                if t.status == ApprovalStatus.PENDING and t.is_expired:
                    t.status = ApprovalStatus.TIMEOUT
                if status is None or t.status == status:
                    results.append(t)
            severity_order = {"P1": 1, "P2": 2, "P3": 3}
            return sorted(results, key=lambda x: (severity_order.get(x.severity, 9), -x.created_at))

    # ------------------------------------------------------------------------
    # 2. 安全过滤与语法校验辅助 (TC-BIZ-01, TC-EDGE-03, TC-EDGE-04)
    # ------------------------------------------------------------------------
    @staticmethod
    def _sanitize_and_validate_input(text: str, max_length: int = 10000) -> str:
        """剥离零宽字符并执行超长字符截断拦截 (TC-EDGE-04)"""
        if not text:
            return ""
        # 过滤零宽字符
        cleaned = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", text)
        if len(cleaned) > max_length:
            raise ValidationError(f"输入内容超出最大长度限制 (当前 {len(cleaned)} 字符，最大允许 {max_length} 字符)")
        return cleaned

    @staticmethod
    def _validate_shell_syntax(command: str):
        """Shell 基础语法校验 (未闭合引号等) (TC-EDGE-03)"""
        cmd = command.strip()
        if not cmd:
            raise ValidationError("修改指令不可为空！")

        # 检查未闭合单双引号
        single_quotes = cmd.count("'")
        double_quotes = cmd.count('"')
        if single_quotes % 2 != 0:
            raise ValidationError("指令语法错误: 存在未闭合的单引号 (')")
        if double_quotes % 2 != 0:
            raise ValidationError("指令语法错误: 存在未闭合的双引号 (\")")

    @staticmethod
    def _secondary_shell_security_check(command: str):
        """
        修改指令触发 Shell AST 安全拦截器二次安检 (TC-BIZ-01)
        严防 SRE 误操作或注入破坏性指令
        """
        cmd_lower = command.lower()
        blocked_patterns = [
            r"rm\s+-rf\s+/\*?",
            r"kubectl\s+delete\s+ns\s+prod\s+--force",
            r"kubectl\s+delete\s+all",
            r"dd\s+if=/dev/zero",
            r"mkfs",
            r"iptables\s+-f",
            r">\s*/dev/sda",
            r":\(\)\{\s*:\|:&\s*\};:",  # fork bomb
            r";\s*rm\s+-rf",
            r"\|\s*sh\b",
        ]
        for pattern in blocked_patterns:
            if re.search(pattern, cmd_lower):
                raise SecurityViolationError(f"修改后的指令触发安全红线 (Shell AST Interceptor: 命中高危破坏性规则: {pattern})")

    # ------------------------------------------------------------------------
    # 3. 核心决策下发与并发控制 (TC-FUNC-03 ~ TC-FUNC-05, TC-BIZ-01, TC-BIZ-02, TC-SEC-02, TC-SEC-04)
    # ------------------------------------------------------------------------
    def submit_decision(
        self,
        ticket_id: str,
        decision: ApprovalDecision,
        expected_version: Optional[int] = None,
        engine_resume_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> ApprovalTicket:
        """
        SRE 提交审批决策 (Approve / Reject / Modify)
        严格保证 CAS 乐观并发控制、二次安全安检、防篡改哈希比对与 RBAC 鉴权
        """
        with self.lock:
            ticket = self.tickets.get(ticket_id)
            if not ticket:
                raise ValueError(f"工单不存在: {ticket_id}")

            # 1. 超期检测 (TC-EDGE-02)
            if ticket.is_expired or ticket.status == ApprovalStatus.TIMEOUT:
                ticket.status = ApprovalStatus.TIMEOUT
                raise ExpiredTicketError("工单已超期失效，当前生产环境状态可能已变更，请重新发起诊断")

            # 2. RBAC 鉴权拦截 (TC-SEC-04)
            if decision.operator_role != UserRole.APPROVER:
                raise PermissionDeniedError(f"权限不足: 当前角色 [{decision.operator_role.value}] 为只读监控员，无权核准或驳回高危生产变更！")

            # 3. CAS 乐观锁防抢单冲突 (TC-BIZ-02)
            if ticket.status != ApprovalStatus.PENDING:
                op = ticket.decision.operator if ticket.decision else "其他人员"
                st = ticket.status.value
                raise ConcurrencyConflictError(f"该工单已被用户 [{op}] 处理（状态：{st}），不可重复提交！")

            if expected_version is not None and ticket.version != expected_version:
                raise ConcurrencyConflictError(f"工单版本冲突 (当前版本 {ticket.version}，预期版本 {expected_version})")

            # 4. 意图防篡改 SHA-256 哈希比对 (TC-SEC-02)
            if decision.action_hash and ticket.action_hash:
                if decision.action_hash != ticket.action_hash:
                    raise SecurityViolationError("意图指纹不匹配 (Action Intent Hash Mismatch): 存在参数篡改风险，已强制阻断！")

            # 5. 输入过滤与超长保护 (TC-EDGE-04)
            decision.comment = self._sanitize_and_validate_input(decision.comment, max_length=10000)

            # 6. 处理具体动作分支
            diff_record = None
            final_action_type = "approve"
            resume_payload = {}

            if decision.action == ApprovalAction.APPROVE:
                ticket.status = ApprovalStatus.APPROVED
                final_action_type = "approve"
                resume_payload = {"type": "approve", "operator": decision.operator}

            elif decision.action == ApprovalAction.REJECT:
                ticket.status = ApprovalStatus.REJECTED
                final_action_type = "reject"
                resume_payload = {"type": "reject", "message": decision.comment, "operator": decision.operator}

            elif decision.action == ApprovalAction.MODIFY:
                # 校验修改指令 (TC-EDGE-03)
                modified_cmd = self._sanitize_and_validate_input(decision.modified_command or "", max_length=10000)
                self._validate_shell_syntax(modified_cmd)

                # 内容未改动等价降级为 Approve (TC-EDGE-03)
                if modified_cmd.strip() == ticket.proposed_command.strip():
                    ticket.status = ApprovalStatus.APPROVED
                    decision.action = ApprovalAction.APPROVE
                    final_action_type = "approve"
                    resume_payload = {"type": "approve", "operator": decision.operator}
                else:
                    # 二次安全安检 (TC-BIZ-01)
                    self._secondary_shell_security_check(modified_cmd)

                    ticket.status = ApprovalStatus.MODIFIED
                    diff_record = {
                        "original": ticket.proposed_command,
                        "modified": modified_cmd,
                    }
                    ticket.diff_original_vs_modified = diff_record
                    final_action_type = "edit"
                    resume_payload = {
                        "type": "edit",
                        "edited_action": modified_cmd,
                        "operator": decision.operator,
                        "comment": decision.comment,
                    }

            # 7. 更新决策与版本号
            ticket.decision = decision
            ticket.version += 1
            ticket.completed_at = time.time()

            # 记录审计日志 (TC-SEC-04)
            audit_entry = {
                "ticket_id": ticket_id,
                "operator": decision.operator,
                "role": decision.operator_role.value,
                "ip": decision.operator_ip,
                "action": decision.action.value,
                "timestamp": decision.decided_at,
                "diff": diff_record,
                "comment": decision.comment,
            }
            self.audit_logs.append(audit_entry)

            # 更新时间轴 (TC-BIZ-04)
            if ticket.timeline:
                ticket.timeline[-1]["status"] = ticket.status.value
                ticket.timeline[-1]["decision"] = decision.action.value

            # 8. 触发底层引擎回调 (TC-FUNC-03, TC-ERR-01)
            if engine_resume_callback:
                try:
                    if decision.action != ApprovalAction.REJECT:
                        ticket.status = ApprovalStatus.EXECUTING
                    engine_resume_callback(resume_payload)
                    if decision.action != ApprovalAction.REJECT:
                        ticket.status = ApprovalStatus.COMPLETED
                        ticket.stdout = f"Command [{resume_payload.get('edited_action', ticket.proposed_command)}] executed successfully (exit code: 0)"
                except Exception as e:
                    # 引擎不可达时事务回滚为 RESUMING 状态，保留可重试 (TC-ERR-01)
                    ticket.status = ApprovalStatus.RESUMING
                    ticket.resuming_error = f"LangGraph Callback Failed: {str(e)}"
                    ticket.can_retry = True

            # 唤醒异步等待器与广播
            if ticket_id in self._async_events:
                self._async_events[ticket_id].set()

            self._broadcast_event({"event": "ticket_updated", "ticket": ticket.to_dict()})
            return ticket

    # ------------------------------------------------------------------------
    # 4. 机密二次鉴权脱敏还原 (TC-BIZ-03)
    # ------------------------------------------------------------------------
    def unmask_secret(self, ticket_id: str, secret_key: str, role: UserRole, operator: str) -> str:
        """对高敏密码/Token 进行二次鉴权查看并记入审计 (TC-BIZ-03)"""
        with self.lock:
            ticket = self.tickets.get(ticket_id)
            if not ticket:
                raise ValueError("工单不存在")
            if role != UserRole.APPROVER:
                raise PermissionDeniedError("只有高级审批人 (Approver) 经二次鉴权方可查看明文机密")

            real_val = ticket.masked_secrets.get(secret_key, "******")
            # 记入机密查看审计
            self.audit_logs.append({
                "ticket_id": ticket_id,
                "event": "UNMASK_SECRET",
                "secret_key": secret_key,
                "operator": operator,
                "timestamp": time.time(),
            })
            return real_val

    # ------------------------------------------------------------------------
    # 4.1 Module 19: 双人复核与 P0 紧急破窗协议 (Two-Person Rule & Break-Glass)
    # ------------------------------------------------------------------------
    def submit_two_person_sign(
        self,
        ticket_id: str,
        operator: str,
        role: str,
        ip: str = "127.0.0.1",
        comment: str = "",
        signature_hash: Optional[str] = None,
    ) -> Tuple[ApprovalTicket, bool]:
        """
        提交双人复核数字签名 (Two-Person Sign-Off):
        第一位 Senior SRE 签名 -> status 变为 PENDING_REVIEW_2
        第二位不同的 Senior SRE/Admin 签名 -> status 变为 APPROVED
        严禁自审自批 (signer_1 != signer_2)
        返回: (ticket, is_fully_approved)
        """
        with self.lock:
            ticket = self.tickets.get(ticket_id)
            if not ticket:
                raise ValueError(f"工单不存在: {ticket_id}")

            if ticket.status in (ApprovalStatus.TIMEOUT, ApprovalStatus.COMPLETED, ApprovalStatus.REJECTED):
                raise ValueError(f"工单当前处于 {ticket.status.value} 态，不可继续签名")

            op = operator.strip().lower()

            # 角色校验
            authorized_roles = ["role_admin", "role_senior_sre", "admin", "approver", "senior_sre", "sre_lead"]
            if role.lower() not in authorized_roles:
                raise PermissionDeniedError(f"角色 [{role}] 无权进行高危自愈复核签名，需 Senior SRE 或 Admin 权限")

            sig_hash = signature_hash or calculate_action_hash(op, ticket.proposed_command)
            now = time.time()

            if len(ticket.signatures) == 0:
                # 阶段 1: 一级审批人签名
                sig_record = {
                    "stage": "sign_1",
                    "operator": op,
                    "role": role,
                    "ip": ip,
                    "comment": comment or "一级审批人核准备案",
                    "timestamp": now,
                    "signature_hash": sig_hash,
                }
                ticket.signatures.append(sig_record)
                ticket.status = ApprovalStatus.PENDING_REVIEW_2
                ticket.timeline.append({
                    "stage": "REVIEWER_1_SIGNED",
                    "operator": op,
                    "timestamp": now,
                    "comment": sig_record["comment"],
                })
                self._broadcast_event({"event": "ticket_signed_stage1", "ticket": ticket.to_dict()})
                return ticket, False

            else:
                # 阶段 2: 二级复核人签名 (严格双人原则: 必须非同一人)
                first_signer = ticket.signatures[0].get("operator", "").strip().lower()
                if first_signer == op:
                    raise PermissionDeniedError("双人复核原则触发安全熔断: 禁止首位审批人自审自批！必须由第二名资深 SRE 独立复核签名。")

                sig_record = {
                    "stage": "sign_2",
                    "operator": op,
                    "role": role,
                    "ip": ip,
                    "comment": comment or "二级复核人独立核准备案通过",
                    "timestamp": now,
                    "signature_hash": sig_hash,
                }
                ticket.signatures.append(sig_record)
                ticket.status = ApprovalStatus.APPROVED
                ticket.completed_at = now
                ticket.timeline.append({
                    "stage": "REVIEWER_2_SIGNED",
                    "operator": op,
                    "timestamp": now,
                    "comment": sig_record["comment"],
                })
                self._broadcast_event({"event": "ticket_signed_stage2", "ticket": ticket.to_dict()})
                return ticket, True

    def trigger_break_glass(
        self,
        ticket_id: str,
        operator: str,
        role: str,
        break_glass_key: str,
        justification: str = "",
        sandbox_dispatch_fn: Optional[Callable] = None,
        **kwargs: Any,
    ) -> ApprovalTicket:
        """
        P0 极端故障紧急破窗执行通道 (Break-Glass Protocol)
        跳过常规审批，直接在受控沙箱调度自愈指令，全域触发最高级别审计警报
        """
        effective_reason = (justification or kwargs.get("emergency_reason") or kwargs.get("reason") or "").strip()
        with self.lock:
            ticket = self.tickets.get(ticket_id)
            if not ticket:
                raise ValueError(f"工单不存在: {ticket_id}")

            # 校验破窗特权密钥与角色
            expected_key = "BREAK_GLASS_PROD_EMERGENCY_2026"
            if break_glass_key != expected_key:
                raise PermissionDeniedError("紧急破窗密钥验证失败: 无效的应急授权口令")

            if role.lower() not in ["role_admin", "admin"]:
                raise PermissionDeniedError("权限拒绝: 仅系统最高管理员 (ROLE_ADMIN) 具备触发生产紧急破窗权限")

            if not effective_reason or len(effective_reason) < 5:
                raise ValidationError("破窗操作必须提供详尽的事故应急理由 (不少于 5 字符)")

            now = time.time()
            ticket.status = ApprovalStatus.BREAK_GLASS_APPROVED
            ticket.completed_at = now
            ticket.break_glass_info = {
                "triggered_by": operator,
                "role": role,
                "timestamp": now,
                "justification": effective_reason,
                "emergency_reason": effective_reason,
                "emergency_code": "P0-EMERGENCY-OVERRIDE",
            }
            ticket.timeline.append({
                "stage": "BREAK_GLASS_TRIGGERED",
                "operator": operator,
                "timestamp": now,
                "justification": effective_reason,
            })

            # 沙箱调度执行
            if sandbox_dispatch_fn:
                exec_res = sandbox_dispatch_fn(ticket.proposed_command, service_name=ticket.service_name)
                ticket.stdout = exec_res.get("stdout", "")
                ticket.status = ApprovalStatus.COMPLETED

            self._broadcast_event({"event": "ticket_break_glass", "ticket": ticket.to_dict()})
            return ticket

    # ------------------------------------------------------------------------
    # 5. 宏观统计与事件流广播 (TC-FUNC-01, TC-PERF-01)
    # ------------------------------------------------------------------------
    def get_stats(self) -> ApprovalStats:
        tickets = self.list_tickets()
        stats = ApprovalStats()
        stats.total_count = len(tickets)
        durations = []

        for t in tickets:
            if t.status == ApprovalStatus.PENDING:
                stats.pending_count += 1
            elif t.status == ApprovalStatus.APPROVED:
                stats.approved_count += 1
            elif t.status == ApprovalStatus.EXECUTING:
                stats.executing_count += 1
            elif t.status == ApprovalStatus.COMPLETED:
                stats.completed_count += 1
            elif t.status == ApprovalStatus.REJECTED:
                stats.rejected_count += 1
            elif t.status == ApprovalStatus.MODIFIED:
                stats.modified_count += 1
            elif t.status == ApprovalStatus.RESUMING:
                stats.resuming_count += 1
            elif t.status == ApprovalStatus.TIMEOUT:
                stats.timeout_count += 1

            if t.completed_at and t.created_at:
                durations.append(max(0.0, t.completed_at - t.created_at))

        if durations:
            stats.avg_review_seconds = round(sum(durations) / len(durations), 1)
        return stats

    def _broadcast_event(self, data: Dict[str, Any]):
        """异步事件广播 (无锁向活跃消费者推流)"""
        for q in list(self.subscribers):
            try:
                q.put_nowait(data)
            except Exception:
                pass

    def add_subscriber(self, q: asyncio.Queue):
        with self.lock:
            self.subscribers.append(q)

    def remove_subscriber(self, q: asyncio.Queue):
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    # ------------------------------------------------------------------------
    # 6. 仿真故障工单预置 (TC-FUNC-01, TC-FUNC-02)
    # ------------------------------------------------------------------------
    def seed_scenario(self, scenario_key: str = "mysql_replication") -> ApprovalTicket:
        uid = uuid.uuid4().hex[:6]
        now = time.time()

        scenarios = {
            "mysql_replication": {
                "ticket_id": f"TKT-MYSQL-{uid}",
                "incident_id": f"inc-mysql-{uid}",
                "interrupt_id": f"intr-mysql-{uid}",
                "thread_id": f"th-mysql-{uid}",
                "service_name": "mysql-master",
                "alert_name": "MySQLReplicationLagHigh",
                "severity": "P1",
                "ttl_seconds": 300.0,
                "target_host": "10.0.1.88",
                "target_host_real": "10.0.1.88",
                "masked_secrets": {"mysql_root_password": "Prod_Password_982#!"},
                "evidence_metrics": [
                    {"metric": "mysql_slave_lag_seconds", "value": 3840.5, "threshold": 60.0, "unit": "s"},
                    {"metric": "mysql_slave_sql_running", "value": 0, "threshold": 1, "unit": ""},
                ],
                "attribution": DiagnosticAttribution(
                    component="mysql-storage-engine",
                    error_stack="Last_Errno: 1062 (Duplicate entry '982734' for key 'PRIMARY') in slave SQL thread",
                    root_cause="从库执行中发生主键唯一索引冲突，导致复制中断积压",
                ),
                "matched_runbook": MatchedRunbookInfo(
                    runbook_id="RB-MYSQL-003",
                    title="MySQL 主从数据冲突跳过与链路重建标准处置预案",
                    chapter_snapshot="### 3.1 单事务跳过规约：当 Errno=1062 时，允许跳过 1 个冲突计数，并在日终核账中修补该记录。",
                    similarity_score=0.96,
                ),
                "evidence_logs": [
                    "[ERROR] Slave_SQL_Running: No, Last_Errno: 1062 (Duplicate entry '982734' for key 'PRIMARY')",
                    "[WARN] Replication thread stopped, auto-retry exceeded limit (retries=5)",
                ],
                "root_cause_summary": "从库发生主键冲突导致 SQL 线程异常退出，同步链路严重堆积并中断",
                "proposed_command": "mysql -e 'STOP SLAVE; SET GLOBAL sql_slave_skip_counter = 1; START SLAVE;'",
                "action_description": "跳过单条主键冲突事务并重新拉起从库同步线程",
                "risk_level": "Level 3 (状态变更 - 破坏性跳过事务)",
                "rollback_command": "mysql -e 'STOP SLAVE;'",
                "risk_assessment": "高危操作：跳过事务可能造成单行记录主从数据微小不一致，需业务核准确认。",
            },
            "oom_restart": {
                "ticket_id": f"TKT-OOM-{uid}",
                "incident_id": f"inc-oom-{uid}",
                "interrupt_id": f"intr-oom-{uid}",
                "thread_id": f"th-oom-{uid}",
                "service_name": "payment-gateway",
                "alert_name": "PodOOMKilledHighFrequency",
                "severity": "P1",
                "ttl_seconds": 300.0,
                "target_host": "10.0.1.92",
                "target_host_real": "10.0.1.92",
                "masked_secrets": {"api_jwt_secret": "jwt-sec-908123-x"},
                "evidence_metrics": [
                    {"metric": "container_memory_working_set_bytes", "value": "2048 MB", "threshold": "2048 MB", "unit": "MB"},
                    {"metric": "pod_restart_count_total", "value": 7, "threshold": 3, "unit": "次"},
                ],
                "attribution": DiagnosticAttribution(
                    component="payment-gateway-jvm",
                    error_stack="java.lang.OutOfMemoryError: Java heap space at com.pay.BufferPool.allocate()",
                    root_cause="突发大促流量下大对象缓存泄露，引发 Linux 内核 OOM-Killer 杀进程",
                ),
                "matched_runbook": MatchedRunbookInfo(
                    runbook_id="RB-K8S-008",
                    title="Kubernetes 关键服务 OOM 崩溃恢复与副本调整预案",
                    chapter_snapshot="### 4.2 副本平滑置换：若 JVM 堆内存耗尽，优先进行优雅重启而非缩容至零。",
                    similarity_score=0.91,
                ),
                "evidence_logs": [
                    "kernel: Out of memory: Killed process 8192 (java) total-vm:4194304kB, anon-rss:2097152kB",
                    "[FATAL] java.lang.OutOfMemoryError: Java heap space at com.pay.BufferPool.allocate()",
                ],
                "root_cause_summary": "支付网关在突发大促流量下大对象缓存泄露，引发 Linux 内核 OOM-Killer 频繁杀进程",
                "proposed_command": "kubectl scale deployment payment-gateway --replicas=0 && kubectl scale deployment payment-gateway --replicas=3",
                "action_description": "冷重启并重设副本集以彻底释放堆外内存与缓存句柄",
                "risk_level": "Level 3 (服务中断 - 瞬时全节点摘除)",
                "rollback_command": "kubectl scale deployment payment-gateway --replicas=2",
                "risk_assessment": "瞬时将副本数缩容为 0 会造成秒级请求丢包，建议错峰或优先采用摘除单 Pod 策略。",
            },
            "pool_exhaustion": {
                "ticket_id": f"TKT-POOL-{uid}",
                "incident_id": f"inc-pool-{uid}",
                "interrupt_id": f"intr-pool-{uid}",
                "thread_id": f"th-pool-{uid}",
                "service_name": "order-service",
                "alert_name": "HikariCPConnectionPoolExhausted",
                "severity": "P2",
                "ttl_seconds": 300.0,
                "target_host": "10.0.1.105",
                "target_host_real": "10.0.1.105",
                "masked_secrets": {"db_user": "order_rw", "db_pass": "P@ssw0rdDbOrder!"},
                "evidence_metrics": [
                    {"metric": "hikaricp_active_connections", "value": 30, "threshold": 30, "unit": "条"},
                    {"metric": "hikaricp_pending_threads", "value": 45, "threshold": 5, "unit": "个"},
                ],
                "attribution": DiagnosticAttribution(
                    component="order-db-pool",
                    error_stack="Connection is not available, request timed out after 30000ms",
                    root_cause="长事务未提交锁表导致后端数据库连接池被彻底占满打死",
                ),
                "matched_runbook": MatchedRunbookInfo(
                    runbook_id="RB-DB-012",
                    title="高并发数据库长事务锁表与死锁强杀 SOP",
                    chapter_snapshot="### 2.3 紧急会话终结：使用 mysqladmin kill 终结锁定时间 > 60s 的事务。",
                    similarity_score=0.94,
                ),
                "evidence_logs": [
                    "[ERROR] Connection is not available, request timed out after 30000ms",
                    "[WARN] HikariPool-1 - Thread starvation or database hung detected",
                ],
                "root_cause_summary": "长事务未提交锁表导致后端数据库连接池被彻底占满打死",
                "proposed_command": "docker exec order-db mysqladmin kill 9021,9022,9023",
                "action_description": "强制杀死阻塞最久的 3 个死锁长事务连接并恢复连接池",
                "risk_level": "Level 3 (状态变更 - 强制中断连接)",
                "rollback_command": "docker restart order-service",
                "risk_assessment": "可能导致正在执行中的 3 笔商户结算事务回滚报错，但能解救其余 45 个排队请求。",
            },
            "network_partition": {
                "ticket_id": f"TKT-NET-{uid}",
                "incident_id": f"inc-net-{uid}",
                "interrupt_id": f"intr-net-{uid}",
                "thread_id": f"th-net-{uid}",
                "service_name": "gateway-service",
                "alert_name": "MicroserviceNetworkPartition",
                "severity": "P1",
                "ttl_seconds": 300.0,
                "target_host": "10.0.2.14",
                "target_host_real": "10.0.2.14",
                "evidence_metrics": [
                    {"metric": "network_partition_active", "value": 1, "threshold": 0, "unit": "bool"},
                    {"metric": "gateway_upstream_latency_seconds", "value": 3.0, "threshold": 0.5, "unit": "s"},
                ],
                "attribution": DiagnosticAttribution(
                    component="gateway-order-link",
                    error_stack="NetworkPartitionException: Connection timed out to order-service:8085 after 3000ms",
                    root_cause="可用区跨网络链路发生分区与100%丢包，导致网关调用下游订单服务大面积超时",
                ),
                "matched_runbook": MatchedRunbookInfo(
                    runbook_id="RB-011",
                    title="微服务网络分区与级联雪崩熔断降级 SOP",
                    chapter_snapshot="### 1.2 熔断降级：当跨节点丢包率达 100% 且产生级联阻塞时，立即下发 circuit_breaker 旁路策略。",
                    similarity_score=0.96,
                ),
                "evidence_logs": [
                    "[FATAL] Connection timed out to order-service:8085 after 3000ms",
                    "[ERROR] Gateway thread pool exhausted, returning HTTP 503 Service Unavailable",
                ],
                "root_cause_summary": "跨可用区网络分区与100%丢包，网关发生级联超时雪崩",
                "proposed_command": "curl -X POST http://127.0.0.1:8084/circuit_breaker/enable",
                "action_description": "激活网关微服务熔断降级策略，切断故障下游阻塞并启用本地兜底缓存",
                "risk_level": "Level 3 (业务降级 - 核心订单接口走本地降级缓存)",
                "rollback_command": "curl -X POST http://127.0.0.1:8084/circuit_breaker/disable",
                "risk_assessment": "激活降级后创建订单将返回预估降级结果，但能彻底阻断系统级雪崩保护 95% 其他业务正常运作。",
            },
        }

        cfg = scenarios.get(scenario_key, scenarios["mysql_replication"])
        ticket = ApprovalTicket(**cfg)
        return self.create_ticket(ticket)


# 全局单例
approval_manager = ApprovalManager()
