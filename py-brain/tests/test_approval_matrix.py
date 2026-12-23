"""
人机协同审批全矩阵 17 项企业级测试套件 (TestApprovalMatrix)
全面覆盖:
  一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-05): Webhook 挂起接收、四维证据链、一键核准、阻断驳回、修改指令覆盖
  二、 业务逻辑交互 (TC-BIZ-01 ~ TC-BIZ-04): 修改指令二次安检、并发乐观锁(CAS)、脱敏还原、链式中断聚合
  三、 边界值与等价类 (TC-EDGE-01 ~ TC-EDGE-04): Webhook 幂等去重、TTL 超期拦截、语法空值边界、超长文本截断
  四、 异常容错与安全 (TC-ERR-01, TC-SEC-01 ~ TC-SEC-04, TC-PERF-01): 引擎回调回滚重试、HMAC防重放、意图指纹防篡改、XSS过滤、RBAC越权、高并发吞吐
"""

import os
import sys
import time
import json
import threading
import unittest
import asyncio
from typing import Dict, Any
from urllib.request import Request, urlopen
from urllib.error import HTTPError

# 确保 py-brain 根目录在 sys.path 中
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent.approval import (
    ApprovalStatus,
    ApprovalAction,
    UserRole,
    ApprovalDecision,
    ApprovalTicket,
    ApprovalManager,
    approval_manager,
    calculate_action_hash,
    SecurityViolationError,
    ConcurrencyConflictError,
    ValidationError,
    PermissionDeniedError,
    ExpiredTicketError,
    verify_webhook_signature,
    generate_webhook_signature,
    WEBHOOK_HMAC_SECRET,
)
from agent.approval.web_server import run_approval_server
from agent.models import TelemetryEvent, IncidentSeverity
from agent.workflows.diagnostics import MultiAgentDiagnosticsWorkflow, IncidentState
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Command


class MockOpsClient:
    """自包含 Mock 客户端"""
    async def sanitize(self, session_id: str, text: str) -> Dict[str, Any]:
        return {"sanitized_text": text}

    async def desanitize(self, session_id: str, text: str) -> Dict[str, Any]:
        return {"desanitized_text": text}

    async def execute_command(self, command: str, execution_id: str, is_dry_run: bool = False):
        class Result:
            stdout = f"Command [{command}] executed successfully"
            stderr = ""
            exit_code = 0
            blocked_by_audit = False
            audit_reason = ""
            command_level = "Level 2"
        return Result()


class TestApprovalMatrix(unittest.IsolatedAsyncioTestCase):
    """人机协同审批 17 项全矩阵测试"""

    def setUp(self):
        approval_manager.reset()

    # ========================================================================
    # 一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-05)
    # ========================================================================

    def test_tc_func_01_webhook_receiving_and_ticket_push(self):
        """TC-FUNC-01: Webhook 接收高危挂起事件与工单实时推送 (3类高危载荷)"""
        server = run_approval_server(port=8101, auto_open=False, seed_initial=False)
        base_url = f"http://127.0.0.1:{server.actual_port}"

        payloads = [
            # 1. MySQL 主从跳过事务
            {
                "event_id": "evt-sql-001",
                "interrupt_id": "intr-sql-001",
                "service_name": "mysql-master",
                "alert_name": "MySQLReplicationLagHigh",
                "severity": "P1",
                "proposed_command": "mysql -e 'SET GLOBAL sql_slave_skip_counter = 1; START SLAVE;'",
            },
            # 2. K8s Pod OOM 缩容重启
            {
                "event_id": "evt-oom-002",
                "interrupt_id": "intr-oom-002",
                "service_name": "payment-gateway",
                "alert_name": "PodOOMKilledHighFrequency",
                "severity": "P1",
                "proposed_command": "kubectl scale deployment payment-gateway --replicas=0",
            },
            # 3. 数据库连接池死锁强杀
            {
                "event_id": "evt-pool-003",
                "interrupt_id": "intr-pool-003",
                "service_name": "order-service",
                "alert_name": "HikariCPConnectionPoolExhausted",
                "severity": "P2",
                "proposed_command": "mysqladmin kill 9021,9022",
            },
        ]

        try:
            for p in payloads:
                body = json.dumps(p).encode("utf-8")
                ts = str(time.time())
                sig = generate_webhook_signature(body, ts)
                req = Request(
                    f"{base_url}/api/webhook/interrupt",
                    data=body,
                    headers={
                        "Content-Type": "application/json",
                        "X-Signature": sig,
                        "X-Timestamp": ts,
                    },
                    method="POST",
                )
                with urlopen(req) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(data["status"], "created")
                    self.assertEqual(data["ticket"]["status"], "pending")

            # 验证控制台列表已聚合 3 张工单
            tickets = approval_manager.list_tickets()
            self.assertEqual(len(tickets), 3)
            # P1 紧急排在前面
            self.assertEqual(tickets[0].severity, "P1")
        finally:
            server.shutdown()

    def test_tc_func_02_multidimensional_evidence_dossier(self):
        """TC-FUNC-02: 多维证据链全景关联展示 (4维证据: 告警源/诊断归因/依据SOP/待执行动作)"""
        ticket = approval_manager.seed_scenario("mysql_replication")

        # 1. 维度一: 告警源 (原始指标与触发时间)
        self.assertGreater(len(ticket.evidence_metrics), 0)
        self.assertTrue(ticket.alert_trigger_time)

        # 2. 维度二: 诊断归因 (堆栈与组件)
        self.assertEqual(ticket.attribution.component, "mysql-storage-engine")
        self.assertIn("1062", ticket.attribution.error_stack)

        # 3. 维度三: 依据预案 (Runbook RAG 快照与得分)
        self.assertIsNotNone(ticket.matched_runbook)
        self.assertEqual(ticket.matched_runbook.runbook_id, "RB-MYSQL-003")
        self.assertGreaterEqual(ticket.matched_runbook.similarity_score, 0.90)

        # 4. 维度四: 待执行动作 (目标主机与自愈指令)
        self.assertEqual(ticket.target_host_real, "10.0.1.88")
        self.assertIn("sql_slave_skip_counter", ticket.proposed_command)

    def test_tc_func_03_approve_wakes_pipeline_and_echoes_stdout(self):
        """TC-FUNC-03: 一键核准 (Approve) 唤醒流水线执行并回显 stdout"""
        ticket = approval_manager.seed_scenario("pool_exhaustion")
        t_id = ticket.ticket_id

        executed_payloads = []
        def fake_engine_callback(p):
            executed_payloads.append(p)

        decision = ApprovalDecision(
            action=ApprovalAction.APPROVE,
            comment="SRE 一键核准放行",
            operator="SRE-Alice",
        )
        updated = approval_manager.submit_decision(
            t_id, decision, engine_resume_callback=fake_engine_callback
        )

        self.assertEqual(updated.status, ApprovalStatus.COMPLETED)
        self.assertEqual(len(executed_payloads), 1)
        self.assertEqual(executed_payloads[0]["type"], "approve")
        self.assertIn("executed successfully", updated.stdout)

    def test_tc_func_04_reject_and_feedback_reason(self):
        """TC-FUNC-04: 阻断驳回 (Reject) 及驳回理由回传 Agent"""
        ticket = approval_manager.seed_scenario("oom_restart")
        t_id = ticket.ticket_id

        executed_payloads = []
        def fake_engine_callback(p):
            executed_payloads.append(p)

        reason = "当前处于大促洪峰，禁止缩容，改用扩容策略"
        decision = ApprovalDecision(
            action=ApprovalAction.REJECT,
            comment=reason,
            operator="SRE-Bob",
        )
        updated = approval_manager.submit_decision(
            t_id, decision, engine_resume_callback=fake_engine_callback
        )

        self.assertEqual(updated.status, ApprovalStatus.REJECTED)
        self.assertEqual(len(executed_payloads), 1)
        self.assertEqual(executed_payloads[0]["type"], "reject")
        self.assertEqual(executed_payloads[0]["message"], reason)

    def test_tc_func_05_modify_command_and_diff_audit(self):
        """TC-FUNC-05: 修改指令放行 (Modify) 与覆盖执行 Diff 审计"""
        ticket = approval_manager.seed_scenario("oom_restart")
        t_id = ticket.ticket_id

        executed_payloads = []
        def fake_engine_callback(p):
            executed_payloads.append(p)

        new_cmd = "kubectl scale deployment payment-gateway --replicas=3"
        decision = ApprovalDecision(
            action=ApprovalAction.MODIFY,
            comment="人工在线修改为扩容至 3 副本",
            modified_command=new_cmd,
            operator="SRE-Charlie",
        )
        updated = approval_manager.submit_decision(
            t_id, decision, engine_resume_callback=fake_engine_callback
        )

        self.assertEqual(updated.status, ApprovalStatus.COMPLETED)
        self.assertEqual(executed_payloads[0]["type"], "edit")
        self.assertEqual(executed_payloads[0]["edited_action"], new_cmd)

        # 验证 Diff 对比记录
        self.assertIsNotNone(updated.diff_original_vs_modified)
        self.assertIn("--replicas=0", updated.diff_original_vs_modified["original"])
        self.assertIn("--replicas=3", updated.diff_original_vs_modified["modified"])

    # ========================================================================
    # 二、 业务逻辑交互测试 (TC-BIZ-01 ~ TC-BIZ-04)
    # ========================================================================

    def test_tc_biz_01_secondary_shell_interceptor_catches_dangerous_modify(self):
        """TC-BIZ-01: 修改指令 (Modify) 触发 Shell 拦截器二次安检"""
        ticket = approval_manager.seed_scenario("oom_restart")
        t_id = ticket.ticket_id

        dangerous_cmds = [
            "kubectl delete ns prod --force",
            "kubectl scale --replicas=1 && rm -rf /*",
            "rm -rf /",
            "dd if=/dev/zero of=/dev/sda",
        ]

        for bad_cmd in dangerous_cmds:
            decision = ApprovalDecision(
                action=ApprovalAction.MODIFY,
                modified_command=bad_cmd,
                operator="SRE-Attacker",
            )
            with self.assertRaises(SecurityViolationError) as ctx:
                approval_manager.submit_decision(t_id, decision)
            self.assertIn("安全红线", str(ctx.exception))

    def test_tc_biz_02_concurrent_approval_optimistic_lock(self):
        """TC-BIZ-02: 多名 SRE 并发审批同一工单冲突防护 (乐观锁 CAS)"""
        ticket = approval_manager.seed_scenario("pool_exhaustion")
        t_id = ticket.ticket_id

        # 用户 A 先审批通过
        dec_a = ApprovalDecision(action=ApprovalAction.APPROVE, operator="User-A")
        updated = approval_manager.submit_decision(t_id, dec_a)
        self.assertEqual(updated.status, ApprovalStatus.APPROVED)

        # 用户 B 稍后尝试驳回
        dec_b = ApprovalDecision(action=ApprovalAction.REJECT, operator="User-B")
        with self.assertRaises(ConcurrencyConflictError) as ctx:
            approval_manager.submit_decision(t_id, dec_b)
        self.assertIn("已被用户", str(ctx.exception))
        self.assertIn("User-A", str(ctx.exception))

    def test_tc_biz_03_desanitized_host_and_masked_secrets(self):
        """TC-BIZ-03: 证据链与待执行指令的脱敏还原与明文二次鉴权"""
        ticket = approval_manager.seed_scenario("mysql_replication")
        t_id = ticket.ticket_id

        # 真实目标 IP 直接展示给 SRE
        self.assertEqual(ticket.target_host_real, "10.0.1.88")

        # 敏感密码二次鉴权查看: 只读权限被拦截
        with self.assertRaises(PermissionDeniedError):
            approval_manager.unmask_secret(t_id, "mysql_root_password", UserRole.VIEWER, "Viewer-1")

        # 高阶 SRE 鉴权通过
        real_pass = approval_manager.unmask_secret(t_id, "mysql_root_password", UserRole.APPROVER, "SRE-Lead")
        self.assertIn("Prod_Password", real_pass)

    def test_tc_biz_04_chained_interrupts_under_same_thread(self):
        """TC-BIZ-04: 同一 thread_id 多阶段连续中断 (Chained Interrupts) 聚合"""
        th_id = "thread-chain-prod-01"

        t1 = ApprovalTicket(
            ticket_id="TKT-CH-1",
            incident_id="inc-chain-1",
            interrupt_id="intr-1",
            thread_id=th_id,
            service_name="mysql-master",
            alert_name="MySQLReplicationLag",
            proposed_command="mysql -e 'SET GLOBAL sql_slave_skip_counter = 1;'",
        )
        approval_manager.create_or_dedup_ticket(t1)

        t2 = ApprovalTicket(
            ticket_id="TKT-CH-2",
            incident_id="inc-chain-1",
            interrupt_id="intr-2",
            thread_id=th_id,
            service_name="mysql-master",
            alert_name="MySQLReplicationLag",
            proposed_command="docker restart mysql-slave",
        )
        approval_manager.create_or_dedup_ticket(t2)

        # 校验两个中断归集在同一 thread_id 索引下
        self.assertEqual(len(approval_manager.thread_index[th_id]), 2)
        # 校验各自独立绑定不同的 interrupt_id
        self.assertEqual(t1.interrupt_id, "intr-1")
        self.assertEqual(t2.interrupt_id, "intr-2")

    # ========================================================================
    # 三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
    # ========================================================================

    def test_tc_edge_01_webhook_idempotency_deduplication(self):
        """TC-EDGE-01: Webhook 重复投递幂等性处理 (At-least-once 容错)"""
        t = ApprovalTicket(
            ticket_id="TKT-IDEMP-01",
            incident_id="inc-idemp",
            interrupt_id="intr-fixed-999",
            service_name="payment-svc",
            alert_name="OOM",
            proposed_command="docker restart pay",
        )
        ticket_1, is_new_1 = approval_manager.create_or_dedup_ticket(t)
        self.assertTrue(is_new_1)

        # 连续发送 2 次相同请求
        ticket_2, is_new_2 = approval_manager.create_or_dedup_ticket(t)
        ticket_3, is_new_3 = approval_manager.create_or_dedup_ticket(t)

        self.assertFalse(is_new_2)
        self.assertFalse(is_new_3)
        self.assertEqual(len(approval_manager.list_tickets()), 1)

    def test_tc_edge_02_expired_ticket_blocks_late_approval(self):
        """TC-EDGE-02: 工单超时过期 (TTL Expired) 后的迟到审批拦截"""
        ticket = ApprovalTicket(
            ticket_id="TKT-EXP-01",
            incident_id="inc-exp",
            service_name="auth-svc",
            alert_name="DiskFull",
            proposed_command="docker system prune -f",
            ttl_seconds=0.05,
        )
        approval_manager.create_ticket(ticket)
        time.sleep(0.08)

        dec = ApprovalDecision(action=ApprovalAction.APPROVE)
        with self.assertRaises(ExpiredTicketError) as ctx:
            approval_manager.submit_decision("TKT-EXP-01", dec)
        self.assertIn("超期失效", str(ctx.exception))

    def test_tc_edge_03_modify_syntax_and_empty_boundary(self):
        """TC-EDGE-03: 修改指令参数语法、未闭合引号与空值边界校验"""
        ticket = approval_manager.seed_scenario("oom_restart")
        t_id = ticket.ticket_id

        # 1. 空指令校验
        with self.assertRaises(ValidationError):
            approval_manager.submit_decision(t_id, ApprovalDecision(action=ApprovalAction.MODIFY, modified_command="  "))

        # 2. 未闭合单引号
        with self.assertRaises(ValidationError) as ctx:
            approval_manager.submit_decision(t_id, ApprovalDecision(action=ApprovalAction.MODIFY, modified_command="mysql -e 'SELECT 1"))
        self.assertIn("未闭合", str(ctx.exception))

        # 3. 未做任何实质改动等价降级为 Approve
        updated = approval_manager.submit_decision(
            t_id, ApprovalDecision(action=ApprovalAction.MODIFY, modified_command=ticket.proposed_command)
        )
        self.assertEqual(updated.status, ApprovalStatus.APPROVED)

    def test_tc_edge_04_max_length_and_zero_width_sanitization(self):
        """TC-EDGE-04: 驳回理由与修改脚本超长字符 (10,000字) 与零宽字符截断"""
        ticket = approval_manager.seed_scenario("pool_exhaustion")
        t_id = ticket.ticket_id

        # 1. 超长文本拦截
        huge_comment = "A" * 10005
        with self.assertRaises(ValidationError) as ctx:
            approval_manager.submit_decision(t_id, ApprovalDecision(action=ApprovalAction.REJECT, comment=huge_comment))
        self.assertIn("超出最大长度", str(ctx.exception))

        # 2. 零宽字符净化
        dirty_comment = "大促高峰期\u200b\u200c严禁重启\ufeff"
        updated = approval_manager.submit_decision(
            t_id, ApprovalDecision(action=ApprovalAction.REJECT, comment=dirty_comment)
        )
        self.assertEqual(updated.decision.comment, "大促高峰期严禁重启")

    # ========================================================================
    # 四、 异常容错、安全性与性能测试 (TC-ERR-01, TC-SEC-01 ~ TC-SEC-04, TC-PERF-01)
    # ========================================================================

    def test_tc_err_01_engine_unreachable_rollback_to_resuming(self):
        """TC-ERR-01: LangGraph 引擎回调不可达时的事务回滚与重试状态"""
        ticket = approval_manager.seed_scenario("pool_exhaustion")
        t_id = ticket.ticket_id

        def failing_engine_callback(p):
            raise ConnectionResetError("LangGraph Checkpointer gRPC connection lost")

        updated = approval_manager.submit_decision(
            t_id,
            ApprovalDecision(action=ApprovalAction.APPROVE),
            engine_resume_callback=failing_engine_callback,
        )

        self.assertEqual(updated.status, ApprovalStatus.RESUMING)
        self.assertTrue(updated.can_retry)
        self.assertIn("gRPC connection lost", updated.resuming_error)

    def test_tc_sec_01_webhook_hmac_and_replay_protection(self):
        """TC-SEC-01: Webhook 接口 HMAC 签名校验与防重放攻击"""
        server = run_approval_server(port=8102, auto_open=False, seed_initial=False)
        base_url = f"http://127.0.0.1:{server.actual_port}"

        body = json.dumps({"service_name": "hacker-svc"}).encode("utf-8")
        try:
            # 1. 伪造或错误签名
            req_bad_sig = Request(
                f"{base_url}/api/webhook/interrupt",
                data=body,
                headers={"Content-Type": "application/json", "X-Signature": "fake-sig-12345", "X-Timestamp": str(time.time())},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req_bad_sig)
            self.assertEqual(ctx.exception.code, 403)

            # 2. 截取 10 分钟前的合法签名请求 (重放攻击)
            old_ts = str(time.time() - 600)
            valid_sig_old = generate_webhook_signature(body, old_ts)
            req_replay = Request(
                f"{base_url}/api/webhook/interrupt",
                data=body,
                headers={"Content-Type": "application/json", "X-Signature": valid_sig_old, "X-Timestamp": old_ts},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req_replay)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            server.shutdown()

    def test_tc_sec_02_action_intent_hash_binding(self):
        """TC-SEC-02: 审批意图哈希绑定 (Action Intent Hash Binding) 防篡改"""
        ticket = approval_manager.seed_scenario("mysql_replication")
        t_id = ticket.ticket_id

        # 攻击者尝试篡改意图指纹
        tampered_hash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        dec = ApprovalDecision(
            action=ApprovalAction.APPROVE,
            action_hash=tampered_hash,
        )

        with self.assertRaises(SecurityViolationError) as ctx:
            approval_manager.submit_decision(t_id, dec)
        self.assertIn("意图指纹不匹配", str(ctx.exception))

    def test_tc_sec_03_stored_xss_protection(self):
        """TC-SEC-03: 证据链日志渲染存储型 XSS 防护"""
        server = run_approval_server(port=8103, auto_open=False, seed_initial=False)
        base_url = f"http://127.0.0.1:{server.actual_port}"

        try:
            # 获取 HTML 页面并检查内置 XSS 转义函数
            with urlopen(f"{base_url}/") as resp:
              html = resp.read().decode("utf-8")
              self.assertIn("escapeHtml", html)
              self.assertIn("&lt;", html)
              self.assertIn("&gt;", html)
        finally:
            server.shutdown()

    def test_tc_sec_04_rbac_role_permission_check(self):
        """TC-SEC-04: RBAC 角色权限越权审批拦截 (Viewer vs Approver)"""
        ticket = approval_manager.seed_scenario("pool_exhaustion")
        t_id = ticket.ticket_id

        # Viewer 越权审批
        dec_viewer = ApprovalDecision(
            action=ApprovalAction.APPROVE,
            operator_role=UserRole.VIEWER,
            operator="Viewer-Dave",
        )
        with self.assertRaises(PermissionDeniedError) as ctx:
            approval_manager.submit_decision(t_id, dec_viewer)
        self.assertIn("权限不足", str(ctx.exception))

    def test_tc_perf_01_storm_high_concurrency_ingestion(self):
        """TC-PERF-01: 机房级故障告警风暴下的 Webhook 洪峰吞吐与 0 丢单"""
        total_events = 200
        threads = []

        def worker(idx):
            t = ApprovalTicket(
                ticket_id=f"TKT-STORM-{idx}",
                incident_id=f"inc-storm-{idx}",
                interrupt_id=f"intr-storm-{idx}",
                service_name=f"svc-{idx % 10}",
                alert_name="HighLoad",
                proposed_command=f"echo restart {idx}",
            )
            approval_manager.create_or_dedup_ticket(t)

        start_time = time.time()
        for i in range(total_events):
            th = threading.Thread(target=worker, args=(i,))
            threads.append(th)
            th.start()

        for th in threads:
            th.join()

        duration = time.time() - start_time
        tickets = approval_manager.list_tickets()
        # 验证 200 个并发高频挂起事件 0 丢单
        self.assertEqual(len(tickets), total_events)
        self.assertLess(duration, 2.0)  # 200 个并发入队耗时远小于 2 秒


if __name__ == "__main__":
    unittest.main()
