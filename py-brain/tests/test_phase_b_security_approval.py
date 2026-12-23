"""
OpsPilot Phase B 单元与业务逻辑测试套件 (TestPhaseBSecurityApproval)
覆盖 Module 18 (高危拦截统计、信用画像与半衰期恢复) 与 Module 19 (爆炸半径智能量化与双人复核审批)
13 项高标准企业级测试矩阵
"""

import os
import sys
import time
import unittest

# 确保 py-brain 根目录在 sys.path 中
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent.auth import auth_service, UserRole
from agent.security import (
    security_analytics_engine,
    OperatorSecurityStatus,
    ViolationSeverity,
    HALF_LIFE_SECONDS,
)
from agent.approval import (
    ApprovalTicket,
    ApprovalStatus,
    approval_manager,
    PermissionDeniedError,
    ValidationError,
    BlastRadiusCalculator,
    BlastRadiusLevel,
)
from agent.terminal import (
    TerminalExecRequest,
    terminal_manager,
)


class TestPhaseBSecurityApproval(unittest.TestCase):
    """Phase B 核心功能全矩阵测试"""

    def setUp(self):
        auth_service.reset_state_for_testing()
        security_analytics_engine.reset_state_for_testing()
        approval_manager.reset()

    # -----------------------------------------------------------------------
    # 一、 Module 18: 安全画像、信用分半衰期与熔断测试 (TC-SEC-PROF-01 ~ 05)
    # -----------------------------------------------------------------------

    def test_tc_sec_prof_01_record_violations_and_deduct_scores(self):
        """TC-SEC-PROF-01: 验证违规事件结构化记录与信用分实时扣减"""
        event = security_analytics_engine.record_violation(
            operator="senior_sre",
            operator_role="ROLE_SENIOR_SRE",
            client_ip="192.168.1.10",
            raw_command="rm -rf /",
            rule_desc="检测到根路径递归删除",
            violation_code="SEC-DESTRUCTIVE-ROOT-DELETE",
            deducted_score=25.0,
        )
        self.assertEqual(event.operator, "senior_sre")
        self.assertEqual(event.current_credit_score, 75.0)
        self.assertEqual(len(security_analytics_engine.violations), 1)

        # 检查画像中的状态变更为 RESTRICTED (75 分属于 60-84 受限区间)
        profile = security_analytics_engine.get_operator_profile("senior_sre")
        self.assertEqual(profile.credit_score, 75.0)
        self.assertEqual(profile.security_status, OperatorSecurityStatus.RESTRICTED)
        self.assertEqual(profile.total_violations_blocked, 1)

    def test_tc_sec_prof_02_half_life_recovery_math_model(self):
        """TC-SEC-PROF-02: 验证信用分半衰期平滑恢复数学公式 S(t) = 100 - (100 - S_min) * e^(-lambda * t)"""
        now = time.time()
        # 初始扣分至 60 分 (penalty = 40)
        security_analytics_engine.record_violation(
            operator="junior_sre",
            operator_role="ROLE_JUNIOR_SRE",
            client_ip="10.0.0.1",
            raw_command="rm -rf /*",
            rule_desc="通配删除",
            violation_code="SEC-DESTRUCTIVE-WILDCARD",
            deducted_score=40.0,
        )
        profile = security_analytics_engine.get_operator_profile("junior_sre")
        self.assertEqual(profile.credit_score, 60.0)

        # 模拟经过一个半衰期 (7 天后)
        future_7_days = now + HALF_LIFE_SECONDS
        recovered_score = security_analytics_engine.compute_recovered_credit_score("junior_sre", now=future_7_days)
        
        # 初始差距为 40 分，经过 1 个半衰期应恢复 20 分，收敛到 80 分
        self.assertAlmostEqual(recovered_score, 80.0, delta=0.5)

        # 模拟经过两个半衰期 (14 天后)
        future_14_days = now + 2 * HALF_LIFE_SECONDS
        recovered_score_14 = security_analytics_engine.compute_recovered_credit_score("junior_sre", now=future_14_days)
        # 应恢复 40 * (1 - 0.25) = 30 分，收敛到 90 分
        self.assertAlmostEqual(recovered_score_14, 90.0, delta=0.5)

    def test_tc_sec_prof_03_circuit_breaker_locking_terminal(self):
        """TC-SEC-PROF-03: 验证操作员信用分跌破 60 分触发 CIRCUIT_BROKEN 状态并强制锁定终端"""
        # 连续两次高危扣分 (25 + 25 = 50，100 -> 50)
        security_analytics_engine.record_violation(
            operator="senior_sre",
            operator_role="ROLE_SENIOR_SRE",
            client_ip="10.0.0.2",
            raw_command="rm -rf /",
            rule_desc="根删除",
            violation_code="SEC-DESTRUCTIVE-ROOT-DELETE",
            deducted_score=25.0,
        )
        security_analytics_engine.record_violation(
            operator="senior_sre",
            operator_role="ROLE_SENIOR_SRE",
            client_ip="10.0.0.2",
            raw_command="mkfs.ext4 /dev/sda",
            rule_desc="格式化磁盘",
            violation_code="SEC-DISK-FORMAT",
            deducted_score=25.0,
        )

        profile = security_analytics_engine.get_operator_profile("senior_sre")
        self.assertEqual(profile.credit_score, 50.0)
        self.assertEqual(profile.security_status, OperatorSecurityStatus.CIRCUIT_BROKEN)
        self.assertTrue(security_analytics_engine.is_operator_circuit_broken("senior_sre"))

        # 此时尝试在终端敲入任何命令 (哪怕只读 ps -ef) 均被熔断拦截
        login_res = auth_service.authenticate("senior_sre", "Senior@2026!")
        term_res = terminal_manager.execute_command(
            user=login_res.user,
            request=TerminalExecRequest(command="ps -ef", session_id="broken-sess"),
        )
        self.assertTrue(term_res.blocked_by_guardrail)
        self.assertEqual(term_res.exit_code, 126)
        self.assertIn("SECURITY CIRCUIT BROKEN", term_res.stderr)
        self.assertEqual(term_res.violation_code, "SEC-CIRCUIT-BROKEN")

    def test_tc_sec_prof_04_analytics_summary_metrics(self):
        """TC-SEC-PROF-04: 验证全局安全态势大盘指标 (阻断率、Top 违规者、规则分布)"""
        # 模拟执行 10 次命令，其中 2 次被阻断
        security_analytics_engine.record_command_execution("admin")
        security_analytics_engine.record_command_execution("senior_sre")
        security_analytics_engine.record_command_execution("junior_sre")

        security_analytics_engine.record_violation(
            operator="junior_sre",
            operator_role="ROLE_JUNIOR_SRE",
            client_ip="10.0.0.3",
            raw_command="kill -9 1",
            rule_desc="杀根进程",
            violation_code="SEC-KILL-INIT-PROCESS",
            deducted_score=25.0,
        )
        security_analytics_engine.record_violation(
            operator="junior_sre",
            operator_role="ROLE_JUNIOR_SRE",
            client_ip="10.0.0.3",
            raw_command="iptables -F",
            rule_desc="清空防火墙",
            violation_code="SEC-FIREWALL-FLUSH",
            deducted_score=25.0,
        )

        summary = security_analytics_engine.get_analytics_summary()
        self.assertEqual(summary.today_blocks, 2)
        self.assertTrue(summary.block_rate > 0.0)
        self.assertIn("SEC-KILL-INIT-PROCESS", summary.violation_types_distribution)
        self.assertIn("SEC-FIREWALL-FLUSH", summary.violation_types_distribution)
        self.assertEqual(len(summary.top_violators), 1)
        self.assertEqual(summary.top_violators[0]["username"], "junior_sre")
        self.assertEqual(summary.top_violators[0]["blocked_count"], 2)

    def test_tc_sec_prof_05_soc_compliance_report_export(self):
        """TC-SEC-PROF-05: 验证企业级 SOC / ISO27001 审计报告导出结构完整性"""
        report = security_analytics_engine.export_soc_report()
        self.assertTrue(report["report_id"].startswith("SOC-AUDIT-"))
        self.assertIn("summary", report)
        self.assertIn("operator_profiles", report)
        self.assertIn("compliance_status", report)
        self.assertTrue(report["audit_hash"].startswith("sha256:"))

    # -----------------------------------------------------------------------
    # 二、 Module 19: 爆炸半径量化与多级分层审批 (TC-BLAST-01 ~ 03)
    # -----------------------------------------------------------------------

    def test_tc_blast_01_edge_service_low_impact(self):
        """TC-BLAST-01: 验证边缘单 Pod 弱依赖服务计算得出 Level-1 (Low) 评级"""
        assessment = BlastRadiusCalculator.calculate(
            service_name="custom-worker-pod",
            proposed_command="cat /tmp/status",
            custom_qps=50.0,
            affected_replicas_count=1,
        )
        self.assertTrue(assessment.score < 50.0)
        self.assertFalse(assessment.is_stateful)
        self.assertFalse(assessment.requires_two_person)

    def test_tc_blast_02_core_service_high_impact_requires_two_person(self):
        """TC-BLAST-02: 验证核心微服务 (payment-gateway) 触发 Level-3 (High) 与双人强制复核"""
        assessment = BlastRadiusCalculator.calculate(
            service_name="payment-gateway",
            proposed_command="kubectl rollout restart deployment/payment-gateway",
            custom_qps=3800.0,
            affected_replicas_count=3,
        )
        self.assertTrue(assessment.score >= 50.0)
        self.assertEqual(assessment.level, BlastRadiusLevel.LEVEL_3_HIGH)
        self.assertTrue(assessment.requires_two_person)
        self.assertTrue(assessment.requires_preflight_snapshot)
        self.assertIn("强制触发双人复核", assessment.summary)

    def test_tc_blast_03_stateful_database_critical_impact(self):
        """TC-BLAST-03: 验证有状态数据库 (mysql-master) 变更触发 Level-4 (Critical)"""
        assessment = BlastRadiusCalculator.calculate(
            service_name="mysql-master",
            proposed_command="docker stop mysql-master",
            custom_qps=1800.0,
            affected_replicas_count=1,
        )
        self.assertTrue(assessment.score >= 70.0)
        self.assertTrue(assessment.is_stateful)
        self.assertTrue(assessment.requires_two_person)
        self.assertTrue(assessment.requires_preflight_snapshot)

    # -----------------------------------------------------------------------
    # 三、 Module 19: 双人复核签名链与 P0 破窗协议测试 (TC-TWO-PERSON-01 ~ 03, TC-BREAK-GLASS-01 ~ 02)
    # -----------------------------------------------------------------------

    def test_tc_two_person_01_stage_1_signing(self):
        """TC-TWO-PERSON-01: 验证一级审批人签名后，工单流转为 PENDING_REVIEW_2 (待二级复核)"""
        ticket = ApprovalTicket(
            ticket_id="TKT-TWO-01",
            incident_id="inc-test-01",
            service_name="payment-gateway",
            alert_name="HighLatencySpike",
            proposed_command="kubectl rollout restart deployment/payment-gateway",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        # Senior SRE 1 提交一级签名
        updated_ticket, fully_approved = approval_manager.submit_two_person_sign(
            ticket_id="TKT-TWO-01",
            operator="senior_sre",
            role="ROLE_SENIOR_SRE",
            comment="一级审批确认故障影响面并签字",
        )
        self.assertFalse(fully_approved)
        self.assertEqual(updated_ticket.status, ApprovalStatus.PENDING_REVIEW_2)
        self.assertEqual(len(updated_ticket.signatures), 1)
        self.assertEqual(updated_ticket.signatures[0]["stage"], "sign_1")
        self.assertEqual(updated_ticket.signatures[0]["operator"], "senior_sre")

    def test_tc_two_person_02_self_approval_prevented_by_two_person_rule(self):
        """TC-TWO-PERSON-02: 验证双人复核安全红线: 严禁首位审批人自审自批 (signer_1 != signer_2)"""
        ticket = ApprovalTicket(
            ticket_id="TKT-TWO-02",
            incident_id="inc-test-02",
            service_name="order-service",
            alert_name="OOMKilled",
            proposed_command="docker restart order-service",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        # Senior SRE 1 签字
        approval_manager.submit_two_person_sign(
            ticket_id="TKT-TWO-02",
            operator="senior_sre",
            role="ROLE_SENIOR_SRE",
        )

        # 尝试由同一人 senior_sre 提交第二阶段复核 -> 必须抛出 PermissionDeniedError
        with self.assertRaises(PermissionDeniedError) as ctx:
            approval_manager.submit_two_person_sign(
                ticket_id="TKT-TWO-02",
                operator="senior_sre",
                role="ROLE_SENIOR_SRE",
                comment="尝试自审自批",
            )
        self.assertIn("禁止首位审批人自审自批", str(ctx.exception))

    def test_tc_two_person_03_independent_second_signer_approves(self):
        """TC-TWO-PERSON-03: 验证第二位独立审批人 (admin) 签名通过，工单流转为 APPROVED"""
        ticket = ApprovalTicket(
            ticket_id="TKT-TWO-03",
            incident_id="inc-test-03",
            service_name="order-service",
            alert_name="OOMKilled",
            proposed_command="docker restart order-service",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        # 签名 1: senior_sre
        approval_manager.submit_two_person_sign(
            ticket_id="TKT-TWO-03",
            operator="senior_sre",
            role="ROLE_SENIOR_SRE",
        )

        # 签名 2: admin (独立第二人)
        updated_ticket, fully_approved = approval_manager.submit_two_person_sign(
            ticket_id="TKT-TWO-03",
            operator="admin",
            role="ROLE_ADMIN",
            comment="系统管理员完成二级独立复核",
        )
        self.assertTrue(fully_approved)
        self.assertEqual(updated_ticket.status, ApprovalStatus.APPROVED)
        self.assertEqual(len(updated_ticket.signatures), 2)
        self.assertEqual(updated_ticket.signatures[1]["stage"], "sign_2")
        self.assertEqual(updated_ticket.signatures[1]["operator"], "admin")

    def test_tc_two_person_04_peer_senior_sre_approves(self):
        """TC-TWO-PERSON-04: 验证第二位独立审批人也可为同级资深 SRE (sre_lead)，无需强依赖 admin"""
        ticket = ApprovalTicket(
            ticket_id="TKT-TWO-04",
            incident_id="inc-test-04",
            service_name="payment-gateway",
            alert_name="HighLatencySpike",
            proposed_command="kubectl rollout restart deployment/payment-gateway",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        # 阶段 1: senior_sre
        approval_manager.submit_two_person_sign(
            ticket_id="TKT-TWO-04",
            operator="senior_sre",
            role="ROLE_SENIOR_SRE",
        )

        # 阶段 2: sre_lead (同级资深 SRE 二审放行)
        updated_ticket, fully_approved = approval_manager.submit_two_person_sign(
            ticket_id="TKT-TWO-04",
            operator="sre_lead",
            role="ROLE_SENIOR_SRE",
            comment="SRE Lead 架构师完成二级同行独立复核",
        )
        self.assertTrue(fully_approved)
        self.assertEqual(updated_ticket.status, ApprovalStatus.APPROVED)
        self.assertEqual(len(updated_ticket.signatures), 2)
        self.assertEqual(updated_ticket.signatures[1]["operator"], "sre_lead")

    def test_tc_break_glass_01_admin_emergency_execution(self):
        """TC-BREAK-GLASS-01: 验证 P0 极端紧急故障下 Admin 触发破窗协议执行"""
        ticket = ApprovalTicket(
            ticket_id="TKT-BREAK-01",
            incident_id="inc-p0-disaster",
            service_name="nginx-gateway",
            alert_name="GlobalCascadePartition503",
            proposed_command="systemctl reload nginx",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        def mock_sandbox(cmd, service_name):
            return {"exit_code": 0, "stdout": "Break-glass emergency execution completed."}

        res_ticket = approval_manager.trigger_break_glass(
            ticket_id="TKT-BREAK-01",
            operator="admin",
            role="ROLE_ADMIN",
            break_glass_key="BREAK_GLASS_PROD_EMERGENCY_2026",
            justification="P0 骨干网络级联超时雪崩，审批人离线，按应急预案执行破窗自愈",
            sandbox_dispatch_fn=mock_sandbox,
        )
        self.assertEqual(res_ticket.status, ApprovalStatus.COMPLETED)
        self.assertIsNotNone(res_ticket.break_glass_info)
        self.assertEqual(res_ticket.break_glass_info["emergency_code"], "P0-EMERGENCY-OVERRIDE")
        self.assertIn("Break-glass emergency execution", res_ticket.stdout)

    def test_tc_break_glass_02_unauthorized_key_or_role_rejected(self):
        """TC-BREAK-GLASS-02: 验证伪造密钥或非 Admin 角色尝试破窗被坚决阻断"""
        ticket = ApprovalTicket(
            ticket_id="TKT-BREAK-02",
            incident_id="inc-test-05",
            service_name="order-service",
            alert_name="HighLatency",
            proposed_command="docker restart order-service",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        # 1. 错误密钥
        with self.assertRaises(PermissionDeniedError) as ctx1:
            approval_manager.trigger_break_glass(
                ticket_id="TKT-BREAK-02",
                operator="admin",
                role="ROLE_ADMIN",
                break_glass_key="WRONG_KEY",
                justification="Emergency",
            )
        self.assertIn("密钥验证失败", str(ctx1.exception))

        # 2. 非 Admin 角色 (Junior SRE 试图破窗)
        with self.assertRaises(PermissionDeniedError) as ctx2:
            approval_manager.trigger_break_glass(
                ticket_id="TKT-BREAK-02",
                operator="junior_sre",
                role="ROLE_JUNIOR_SRE",
                break_glass_key="BREAK_GLASS_PROD_EMERGENCY_2026",
                justification="Emergency",
            )
        self.assertIn("权限拒绝", str(ctx2.exception))


if __name__ == "__main__":
    unittest.main()
