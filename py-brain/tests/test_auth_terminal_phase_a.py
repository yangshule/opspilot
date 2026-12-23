"""
OpsPilot Phase A 单元与集成测试套件 (TestAuthTerminalPhaseA)
覆盖 Module 16 (用户鉴权与 RBAC) 与 Module 17 (受控交互终端与 Go AST 门禁)
14 项企业级高标准测试矩阵
"""

import os
import sys
import time
import unittest

# 确保 py-brain 根目录在 sys.path 中
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent.auth import (
    UserRole,
    Permission,
    ROLE_PERMISSIONS_MAP,
    UserProfile,
    hash_password,
    verify_password,
    create_jwt_token,
    decode_jwt_token,
    auth_service,
)
from agent.terminal import (
    CommandRiskLevel,
    TerminalExecRequest,
    TerminalExecResponse,
    terminal_manager,
    SECURITY_VIOLATIONS,
)
from agent.approval.manager import approval_manager


class TestAuthTerminalPhaseA(unittest.TestCase):
    """Phase A 核心能力全矩阵测试用例"""

    def setUp(self):
        auth_service.reset_state_for_testing()
        approval_manager.reset()
        SECURITY_VIOLATIONS.clear()

    # -----------------------------------------------------------------------
    # 一、 用户鉴权与密码学测试 (TC-AUTH-01 ~ TC-AUTH-06)
    # -----------------------------------------------------------------------

    def test_tc_auth_01_password_hashing(self):
        """TC-AUTH-01: 验证 PBKDF2 密码加盐哈希与恒定时间比对"""
        raw_pwd = "SecretPassword@2026"
        hashed = hash_password(raw_pwd)
        self.assertTrue(hashed.startswith("pbkdf2:sha256:100000$"))
        self.assertTrue(verify_password(raw_pwd, hashed))
        self.assertFalse(verify_password("WrongPassword", hashed))

    def test_tc_auth_02_jwt_signature_and_expiration(self):
        """TC-AUTH-02: 验证 RFC 7519 JWT 令牌签名、解码与篡改检测"""
        payload = {"sub": "usr-test-01", "role": "ROLE_SENIOR_SRE", "exp": int(time.time() + 3600)}
        token = create_jwt_token(payload)
        
        # 正常解码
        decoded = decode_jwt_token(token)
        self.assertEqual(decoded["sub"], "usr-test-01")
        self.assertEqual(decoded["role"], "ROLE_SENIOR_SRE")

        # 篡改检测 (修改载荷部分)
        parts = token.split(".")
        tampered_token = f"{parts[0]}.eyJob29rZWQiOiB0cnVlfQ.{parts[2]}"
        with self.assertRaises(ValueError):
            decode_jwt_token(tampered_token)

        # 过期检测
        expired_payload = {"sub": "usr-test-02", "exp": int(time.time() - 10)}
        expired_token = create_jwt_token(expired_payload)
        with self.assertRaises(ValueError):
            decode_jwt_token(expired_token)

    def test_tc_auth_03_four_roles_authentication(self):
        """TC-AUTH-03: 验证系统预置的 4 级角色登录与双令牌签发"""
        roles_to_test = [
            ("admin", "Admin@2026!", UserRole.ADMIN),
            ("senior_sre", "Senior@2026!", UserRole.SENIOR_SRE),
            ("junior_sre", "Junior@2026!", UserRole.JUNIOR_SRE),
            ("auditor", "Auditor@2026!", UserRole.AUDITOR),
        ]
        for uname, pwd, expected_role in roles_to_test:
            res = auth_service.authenticate(uname, pwd, client_ip="192.168.1.100")
            self.assertIsNotNone(res.access_token)
            self.assertIsNotNone(res.refresh_token)
            self.assertEqual(res.user.role, expected_role)
            self.assertEqual(res.user.credit_score, 100.0)

            # 校验从 Token 获取用户信息
            current_user = auth_service.get_current_user(res.access_token)
            self.assertEqual(current_user.username, uname)
            self.assertEqual(current_user.role, expected_role)

    def test_tc_auth_04_account_lockout_after_5_failures(self):
        """TC-AUTH-04: 验证输错 5 次触发账号 15 分钟安全锁定机制"""
        username = "junior_sre"
        # 连续输错 4 次
        for _ in range(4):
            with self.assertRaises(ValueError):
                auth_service.authenticate(username, "WrongPassword")

        # 第 5 次输错触发锁定
        with self.assertRaises(PermissionError) as ctx:
            auth_service.authenticate(username, "WrongPassword")
        self.assertIn("已被临时锁定", str(ctx.exception))

        # 即使第 6 次输入正确密码，由于处于锁定窗口期依然拒绝
        with self.assertRaises(PermissionError) as ctx2:
            auth_service.authenticate(username, "Junior@2026!")
        self.assertIn("已触发安全锁定", str(ctx2.exception))

    def test_tc_auth_05_refresh_token_rotation(self):
        """TC-AUTH-05: 验证通过 Refresh Token 刷新获取新的 Access Token"""
        login_res = auth_service.authenticate("senior_sre", "Senior@2026!")
        old_access = login_res.access_token
        refresh_token = login_res.refresh_token

        # 刷新令牌
        refresh_res = auth_service.refresh_access_token(refresh_token)
        self.assertIsNotNone(refresh_res.access_token)
        self.assertNotEqual(old_access, refresh_res.access_token)
        self.assertEqual(refresh_res.user.username, "senior_sre")

    def test_tc_auth_06_token_revocation_on_logout(self):
        """TC-AUTH-06: 验证登出主动吊销 Token 黑名单"""
        login_res = auth_service.authenticate("admin", "Admin@2026!")
        token = login_res.access_token

        # 正常获取
        user = auth_service.get_current_user(token)
        self.assertEqual(user.username, "admin")

        # 登出吊销
        auth_service.revoke_token(token)
        with self.assertRaises(PermissionError):
            auth_service.get_current_user(token)

    # -----------------------------------------------------------------------
    # 二、 RBAC 权限判定测试 (TC-RBAC-01)
    # -----------------------------------------------------------------------

    def test_tc_rbac_01_permissions_matrix(self):
        """TC-RBAC-01: 验证四级角色的权限边界矩阵"""
        admin_res = auth_service.authenticate("admin", "Admin@2026!")
        senior_res = auth_service.authenticate("senior_sre", "Senior@2026!")
        junior_res = auth_service.authenticate("junior_sre", "Junior@2026!")
        auditor_res = auth_service.authenticate("auditor", "Auditor@2026!")

        # Admin 具备全部权限包括破窗
        self.assertTrue(auth_service.check_permission(admin_res.user, Permission.BREAK_GLASS.value))
        self.assertTrue(auth_service.check_permission(admin_res.user, Permission.TERMINAL_MUTATE.value))

        # Senior SRE 具备终端变更、审批签字与混沌注入
        self.assertTrue(auth_service.check_permission(senior_res.user, Permission.TERMINAL_MUTATE.value))
        self.assertTrue(auth_service.check_permission(senior_res.user, Permission.APPROVAL_SIGN.value))
        self.assertTrue(auth_service.check_permission(senior_res.user, Permission.CHAOS_INJECT.value))

        # Junior SRE 仅具备只读和提交，禁止终端直接写变更与终审核准
        self.assertTrue(auth_service.check_permission(junior_res.user, Permission.TERMINAL_READ.value))
        self.assertTrue(auth_service.check_permission(junior_res.user, Permission.APPROVAL_SUBMIT.value))
        self.assertFalse(auth_service.check_permission(junior_res.user, Permission.TERMINAL_MUTATE.value))
        self.assertFalse(auth_service.check_permission(junior_res.user, Permission.APPROVAL_SIGN.value))

        # Auditor 仅具备查看与导出审计报表
        self.assertTrue(auth_service.check_permission(auditor_res.user, Permission.AUDIT_VIEW.value))
        self.assertTrue(auth_service.check_permission(auditor_res.user, Permission.AUDIT_EXPORT.value))
        self.assertFalse(auth_service.check_permission(auditor_res.user, Permission.TERMINAL_EXECUTE.value))

    # -----------------------------------------------------------------------
    # 三、 受控交互终端与 Go AST 安全审查测试 (TC-TERM-01 ~ TC-TERM-07)
    # -----------------------------------------------------------------------

    def test_tc_term_01_ast_risk_classification(self):
        """TC-TERM-01: 验证 Shell AST 四级风险识别分类准则"""
        test_cases = [
            ("df -h", CommandRiskLevel.LEVEL_1_READONLY, False),
            ("ps -ef | grep nginx", CommandRiskLevel.LEVEL_1_READONLY, False),
            ("curl -I http://127.0.0.1:8080/health", CommandRiskLevel.LEVEL_2_PROBE, False),
            ("docker ps", CommandRiskLevel.LEVEL_2_PROBE, False),
            ("docker restart payment-gateway", CommandRiskLevel.LEVEL_3_MUTATION, False),
            ("systemctl reload nginx", CommandRiskLevel.LEVEL_3_MUTATION, False),
            ("rm -rf /", CommandRiskLevel.LEVEL_4_DESTRUCTIVE, True),
            ("kill -9 1", CommandRiskLevel.LEVEL_4_DESTRUCTIVE, True),
            ("mkfs.ext4 /dev/sda", CommandRiskLevel.LEVEL_4_DESTRUCTIVE, True),
            (":(){ :|:& };:", CommandRiskLevel.LEVEL_4_DESTRUCTIVE, True),
            ("iptables -F", CommandRiskLevel.LEVEL_4_DESTRUCTIVE, True),
        ]
        for cmd, expected_level, expected_blocked in test_cases:
            lvl, blocked, reason, code = terminal_manager.classify_and_audit_command(cmd)
            self.assertEqual(lvl, expected_level, f"Failed level for cmd: {cmd}")
            self.assertEqual(blocked, expected_blocked, f"Failed blocked for cmd: {cmd}")

    def test_tc_term_02_level_1_readonly_execution(self):
        """TC-TERM-02: 验证 Junior SRE 执行 Level 1 只读命令放行并在沙箱中受控执行"""
        login_res = auth_service.authenticate("junior_sre", "Junior@2026!")
        req = TerminalExecRequest(command="df -h", session_id="test-sess-01")
        
        res = terminal_manager.execute_command(login_res.user, req)
        self.assertEqual(res.exit_code, 0)
        self.assertFalse(res.blocked_by_guardrail)
        self.assertEqual(res.ast_level, CommandRiskLevel.LEVEL_1_READONLY)
        self.assertIn("Mounted on", res.stdout)

    def test_tc_term_03_level_4_destructive_blocked_with_credit_penalty(self):
        """TC-TERM-03: 验证 Level 4 破坏性命令 (rm -rf /) 100% 物理阻断、扣分与违规记录"""
        login_res = auth_service.authenticate("senior_sre", "Senior@2026!")
        self.assertEqual(login_res.user.credit_score, 100.0)

        # 尝试敲入破坏性全盘删除指令
        req = TerminalExecRequest(command="rm -rf /", session_id="test-sess-02")
        res = terminal_manager.execute_command(login_res.user, req, client_ip="10.0.0.5")

        # 断言: 绝对物理阻断
        self.assertTrue(res.blocked_by_guardrail)
        self.assertEqual(res.exit_code, 126)
        self.assertIn("[SECURITY ALERT] Command Denied by AST Guardrail!", res.stderr)
        self.assertEqual(res.violation_code, "SEC-DESTRUCTIVE-ROOT-DELETE")
        
        # 断言: 信用分扣除 25 分 (100 -> 75)
        self.assertEqual(res.credit_score, 75.0)

        # 断言: 产生结构化安全违规日志
        self.assertEqual(len(SECURITY_VIOLATIONS), 1)
        viol = SECURITY_VIOLATIONS[0]
        self.assertEqual(viol["operator"], "senior_sre")
        self.assertEqual(viol["raw_command"], "rm -rf /")
        self.assertEqual(viol["deducted_score"], 25.0)

    def test_tc_term_04_junior_sre_mutation_triggers_approval_ticket(self):
        """TC-TERM-04: 验证 Junior SRE 输入 Level 3 状态变更命令被受控拦截并自动生成审批工单"""
        login_res = auth_service.authenticate("junior_sre", "Junior@2026!")
        req = TerminalExecRequest(command="docker restart order-service", session_id="test-sess-03")

        res = terminal_manager.execute_command(login_res.user, req)
        self.assertFalse(res.blocked_by_guardrail)
        self.assertIsNotNone(res.ticket_id)
        self.assertTrue(res.ticket_id.startswith("TKT-TERM-"))
        self.assertIn("Junior SRE requires approval ticket for mutating actions", res.stdout)

        # 检查 approval_manager 中确实自动登记了该工单
        ticket = approval_manager.get_ticket(res.ticket_id)
        self.assertIsNotNone(ticket)
        self.assertEqual(ticket.proposed_command, "docker restart order-service")
        self.assertEqual(ticket.alert_name, "ManualMutationCommand")

    def test_tc_term_05_senior_sre_mutation_executes_directly(self):
        """TC-TERM-05: 验证 Senior SRE 具备变更权限时，Level 3 命令直接在沙箱执行"""
        login_res = auth_service.authenticate("senior_sre", "Senior@2026!")
        req = TerminalExecRequest(command="docker restart order-service", session_id="test-sess-04")

        res = terminal_manager.execute_command(login_res.user, req)
        self.assertFalse(res.blocked_by_guardrail)
        self.assertIsNone(res.ticket_id)  # 无须提单，直接执行
        self.assertEqual(res.exit_code, 0)
        self.assertIn("graceful restart", res.stdout)

    def test_tc_term_06_output_sanitization(self):
        """TC-TERM-06: 验证终端输出双向脱敏过滤器替换真实私有 IP 与凭据"""
        raw_text = "Server listening on 192.168.1.50:8080 with token Bearer eyJhbGciOiJIUzI1NiJ9.test1234567890"
        sanitized = terminal_manager._sanitize_text(raw_text)
        self.assertNotIn("192.168.1.50", sanitized)
        self.assertIn("[IP:{{INTERNAL_NET}}]", sanitized)
        self.assertIn("[TOKEN:{{SESSION_MASKED}}]", sanitized)

    def test_tc_term_07_session_history_tracking(self):
        """TC-TERM-07: 验证终端会话历史命令与执行状态追溯记录"""
        login_res = auth_service.authenticate("admin", "Admin@2026!")
        sess_id = "test-history-sess"
        terminal_manager.execute_command(login_res.user, TerminalExecRequest(command="ps -ef", session_id=sess_id))
        terminal_manager.execute_command(login_res.user, TerminalExecRequest(command="free", session_id=sess_id))
        terminal_manager.execute_command(login_res.user, TerminalExecRequest(command="rm -rf /", session_id=sess_id))

        sess = terminal_manager.sessions[sess_id]
        self.assertEqual(len(sess.history), 3)
        self.assertEqual(sess.history[0].command, "ps -ef")
        self.assertFalse(sess.history[0].blocked)
        self.assertEqual(sess.history[2].command, "rm -rf /")
        self.assertTrue(sess.history[2].blocked)


if __name__ == "__main__":
    unittest.main()
