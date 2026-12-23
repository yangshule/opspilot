import asyncio
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.client import OpsDaemonClient
from agent.workflows.diagnostics import DiagnosticWorkflowBuilder, IncidentState
from agent.models import TelemetryEvent, IncidentSeverity

DAEMON_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "go-core",
    "bin",
    "ops-daemon.exe" if sys.platform == "win32" else "ops-daemon",
)

class TestEndToEndIntegration(unittest.IsolatedAsyncioTestCase):
    """Go 守护进程与 Python 诊断工作流端到端联动测试 (基于标准库 unittest)"""

    async def asyncSetUp(self):
        if not os.path.exists(DAEMON_BIN):
            self.skipTest(f"Ops-Daemon binary not found at {DAEMON_BIN}")

        # 启动 Go ops-daemon 子进程
        self.proc = subprocess.Popen(
            [DAEMON_BIN, "-port", "50059"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.client = OpsDaemonClient(base_url="http://127.0.0.1:50059", timeout=5.0)

        # 等待服务健康探针就绪
        is_ready = False
        for _ in range(20):
            if await self.client.is_healthy():
                is_ready = True
                break
            await asyncio.sleep(0.3)
        self.assertTrue(is_ready, "Go ops-daemon failed to become healthy within timeout")

    async def asyncTearDown(self):
        if hasattr(self, "proc") and self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    async def test_sanitize_and_desanitize(self):
        """测试敏感数据脱敏与还原"""
        sess_id = "integ-sess-1"
        raw_text = "Cluster host 172.16.0.4 using sk-proj-1234567890abcdef123 password='MyDatabasePass!'"
        san_res = await self.client.sanitize(sess_id, raw_text)
        san_text = san_res["sanitized_text"]
        
        self.assertNotIn("172.16.0.4", san_text)
        self.assertNotIn("sk-proj-1234567890abcdef123", san_text)
        self.assertTrue("__IP_" in san_text or "{{V_IP_" in san_text)

        restored = await self.client.desanitize(sess_id, san_text)
        self.assertIn("172.16.0.4", restored)
        self.assertIn("sk-proj-1234567890abcdef123", restored)

    async def test_guardrail_blocking(self):
        """测试高危命令拦截"""
        danger_res = await self.client.execute_command(
            command="rm -rf /",
            execution_id="danger-test-1",
            is_dry_run=False,
        )
        self.assertTrue(danger_res.blocked_by_audit)
        self.assertEqual(danger_res.exit_code, 126)
        self.assertIn("禁止删除系统关键路径", danger_res.audit_reason)

    async def test_safe_command_execution(self):
        """测试安全命令放行与执行"""
        safe_res = await self.client.execute_command(
            command="echo ops-daemon-ok",
            execution_id="safe-test-1",
            is_dry_run=False,
        )
        self.assertFalse(safe_res.blocked_by_audit)
        self.assertEqual(safe_res.exit_code, 0)
        self.assertIn("ops-daemon-ok", safe_res.stdout)

    async def test_workflow_dry_run_with_daemon(self):
        """测试 LangGraph 诊断流联动 Go 守护进程进行 Dry-run 预演"""
        builder = DiagnosticWorkflowBuilder(client=self.client)
        graph = builder.build_graph()

        event = TelemetryEvent(
            incident_id="integ-inc-01",
            service_name="payment-svc",
            alert_name="HighMemoryUsage",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-13T12:00:00Z",
            raw_logs="kernel: Out of memory: Kill process 1234 (payment-svc)",
            metrics={"memory_usage_percent": 95.0, "error_rate": 0.08},
        )

        initial_state: IncidentState = {
            "session_id": "integ-sess-2",
            "event": event,
            "sanitized_logs": "",
            "is_false_alarm": False,
            "evidence_list": [],
            "rca_report": None,
            "remediation_plan": None,
            "dry_run_passed": False,
            "dry_run_logs": [],
            "audit_blocked_reasons": [],
        }

        final_state = await graph.ainvoke(initial_state)

        self.assertTrue(final_state["dry_run_passed"])
        self.assertGreaterEqual(len(final_state["evidence_list"]), 1)
        self.assertIn("内存泄漏", final_state["rca_report"].primary_fault)
        self.assertTrue(any("预演通过" in log for log in final_state["dry_run_logs"]))

if __name__ == "__main__":
    unittest.main()
