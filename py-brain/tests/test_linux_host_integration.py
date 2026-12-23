"""
Linux 主机接入模块第 1 批次单元测试 (Batch 1 Tests)
验证：遥测/端口/Systemd/Docker 解析、日志防注入、密码脱敏、AST 高危前置阻断、Mock SSH 执行与管理器 CRUD。
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PY_BRAIN_DIR = os.path.dirname(CURRENT_DIR)
if PY_BRAIN_DIR not in sys.path:
    sys.path.insert(0, PY_BRAIN_DIR)

from agent.hosts.models import LinuxHostConfig
from agent.hosts.connector import (
    LinuxSSHConnector,
    parse_telemetry_output,
    parse_log_lines,
)
from agent.hosts.manager import LinuxHostManager

SAMPLE_TELEMETRY = """
===HOSTNAME===
ubuntu-ops-vm
===OS_INFO===
Ubuntu 24.04 LTS
===KERNEL===
6.8.0-45-generic
===UPTIME===
3650.42
===CORES===
4
===CPU_STAT===
cpu  1000 100 300 8000 50 0 50 0 0 0
cpu  1100 100 350 8300 50 0 50 0 0 0
===MEMINFO===
MemTotal:        8192000 kB
MemAvailable:    4096000 kB
===DISK_ROOT===
/dev/sda1 53687091200 21474836480 32212254720 40% /
===LOADAVG===
0.42 0.38 0.25 1/180 1234
===TCP_ESTAB===
27
===PROCS===
1024 www-data 12.5 3.1 131072 nginx
2048 mysql 8.0 15.2 524288 mysqld
===SYSTEMD===
nginx.service loaded active running A high performance web server
mysql.service loaded active running MySQL Community Server
===DOCKER===
a1b2c3d4|redis-cache|redis:7-alpine|Up 3 hours|0.0.0.0:6379->6379/tcp
===PORTS===
LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1024,fd=6))
LISTEN 0 128 127.0.0.1:3306 0.0.0.0:* users:(("mysqld",pid=2048,fd=21))
"""


class TestLinuxHostIntegration(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.storage_file = os.path.join(self._tmp.name, "hosts.json")
        self.mgr = LinuxHostManager(storage_path=self.storage_file)

    def tearDown(self):
        self._tmp.cleanup()

    def test_parse_telemetry_ports_systemd_docker(self):
        snap = parse_telemetry_output(SAMPLE_TELEMETRY, "linux-test")
        self.assertEqual(snap.hostname, "ubuntu-ops-vm")
        self.assertEqual(snap.cpu_cores, 4)
        self.assertEqual(snap.cpu_pct, 33.3)
        self.assertEqual(snap.mem_pct, 50.0)
        self.assertEqual(snap.disk_pct, 40.0)
        self.assertEqual(snap.tcp_established, 27)
        self.assertEqual(len(snap.processes), 2)
        self.assertEqual(snap.processes[0].command, "nginx")
        self.assertEqual(len(snap.systemd_units), 2)
        self.assertEqual(snap.systemd_units[0].unit, "nginx.service")
        self.assertEqual(len(snap.docker_containers), 1)
        self.assertEqual(snap.docker_containers[0].name, "redis-cache")
        self.assertEqual(len(snap.listening_ports), 2)
        self.assertEqual(snap.listening_ports[0].port, 80)
        self.assertEqual(snap.listening_ports[1].process, "mysqld")

    def test_log_injection_and_parsing(self):
        conn = LinuxSSHConnector()
        with self.assertRaises(ValueError):
            conn.build_log_command(source="journalctl", lines=50, unit="nginx; rm -rf /")
        cmd = conn.build_log_command(source="journalctl", lines=999, unit="nginx.service")
        self.assertIn("-n 500", cmd)
        self.assertIn("-u nginx.service", cmd)
        raw_logs = "2026-12-08T10:00:00+08:00 vm nginx[1024]: error upstream timed out\n2026-12-08T10:01:00+08:00 vm sshd[50]: Accepted publickey\n"
        parsed = parse_log_lines(raw_logs, source="journalctl", host_label="vm1")
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["level"], "ERROR")
        self.assertEqual(parsed[1]["level"], "INFO")

    def test_password_masking_and_crud(self):
        host = self.mgr.upsert_host({"host_id": "vm-1", "name": "Test-VM", "ip": "192.168.10.20", "password": "SuperSecretPassword!"})
        safe = host.to_safe_dict()
        self.assertNotIn("password", safe)
        self.assertTrue(safe["has_password"])
        with open(self.storage_file, "r", encoding="utf-8") as f:
            disk_raw = f.read()
        self.assertNotIn("SuperSecretPassword!", disk_raw)
        self.mgr.set_active_host("vm-1")
        self.assertEqual(self.mgr.get_active_host_id(), "vm-1")
        self.assertTrue(self.mgr.delete_host("vm-1"))
        self.assertIsNone(self.mgr.get_active_host())

    def test_ast_blocks_destructive_before_ssh(self):
        self.mgr.upsert_host({"host_id": "vm-sec", "name": "Sec-VM", "ip": "10.0.0.5"})
        self.mgr._connector.exec_command = MagicMock(return_value={"exit_code": 0, "stdout": "ok", "stderr": "", "duration_ms": 5})
        for bad_cmd in ("rm -rf /", "mkfs.ext4 /dev/sda", "kill -9 1"):
            res = self.mgr.execute_audited_command("vm-sec", bad_cmd)
            self.assertTrue(res.blocked_by_audit, msg=f"Failed to block: {bad_cmd}")
            self.assertEqual(res.exit_code, 126)
        self.mgr._connector.exec_command.assert_not_called()

    def test_safe_ssh_execution_mocked(self):
        self.mgr.upsert_host({"host_id": "vm-ok", "name": "OK-VM", "ip": "10.0.0.6"})
        self.mgr._connector.exec_command = MagicMock(return_value={"exit_code": 0, "stdout": "ubuntu-vm\n", "stderr": "", "duration_ms": 12})
        res = self.mgr.execute_audited_command("vm-ok", "hostname")
        self.assertFalse(res.blocked_by_audit)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout.strip(), "ubuntu-vm")
        self.mgr._connector.exec_command.assert_called_once()

    def test_ssh_exception_handled_cleanly(self):
        self.mgr.upsert_host({"host_id": "vm-err", "name": "Err-VM", "ip": "10.0.0.9"})
        self.mgr._connector.exec_command = MagicMock(side_effect=RuntimeError("SSH connection timed out"))
        res = self.mgr.execute_audited_command("vm-err", "uname -a")
        self.assertFalse(res.blocked_by_audit)
        self.assertEqual(res.exit_code, 255)
        self.assertIn("LINUX_EXEC_ERROR", res.stderr)
        self.assertIn("timed out", res.stderr)


class TestLinuxHostBatch2(unittest.TestCase):
    """第 2 批次集成测试：微服务自动同步、HTTP /api/hosts 链路与 Copilot 上下文"""

    def test_governance_linux_sync_and_audited_restart(self):
        from agent.hosts import linux_host_manager
        from agent.services.governance import ServiceGovernanceEngine

        orig_hosts = dict(linux_host_manager._hosts)
        orig_active = linux_host_manager._active_host_id
        orig_cache = dict(linux_host_manager._telemetry_cache)
        orig_exec = linux_host_manager._connector.exec_command
        try:
            host = linux_host_manager.upsert_host({"host_id": "vm-gov", "name": "Gov-VM", "ip": "10.10.10.2"})
            linux_host_manager._connector.exec_command = MagicMock(
                return_value={"exit_code": 0, "stdout": SAMPLE_TELEMETRY, "stderr": "", "duration_ms": 10}
            )
            linux_host_manager.set_active_host("vm-gov")
            linux_host_manager.collect_host_telemetry("vm-gov", force=True)

            gov = ServiceGovernanceEngine()
            status = gov.sync_live_runtime()
            self.assertEqual(status["mode"], "linux_live")
            self.assertIn("linux-host", gov.services)
            self.assertIn("nginx.service", gov.services)
            self.assertIn("redis-cache", gov.services)

            restart_res = gov.restart_service("nginx.service")
            self.assertTrue(restart_res["success"])
            last_cmd = linux_host_manager._connector.exec_command.call_args[0][1]
            self.assertEqual(last_cmd, "systemctl restart nginx.service")

            # Deactivate -> restore 7 default services
            linux_host_manager.set_active_host(None)
            gov.sync_live_runtime()
            self.assertIn("payment-gateway", gov.services)
            self.assertNotIn("linux-host", gov.services)
        finally:
            linux_host_manager._hosts = orig_hosts
            linux_host_manager._active_host_id = orig_active
            linux_host_manager._telemetry_cache = orig_cache
            linux_host_manager._connector.exec_command = orig_exec
            linux_host_manager.delete_host("vm-gov")

    def test_copilot_receives_linux_telemetry(self):
        import asyncio
        from web.copilot_engine import CopilotEngine

        snap = parse_telemetry_output(SAMPLE_TELEMETRY, "vm-copilot").model_dump()
        engine = CopilotEngine(llm_client=None, retriever=None)
        res = asyncio.run(engine.chat("查看当前 Linux 主机 CPU 和内存水位", [], linux_telemetry=snap))
        tools = [t["tool"] for t in res.get("tool_calls", [])]
        self.assertIn("query_linux_host_telemetry", tools)
        self.assertIn("ubuntu-ops-vm", res["reply"])

    def test_linux_host_diagnostic_stream(self):
        from agent.hosts import linux_host_manager
        from agent.approval.manager import approval_manager
        from agent.workflows.host_inspector import run_linux_diagnostic_stream
        from rag.runbook_retriever import RunbookRetriever

        orig_hosts = dict(linux_host_manager._hosts)
        orig_active = linux_host_manager._active_host_id
        orig_exec = linux_host_manager._connector.exec_command
        created_tickets = []
        try:
            linux_host_manager.upsert_host({"host_id": "vm-diag", "name": "Diag-VM", "ip": "10.0.0.12"})
            bad_telemetry = SAMPLE_TELEMETRY.replace("mysql.service loaded active running", "mysql.service loaded failed failed")
            linux_host_manager._connector.exec_command = MagicMock(
                side_effect=lambda h, cmd, timeout=15: {
                    "exit_code": 0, "duration_ms": 8, "stderr": "",
                    "stdout": bad_telemetry if "===HOSTNAME===" in cmd else "2026-12-08T12:00:00 vm mysql[10]: error connection lost",
                }
            )
            events = []
            res_dry = run_linux_diagnostic_stream(
                host_id="vm-diag", unit="mysql.service", exec_policy="dry_run",
                emit=lambda ev, d: events.append((ev, d)),
                linux_host_manager=linux_host_manager, approval_manager=approval_manager,
                retriever=RunbookRetriever(), llm_client=None, sanitize_fn=lambda s: s,
            )
            self.assertEqual(res_dry["status"], "DRY_RUN_VERIFIED")
            ev_names = [e[0] for e in events]
            self.assertIn("pipeline_start", ev_names)
            self.assertIn("pipeline_finished", ev_names)
            fin = [e[1] for e in events if e[0] == "pipeline_finished"][0]
            self.assertIn("systemctl restart mysql.service", fin["remediation_cmd"])
            self.assertIn("OpsPilot Linux 主机自主诊断复盘报告", fin["postmortem_markdown"])

            res_appr = run_linux_diagnostic_stream(
                host_id="vm-diag", unit="", exec_policy="approval",
                emit=lambda ev, d: None,
                linux_host_manager=linux_host_manager, approval_manager=approval_manager,
                retriever=RunbookRetriever(), llm_client=None, sanitize_fn=lambda s: s,
            )
            self.assertEqual(res_appr["status"], "REQUIRES_APPROVAL")
            tid = f"TICKET-{res_appr['incident_id'].upper()}"
            created_tickets.append(tid)
            self.assertIsNotNone(approval_manager.get_ticket(tid))
        finally:
            for tid in created_tickets:
                approval_manager.tickets.pop(tid, None)
            linux_host_manager._hosts = orig_hosts
            linux_host_manager._active_host_id = orig_active
            linux_host_manager._connector.exec_command = orig_exec
            linux_host_manager._save_to_disk()

    def test_linux_chaos_lab_guardrails_and_lifecycle(self):
        from agent.hosts.chaos_lab import LinuxChaosLab, build_chaos_commands
        from agent.hosts.models import LinuxHostConfig

        host = LinuxHostConfig(host_id="vm-ch", name="Chaos-VM", ip="10.0.0.22", cpu_cores=2, mem_total_mb=1024.0)
        with self.assertRaises(ValueError):
            build_chaos_commands("service_stop", "exp1", {"target_unit": "sshd.service"}, host)

        inj_cpu, rec_cpu, norm_cpu = build_chaos_commands("cpu_stress", "exp2", {"workers": 99, "duration_sec": 999}, host)
        self.assertEqual(norm_cpu["workers"], 16)
        self.assertEqual(norm_cpu["duration_sec"], 300)
        self.assertIn("STARTED:opspilot_chaos_exp2", inj_cpu)
        self.assertIn("pkill -TERM -f opspilot_chaos_exp2", rec_cpu)

        inj_disk, rec_disk, norm_disk = build_chaos_commands("disk_fill", "exp3", {"size_mb": 20000, "duration_sec": 5}, host)
        self.assertEqual(norm_disk["size_mb"], 10240)
        self.assertEqual(norm_disk["duration_sec"], 10)
        self.assertEqual(rec_disk, "unlink /tmp/opspilot_chaos_exp3.tmp 2>/dev/null || true")

        inj_combo, rec_combo, norm_combo = build_chaos_commands("combo_stress", "exp4", {"workers": 4, "size_mb": 2048, "duration_sec": 60}, host)
        self.assertEqual(norm_combo["workers"], 4)
        self.assertEqual(norm_combo["size_mb"], 768)
        self.assertIn("bytearray", inj_combo)

        from agent.terminal import terminal_manager
        for ftype, prm in [("cpu_stress", {"workers": 2}), ("mem_pressure", {"size_mb": 128}), ("combo_stress", {"workers": 2, "size_mb": 128}), ("disk_fill", {"size_mb": 32}), ("service_stop", {"target_unit": "nginx.service"})]:
            icmd, rcmd, _ = build_chaos_commands(ftype, "ast1", prm, host)
            self.assertFalse(terminal_manager.classify_and_audit_command(icmd)[1], msg=f"AST blocked inject {ftype}: {icmd}")
            self.assertFalse(terminal_manager.classify_and_audit_command(rcmd)[1], msg=f"AST blocked recover {ftype}: {rcmd}")

        with tempfile.TemporaryDirectory() as td:
            tpl_file = os.path.join(td, "tpls.json")
            lab = LinuxChaosLab(templates_path=tpl_file)
            fake_mgr = MagicMock()
            fake_mgr.get_host.return_value = host
            fake_mgr.execute_audited_command.return_value = MagicMock(
                blocked_by_audit=False, exit_code=0, stdout="STARTED", stderr="", audit_reason=""
            )
            res = lab.inject(fake_mgr, "vm-ch", "cpu_stress", {"workers": 2, "duration_sec": 30})
            self.assertTrue(res["success"])
            exp_id = res["experiment"]["exp_id"]
            stop_res = lab.stop_experiment(fake_mgr, exp_id)
            self.assertTrue(stop_res["success"])
            tpl = lab.save_template({"name": "CustomCPU", "fault_type": "cpu_stress", "params": {"workers": 1, "duration_sec": 15}})
            self.assertTrue(lab.delete_template(tpl["id"]))

    def test_log_hour_range_and_multi_risk_filter(self):
        from agent.logging.service import UnifiedLogService

        svc = UnifiedLogService()
        svc.ingest_log("nginx", "INFO", "req ok at 09", timestamp="2026-12-08 09:15:00")
        svc.ingest_log("nginx", "ERROR", "upstream timeout at 10", timestamp="2026-12-08T10:30:00+08:00")
        svc.ingest_log("nginx", "CRITICAL", "worker panic at 11", timestamp="2026-12-08 11:45:00")

        r1 = svc.query_logs(level="ERROR,CRITICAL", start_time="2026-12-08 10", end_time="2026-12-08 11")
        self.assertEqual(r1.total, 2)
        r2 = svc.query_logs(start_time="2026-12-08 10", end_time="2026-12-08 10")
        self.assertEqual(r2.total, 1)
        self.assertIn("timeout", r2.logs[0].message)

    def test_web_server_hosts_e2e(self):
        import json
        import threading
        import urllib.request
        from agent.hosts import linux_host_manager
        from web.server import run_web_server, service_governance_engine

        orig_hosts = dict(linux_host_manager._hosts)
        orig_active = linux_host_manager._active_host_id
        orig_cache = dict(linux_host_manager._telemetry_cache)
        orig_test = linux_host_manager._connector.test_connection
        orig_exec = linux_host_manager._connector.exec_command
        server = run_web_server(port=0, host="127.0.0.1")
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"

        def _req(path, method="GET", payload=None):
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            r = urllib.request.Request(f"{base}{path}", data=data, method=method, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(r, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            linux_host_manager._connector.test_connection = MagicMock(return_value={
                "connected": True, "latency_ms": 8.0, "hostname": "ubuntu-ops-vm",
                "os_info": "Ubuntu 24.04 LTS", "kernel": "6.8.0", "cpu_cores": 4, "mem_total_mb": 8000.0,
            })
            linux_host_manager._connector.exec_command = MagicMock(
                side_effect=lambda h, cmd, timeout=15: {
                    "exit_code": 0, "duration_ms": 9, "stderr": "",
                    "stdout": SAMPLE_TELEMETRY if "===HOSTNAME===" in cmd else "2026-12-08T11:00:00 vm nginx[1]: error upstream",
                }
            )
            st = _req("/api/status")
            self.assertIn("linux_host", st)
            add_res = _req("/api/hosts", "POST", {"host_id": "vm-e2e", "name": "E2E-VM", "ip": "10.0.0.99", "test_and_activate": True})
            self.assertTrue(add_res["success"])
            self.assertEqual(add_res["active_host_id"], "vm-e2e")
            topo = _req("/api/services/topology")
            self.assertEqual(topo["data"]["runtime_status"]["mode"], "linux_live")
            pull = _req("/api/hosts/logs/pull", "POST", {"host_id": "vm-e2e", "source": "journalctl", "lines": 20})
            self.assertTrue(pull["success"])
            self.assertEqual(pull["count"], 1)
            term = _req("/api/terminal/execute", "POST", {"command": "hostname", "target_host": "vm-e2e", "active_username": "admin"})
            self.assertEqual(term["data"]["exit_code"], 0)
            deact = _req("/api/hosts/activate", "POST", {"host_id": None})
            self.assertIsNone(deact["active_host_id"])
            dele = _req("/api/hosts/vm-e2e", "DELETE")
            self.assertTrue(dele["success"])
        finally:
            server.shutdown()
            server.server_close()
            linux_host_manager._hosts = orig_hosts
            linux_host_manager._active_host_id = orig_active
            linux_host_manager._telemetry_cache = orig_cache
            linux_host_manager._connector.test_connection = orig_test
            linux_host_manager._connector.exec_command = orig_exec
            linux_host_manager._save_to_disk()
            service_governance_engine.sync_live_runtime()


if __name__ == "__main__":
    unittest.main()
