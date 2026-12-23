"""
Phase C Web Server REST API 全量集成测试:
- GET /api/logs/query
- GET /api/logs/templates
- POST /api/logs/ingest
- GET /api/services/topology
- GET /api/services/status
- POST /api/services/action (restart, scale, isolate)
严格遵守 AGENTS.md: 零 Emoji，确定性断言
"""
import unittest
import urllib.request
import urllib.parse
import json
import threading
import time
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from web.server import run_web_server

class TestWebServerPhaseC(unittest.TestCase):
    """验证 Phase C 统一日志与微服务拓扑治理 REST API 接口"""

    @classmethod
    def setUpClass(cls):
        cls.port = 8996
        cls.server = run_web_server(port=cls.port)
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True
        )
        cls.server_thread.start()
        time.sleep(1.0)
        cls.base_url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.shutdown()
            cls.server.server_close()
        except Exception:
            pass

    def _http_get(self, path: str):
        url = f"{self.base_url}{path}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return resp.status, data
        except urllib.error.HTTPError as e:
            data = json.loads(e.read().decode("utf-8"))
            return e.code, data

    def _http_post(self, path: str, payload: dict):
        url = f"{self.base_url}{path}"
        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=req_data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        try:
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return resp.status, data
        except urllib.error.HTTPError as e:
            data = json.loads(e.read().decode("utf-8"))
            return e.code, data

    def test_01_query_logs_and_clustering(self):
        status, data = self._http_get("/api/logs/query?limit=50")
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        d = data.get("data", {})
        self.assertGreaterEqual(d.get("total", 0), 1)
        self.assertIsInstance(d.get("logs"), list)
        self.assertIsInstance(d.get("templates"), list)

    def test_02_query_logs_with_filter(self):
        status, data = self._http_get("/api/logs/query?service=payment-gateway&level=ERROR")
        self.assertEqual(status, 200)
        d = data.get("data", {})
        for log in d.get("logs", []):
            self.assertEqual(log["service"], "payment-gateway")
            self.assertEqual(log["level"], "ERROR")

    def test_03_get_log_templates(self):
        status, data = self._http_get("/api/logs/templates")
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        tpls = data.get("templates", [])
        self.assertGreaterEqual(len(tpls), 1)
        self.assertIn("pattern", tpls[0])

    def test_04_ingest_log(self):
        payload = {
            "service": "test-analytics-svc",
            "level": "WARN",
            "message": "Memory cache threshold exceeded 85 percent",
            "source": "stdout"
        }
        status, data = self._http_post("/api/logs/ingest", payload)
        self.assertEqual(status, 201)
        self.assertTrue(data.get("success"))
        log = data.get("log", {})
        self.assertEqual(log["service"], "test-analytics-svc")
        self.assertIsNotNone(log.get("template_id"))

    def test_05_get_services_topology(self):
        status, data = self._http_get("/api/services/topology")
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        topo = data.get("data", {})
        self.assertGreaterEqual(len(topo.get("nodes", [])), 5)
        self.assertGreaterEqual(len(topo.get("edges", [])), 5)
        self.assertIn("blast_radius_summary", topo)

    def test_06_get_services_status(self):
        status, data = self._http_get("/api/services/status")
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        services = data.get("services", [])
        self.assertGreaterEqual(len(services), 5)
        first = services[0]
        self.assertIn("status", first)
        self.assertIn("replicas_str", first)
        self.assertIn("cpu_usage_pct", first)

    def test_07_service_action_restart(self):
        payload = {
            "action": "restart",
            "service": "payment-gateway",
            "mode": "rolling"
        }
        status, data = self._http_post("/api/services/action", payload)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        self.assertEqual(data.get("service"), "payment-gateway")

    def test_08_service_action_scale(self):
        payload = {
            "action": "scale",
            "service": "order-service",
            "replicas": 4
        }
        status, data = self._http_post("/api/services/action", payload)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        self.assertEqual(data.get("replicas"), "4/4")

    def test_09_service_action_isolate(self):
        payload = {
            "action": "isolate",
            "service": "inventory-service",
            "enable": True
        }
        status, data = self._http_post("/api/services/action", payload)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        self.assertEqual(data.get("status"), "DEGRADED")

    def test_10_services_runtime_cluster(self):
        # 1. 验证即时同步探针接口
        status, data = self._http_post("/api/services/runtime/cluster", {"action": "sync"})
        self.assertEqual(status, 200)
        self.assertTrue(data.get("success"))
        self.assertIn("runtime_status", data)

        # 2. 批量拉起实时微服务集群
        status, start_data = self._http_post("/api/services/runtime/cluster", {"action": "start"})
        self.assertEqual(status, 200)
        self.assertTrue(start_data.get("success"))
        time.sleep(0.5)

        # 3. 验证服务状态列表中包含 Live 探针
        status, stat_data = self._http_get("/api/services/status")
        self.assertEqual(status, 200)
        rt_stat = stat_data.get("runtime_status", {})
        self.assertGreaterEqual(rt_stat.get("live_count", 0), 1)

        # 4. 批量关闭实时集群
        status, stop_data = self._http_post("/api/services/runtime/cluster", {"action": "stop"})
        self.assertEqual(status, 200)
        self.assertTrue(stop_data.get("success"))

if __name__ == "__main__":
    unittest.main()
