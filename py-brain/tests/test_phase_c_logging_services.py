"""
Phase C 核心模块单元测试: Module 20 (Drain 日志挖掘与统一审计) & Module 21 (微服务状态与拓扑治理)
严格遵守 AGENTS.md: 零 Emoji，确定性断言
"""
import unittest
import time
import os
import sys

# 注入 py-brain 路径
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from agent.logging.drain import DrainParser
from agent.logging.models import LogEntry, LogTemplate
from agent.logging.service import UnifiedLogService
from agent.services.models import ContainerLifecycleState, CallType
from agent.services.governance import ServiceGovernanceEngine

class TestDrainLogParser(unittest.TestCase):
    """测试 Drain 3.0 在线模式聚类解析器"""

    def setUp(self):
        self.parser = DrainParser(depth=4, similarity_threshold=0.5)

    def test_variable_masking(self):
        msg = "2026-10-27 18:00:01 Connection from 192.168.1.100:8080 timeout after 3500ms uuid 12345678-1234-5678-1234-567812345678"
        masked = self.parser.preprocess(msg)
        self.assertIn("<TIME>", masked)
        self.assertIn("<IP>", masked)
        self.assertIn("<UUID>", masked)
        self.assertIn("<NUM>ms", masked)

    def test_log_template_clustering(self):
        msg1 = "Job export_batch_alpha executed with status success"
        msg2 = "Job import_batch_beta executed with status success"
        msg3 = "Job sync_batch_gamma executed with status success"

        tid1, _ = self.parser.parse_message(msg1, service="batch-worker", timestamp="2026-10-27 18:00:01")
        tid2, _ = self.parser.parse_message(msg2, service="batch-worker", timestamp="2026-10-27 18:00:02")
        tid3, _ = self.parser.parse_message(msg3, service="batch-worker", timestamp="2026-10-27 18:00:03")

        # 结构相同的三条日志必须聚类归并到同一个模板 ID
        self.assertEqual(tid1, tid2)
        self.assertEqual(tid2, tid3)

        tpl = self.parser.template_registry[tid1]
        self.assertEqual(tpl.count, 3)
        self.assertIn("<*>", tpl.pattern or "")

    def test_different_log_creates_new_template(self):
        msg1 = "User login successful for admin"
        msg2 = "Database query execution failed syntax error in SQL"

        tid1, _ = self.parser.parse_message(msg1)
        tid2, _ = self.parser.parse_message(msg2)

        self.assertNotEqual(tid1, tid2)
        self.assertEqual(len(self.parser.template_registry), 2)


class TestUnifiedLogService(unittest.TestCase):
    """测试统一日志检索与异常检测服务"""

    def setUp(self):
        self.service = UnifiedLogService(max_buffer_size=100)

    def test_ingest_and_query(self):
        self.service.ingest_log(
            service="order-svc",
            level="ERROR",
            message="Out of memory OOM killer invoked for order process"
        )
        res = self.service.query_logs(service="order-svc", level="ERROR")
        self.assertGreaterEqual(res.total, 1)
        self.assertEqual(res.logs[0].service, "order-svc")
        self.assertEqual(res.logs[0].level, "ERROR")

    def test_query_filter_by_keyword(self):
        self.service.ingest_log(
            service="pay-svc",
            level="INFO",
            message="UniqueTransactionCode987123 transaction verified"
        )
        res = self.service.query_logs(keyword="UniqueTransactionCode987123")
        self.assertEqual(res.total, 1)
        self.assertEqual(res.logs[0].service, "pay-svc")

    def test_templates_summary(self):
        summary = self.service.get_templates_summary()
        self.assertIsInstance(summary, list)
        self.assertGreaterEqual(len(summary), 1)
        first = summary[0]
        self.assertIn("template_id", first)
        self.assertIn("pattern", first)
        self.assertIn("count", first)


class TestServiceGovernanceEngine(unittest.TestCase):
    """测试微服务精细化状态、拓扑与级联治理"""

    def setUp(self):
        self.engine = ServiceGovernanceEngine()

    def test_topology_dag_integrity(self):
        topo = self.engine.get_topology()
        self.assertGreaterEqual(len(topo.nodes), 5)
        self.assertGreaterEqual(len(topo.edges), 5)

        # 验证核心微服务节点存在
        node_names = [n.name for n in topo.nodes]
        self.assertIn("nginx-gateway", node_names)
        self.assertIn("payment-gateway", node_names)
        self.assertIn("order-service", node_names)
        self.assertIn("mysql-primary", node_names)

    def test_blast_radius_downstream_impact(self):
        # nginx-gateway 故障应该级联波及全链路
        gw_impact = self.engine.calculate_downstream_impact("nginx-gateway")
        self.assertIn("auth-service", gw_impact)
        self.assertIn("payment-gateway", gw_impact)
        self.assertIn("order-service", gw_impact)

        # 叶子节点如 mysql-primary 无下游边
        db_impact = self.engine.calculate_downstream_impact("mysql-primary")
        self.assertEqual(len(db_impact), 0)

    def test_service_lifecycle_actions(self):
        # 1. 重启服务
        res_restart = self.engine.restart_service("payment-gateway", mode="graceful")
        self.assertTrue(res_restart["success"])
        svc = self.engine.services["payment-gateway"]
        self.assertGreaterEqual(svc.restart_count, 1)
        self.assertEqual(svc.status, ContainerLifecycleState.RUNNING)

        # 2. 扩缩容服务
        res_scale = self.engine.scale_service("order-service", target_replicas=4)
        self.assertTrue(res_scale["success"])
        self.assertEqual(self.engine.services["order-service"].desired_replicas, 4)

        # 3. 流量隔离
        res_iso = self.engine.isolate_service("inventory-service", enable=True)
        self.assertTrue(res_iso["success"])
        self.assertEqual(self.engine.services["inventory-service"].status, ContainerLifecycleState.DEGRADED)

        # 恢复流量
        res_restore = self.engine.isolate_service("inventory-service", enable=False)
        self.assertTrue(res_restore["success"])
        self.assertEqual(self.engine.services["inventory-service"].status, ContainerLifecycleState.RUNNING)

if __name__ == "__main__":
    unittest.main()
