import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.tools.prometheus import PrometheusTool
from agent.tools.log_analyzer import LogAnalyzerTool
from rag.runbook_retriever import RunbookRetriever

class TestToolsAndRAG(unittest.IsolatedAsyncioTestCase):

    async def test_prometheus_tool_simulator(self):
        prom = PrometheusTool()
        prom.set_mock_metric("container_memory_usage_bytes", {"container_memory_usage_bytes": 104857600.0})

        res = await prom.query_instant("container_memory_usage_bytes{pod='app-0'}")
        self.assertEqual(res.status, "success")
        self.assertIn("container_memory_usage_bytes", res.metric_values)
        self.assertEqual(res.metric_values["container_memory_usage_bytes"], 104857600.0)

    def test_log_analyzer_clustering(self):
        analyzer = LogAnalyzerTool()
        raw = """
2026-10-14 09:00:01 ERROR ConnectionRefused to 192.168.1.10:6379 failed
2026-10-14 09:00:02 ERROR ConnectionRefused to 192.168.1.11:6379 failed
2026-10-14 09:00:03 INFO Request processed in 12ms
2026-10-14 09:00:04 CRITICAL Kernel OOMKilled process 9999
"""
        summary = analyzer.analyze_logs(raw)
        self.assertEqual(summary.total_lines, 4)
        self.assertEqual(summary.error_count, 3)
        self.assertIn("redis", summary.suspected_components)
        self.assertIn("system-kernel", summary.suspected_components)

        # 检查是否成功聚类为模板（IP 和端口被通用化）
        templates = [c.template for c in summary.clusters]
        self.assertTrue(any("ConnectionRefused to <IP>" in t for t in templates))

    def test_runbook_retrieval(self):
        retriever = RunbookRetriever()
        matches = retriever.search_runbook(
            alert_name="ContainerMemoryUsageCritical",
            context_text="Out of memory: Kill process 1234",
            top_k=2
        )
        self.assertGreaterEqual(len(matches), 1)
        top_match = matches[0]
        self.assertEqual(top_match.runbook.id, "RB-001")
        self.assertGreater(top_match.score, 0.5)
        self.assertIn("Memory", top_match.runbook.target_component)

if __name__ == "__main__":
    unittest.main()
