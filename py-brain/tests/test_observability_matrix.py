"""
多模态可观测性客户端与跨模态关联分析全矩阵单元测试 (Observability Matrix Test Suite)
覆盖 Prometheus/VictoriaMetrics、Loki、Jaeger/OTel 三大客户端功能与跨模态穿透分析。
"""
import unittest
import time
from agent.observability.models import (
    MetricSeries, MetricPoint, LogStream, LogLine, Span, Trace
)
from agent.observability.prometheus_client import PrometheusClient
from agent.observability.loki_client import LokiClient
from agent.observability.trace_client import TraceClient
from agent.observability.multimodal_hub import MultimodalObservabilityHub
from agent.observability.mock_server import MockObservabilityDispatcher

class TestObservabilityMatrix(unittest.IsolatedAsyncioTestCase):
    """多模态可观测性客户端全矩阵测试"""

    async def asyncSetUp(self):
        self.prom_client = PrometheusClient()
        self.loki_client = LokiClient()
        self.trace_client = TraceClient()
        self.hub = MultimodalObservabilityHub(
            prom_client=self.prom_client,
            loki_client=self.loki_client,
            trace_client=self.trace_client
        )

    # ========================================================================
    # 一、 Prometheus / VictoriaMetrics 客户端测试 (TC-PROM)
    # ========================================================================

    async def test_tc_prom_01_instant_query(self):
        """TC-PROM-01: PromQL 瞬时查询与指标序列解析"""
        res = await self.prom_client.query_instant("hikaricp_connections_active")
        self.assertEqual(res.status, "success")
        self.assertGreater(len(res.series), 0)
        first_series = res.series[0]
        self.assertIn("payment-service", str(first_series.labels))
        self.assertEqual(first_series.latest_value, 3.0)

    async def test_tc_prom_02_range_query_and_sparkline(self):
        """TC-PROM-02: PromQL 范围时序采样与火花图渲染"""
        now = time.time()
        res = await self.prom_client.query_range(
            query="http_server_requests_errors_total",
            start_time=now - 60,
            end_time=now,
            step="15s"
        )
        self.assertEqual(res.status, "success")
        series = res.series[0]
        values = [p.value for p in series.values]
        self.assertGreater(len(values), 0)
        sparkline = PrometheusClient.render_ascii_sparkline(values)
        self.assertTrue(len(sparkline) > 0)
        self.assertIsInstance(sparkline, str)

    async def test_tc_prom_03_network_error_fallback(self):
        """TC-PROM-03: 异常不可达 URL 自动平滑降级至仿真器"""
        bad_client = PrometheusClient(base_url="http://127.0.0.1:19999", timeout_seconds=0.5, enable_simulator_fallback=True)
        res = await bad_client.query_instant("container_cpu_usage")
        self.assertEqual(res.status, "success")
        self.assertFalse(res.is_live)

    # ========================================================================
    # 二、 Grafana Loki 分布式日志客户端测试 (TC-LOKI)
    # ========================================================================

    async def test_tc_loki_01_logql_query(self):
        """TC-LOKI-01: LogQL 范围查询与日志流提取"""
        res = await self.loki_client.query_range('{app="payment-service"} |= "error"')
        self.assertEqual(res.status, "success")
        self.assertGreater(res.total_lines, 0)
        self.assertGreater(res.error_lines_count, 0)
        self.assertIn("HikariPool", res.streams[0].entries[1].line)

    async def test_tc_loki_02_metadata_and_traceid_extraction(self):
        """TC-LOKI-02: 日志级别判定、TraceID 与 JSON Payload 抽取"""
        line_with_trace = '[ERROR] Database connection lost trace_id=trace_test_888 {"retry": 3}'
        level = LokiClient._detect_level(line_with_trace)
        tid = LokiClient._extract_trace_id(line_with_trace)
        json_data = LokiClient._try_parse_json(line_with_trace)

        self.assertEqual(level, "ERROR")
        self.assertEqual(tid, "trace_test_888")
        self.assertEqual(json_data.get("retry"), 3)

    async def test_tc_loki_03_surrounding_context_window(self):
        """TC-LOKI-03: 时间窗口前后关联日志切片抽取"""
        now = time.time()
        entries = [
            LogLine(timestamp_ns=int((now - 10) * 1e9), line="line 1"),
            LogLine(timestamp_ns=int((now - 5) * 1e9), line="line 2 (target)"),
            LogLine(timestamp_ns=int(now * 1e9), line="line 3"),
            LogLine(timestamp_ns=int((now + 5) * 1e9), line="line 4"),
        ]
        stream = LogStream(labels={"app": "test"}, entries=entries)
        context = LokiClient.extract_surrounding_context(stream, int((now - 5) * 1e9), window_size=1)
        self.assertEqual(len(context), 3)
        self.assertEqual(context[1].line, "line 2 (target)")

    # ========================================================================
    # 三、 Jaeger / OTel 链路追踪客户端测试 (TC-TRACE)
    # ========================================================================

    async def test_tc_trace_01_trace_tree_reconstruction(self):
        """TC-TRACE-01: 调用链父子树拓扑重建与根节点查找"""
        trace = await self.trace_client.get_trace("trace_trade_err_9001")
        self.assertIsNotNone(trace)
        self.assertEqual(trace.trace_id, "trace_trade_err_9001")
        self.assertIsNotNone(trace.root_span)
        self.assertEqual(trace.root_span.service_name, "api-gateway")
        self.assertTrue(len(trace.root_span.children) > 0)

    async def test_tc_trace_02_critical_path_and_bottleneck(self):
        """TC-TRACE-02: 关键路径耗时拆解与瓶颈 Span 自动定位"""
        trace = await self.trace_client.get_trace("trace_trade_err_9001")
        analysis = TraceClient.analyze_critical_path(trace)
        
        self.assertIsNotNone(analysis.bottleneck_span)
        self.assertEqual(analysis.bottleneck_span.operation_name, "HikariPool.getConnection")
        self.assertGreater(analysis.bottleneck_percentage, 90.0)
        self.assertIn("定位到", analysis.recommendation)

    async def test_tc_trace_03_ascii_waterfall_rendering(self):
        """TC-TRACE-03: 终端友好型 ASCII 调用瀑布流渲染"""
        trace = await self.trace_client.get_trace("trace_trade_err_9001")
        waterfall = TraceClient.render_ascii_waterfall(trace)
        self.assertIn("[ROOT]", waterfall)
        self.assertIn("HikariPool.getConnection", waterfall)
        self.assertIn("api-gateway", waterfall)

    # ========================================================================
    # 四、 跨模态联合分析中枢与证据链融合 (TC-CORR)
    # ========================================================================

    async def test_tc_corr_01_multimodal_correlation(self):
        """TC-CORR-01: 跨模态 (Trace + Log + Metric) 联动分析与根因合成"""
        res = await self.hub.correlate_incident(
            trace_id="trace_trade_err_9001",
            service_name="payment-service"
        )
        self.assertEqual(res.anchor_service, "payment-service")
        self.assertGreater(res.confidence_score, 0.8)
        self.assertIn("连接池", res.fused_root_cause)
        self.assertIn("重启", res.suggested_action)
        self.assertGreater(len(res.correlated_logs), 0)
        self.assertGreater(len(res.metric_anomalies), 0)

    async def test_tc_corr_02_to_workflow_evidence(self):
        """TC-CORR-02: 多模态结果转换为 LangGraph 状态机标准证据链条"""
        res = await self.hub.correlate_incident(trace_id="trace_trade_err_9001")
        evidences = self.hub.to_workflow_evidences(res)
        
        self.assertGreater(len(evidences), 0)
        sources = {e.source_type for e in evidences}
        self.assertIn("trace", sources)
        self.assertIn("log", sources)
        self.assertIn("metric", sources)

    # ========================================================================
    # 五、 双轨运行与健康巡检测试 (TC-DUAL)
    # ========================================================================

    async def test_tc_dual_01_health_check_all(self):
        """TC-DUAL-01: 三大支柱健康巡检与可用性报告"""
        health = await self.hub.health_check_all()
        self.assertTrue(health["all_healthy"])
        self.assertEqual(health["prometheus"]["mode"], "simulator")
        self.assertEqual(health["loki"]["mode"], "simulator")
        self.assertEqual(health["trace"]["mode"], "simulator")

    async def test_tc_dual_02_oom_scenario_correlation(self):
        """TC-DUAL-02: 内存泄漏 OOM 多模态故障穿透分析验证"""
        res = await self.hub.correlate_incident(
            trace_id="trace_auth_oom_4002",
            service_name="auth-service"
        )
        self.assertIn("auth-service", res.anchor_service)
        self.assertIn("OOM", res.fused_root_cause)
        self.assertGreater(len(res.metric_anomalies), 0)

if __name__ == "__main__":
    unittest.main()
