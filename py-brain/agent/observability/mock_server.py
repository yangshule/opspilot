"""
可观测性高仿真模拟数据源与回放引擎 (Mock Observability Data Replay Engine)
在本地无外部真实 Prometheus/Loki/Jaeger 服务的测试与单机开发环境下，
提供 100% 符合官方 HTTP API 协议规范的多模态模拟响应。
"""
import time
from typing import Dict, Any, List, Optional
from agent.observability.models import (
    MetricSeries, MetricPoint, MetricQueryResult,
    LogStream, LogLine, LokiQueryResult,
    Span, Trace, CriticalPathAnalysis
)

class MockObservabilityDataset:
    """预置典型生产级多模态故障数据集"""

    @staticmethod
    def get_trade_504_incident() -> Dict[str, Any]:
        """故障场景 1: 电商交易链路数据库连接池枯竭导致 504 网关超时"""
        now = time.time()
        trace_id = "trace_trade_err_9001"
        
        # 1. Traces: Gateway -> Order-Svc -> Payment-Svc -> MySQL Execute
        root_span = Span(
            span_id="span_gw_01",
            trace_id=trace_id,
            operation_name="POST /api/v1/order/pay",
            service_name="api-gateway",
            start_time_us=int((now - 15) * 1_000_000),
            duration_ms=3150.0,
            is_error=True,
            tags={"http.status_code": 504, "http.method": "POST", "client.ip": "10.0.1.25"}
        )
        order_span = Span(
            span_id="span_ord_02",
            trace_id=trace_id,
            parent_id="span_gw_01",
            operation_name="OrderService.ProcessPayment",
            service_name="order-service",
            start_time_us=int((now - 14.9) * 1_000_000),
            duration_ms=3120.0,
            is_error=True,
            tags={"order.id": "ORD-20261014-9981", "user.id": "U-5541"}
        )
        pay_span = Span(
            span_id="span_pay_03",
            trace_id=trace_id,
            parent_id="span_ord_02",
            operation_name="PaymentService.DeductBalance",
            service_name="payment-service",
            start_time_us=int((now - 14.8) * 1_000_000),
            duration_ms=3080.0,
            is_error=True,
            tags={"pay.channel": "ALIPAY_DIRECT", "amount": 299.0}
        )
        # 瓶颈/报错根因 Span: 数据库获取连接超时
        db_span = Span(
            span_id="span_db_04",
            trace_id=trace_id,
            parent_id="span_pay_03",
            operation_name="HikariPool.getConnection",
            service_name="payment-service",
            start_time_us=int((now - 14.7) * 1_000_000),
            duration_ms=3002.5,
            is_error=True,
            tags={
                "db.type": "mysql",
                "db.pool.active": 3,
                "db.pool.max": 3,
                "error.message": "ConnectionTimeoutException: Connection is not available, request timed out after 3000ms"
            }
        )
        pay_span.children = [db_span]
        order_span.children = [pay_span]
        root_span.children = [order_span]

        trace = Trace(
            trace_id=trace_id,
            root_span=root_span,
            spans=[root_span, order_span, pay_span, db_span],
            total_duration_ms=3150.0,
            has_error=True,
            services_involved=["api-gateway", "order-service", "payment-service"]
        )

        # 2. Loki Logs:
        log_stream = LogStream(
            labels={"app": "payment-service", "env": "prod", "instance": "pay-svc-78bd4f-09"},
            entries=[
                LogLine(
                    timestamp_ns=int((now - 15) * 1_000_000_000),
                    timestamp_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 15)),
                    line=f"[INFO] Received payment request for order ORD-20261014-9981 trace_id={trace_id}",
                    level="INFO",
                    trace_id=trace_id
                ),
                LogLine(
                    timestamp_ns=int((now - 13) * 1_000_000_000),
                    timestamp_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 13)),
                    line=f"[WARN] HikariPool-1: Pool empty, waiting for connection (active=3, max=3) trace_id={trace_id}",
                    level="WARN",
                    trace_id=trace_id
                ),
                LogLine(
                    timestamp_ns=int((now - 12) * 1_000_000_000),
                    timestamp_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 12)),
                    line=f"[ERROR] Connection is not available, request timed out after 3000ms. trace_id={trace_id}",
                    level="ERROR",
                    trace_id=trace_id,
                    structured_data={"exception": "HikariPoolTimeoutException", "timeout_ms": 3000}
                ),
                LogLine(
                    timestamp_ns=int((now - 11.8) * 1_000_000_000),
                    timestamp_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 11.8)),
                    line=f"[ERROR] PaymentService.DeductBalance failed: HTTP 504 Gateway Timeout trace_id={trace_id}",
                    level="ERROR",
                    trace_id=trace_id
                )
            ]
        )

        # 3. Prometheus Metrics:
        metric_series_conn = MetricSeries(
            metric_name="hikaricp_connections_active",
            labels={"app": "payment-service", "pool": "HikariPool-1"},
            values=[
                MetricPoint(timestamp=now - 60, value=1.0),
                MetricPoint(timestamp=now - 45, value=2.0),
                MetricPoint(timestamp=now - 30, value=3.0),
                MetricPoint(timestamp=now - 15, value=3.0),
                MetricPoint(timestamp=now, value=3.0),
            ],
            latest_value=3.0
        )
        metric_series_err = MetricSeries(
            metric_name="http_server_requests_errors_total",
            labels={"app": "api-gateway", "status": "504"},
            values=[
                MetricPoint(timestamp=now - 60, value=0.0),
                MetricPoint(timestamp=now - 30, value=1.0),
                MetricPoint(timestamp=now - 15, value=18.0),
                MetricPoint(timestamp=now, value=42.0),
            ],
            latest_value=42.0
        )

        return {
            "trace": trace,
            "loki_streams": [log_stream],
            "metrics": {
                "hikaricp_connections_active": [metric_series_conn],
                "http_server_requests_errors_total": [metric_series_err],
                "container_cpu_usage": [
                    MetricSeries(
                        metric_name="container_cpu_usage_seconds_total",
                        labels={"container": "payment-service"},
                        values=[MetricPoint(timestamp=now, value=0.85)],
                        latest_value=0.85
                    )
                ]
            }
        }

    @staticmethod
    def get_oom_incident() -> Dict[str, Any]:
        """故障场景 2: 认证服务内存泄漏并触发 Linux OOM-Killer"""
        now = time.time()
        trace_id = "trace_auth_oom_4002"

        root_span = Span(
            span_id="span_auth_01",
            trace_id=trace_id,
            operation_name="POST /oauth/token",
            service_name="auth-service",
            start_time_us=int((now - 8) * 1_000_000),
            duration_ms=450.0,
            is_error=True,
            tags={"http.status_code": 502, "error.type": "ConnectionResetByPeer"}
        )
        trace = Trace(
            trace_id=trace_id,
            root_span=root_span,
            spans=[root_span],
            total_duration_ms=450.0,
            has_error=True,
            services_involved=["auth-service"]
        )

        log_stream = LogStream(
            labels={"app": "auth-service", "env": "prod"},
            entries=[
                LogLine(
                    timestamp_ns=int((now - 10) * 1_000_000_000),
                    timestamp_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 10)),
                    line="[WARN] Heap memory allocation approaching threshold: 62.4MB / 64MB",
                    level="WARN",
                    trace_id=trace_id
                ),
                LogLine(
                    timestamp_ns=int((now - 8) * 1_000_000_000),
                    timestamp_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - 8)),
                    line="[FATAL] OutOfMemoryError: Java heap space. Invoked oom-killer: killed process 18472 (java) score 950",
                    level="FATAL",
                    trace_id=trace_id
                )
            ]
        )

        mem_series = MetricSeries(
            metric_name="container_memory_usage_bytes",
            labels={"container": "auth-service"},
            values=[
                MetricPoint(timestamp=now - 60, value=25 * 1024 * 1024),
                MetricPoint(timestamp=now - 30, value=48 * 1024 * 1024),
                MetricPoint(timestamp=now - 10, value=64 * 1024 * 1024),
            ],
            latest_value=64 * 1024 * 1024
        )

        return {
            "trace": trace,
            "loki_streams": [log_stream],
            "metrics": {
                "container_memory_usage_bytes": [mem_series]
            }
        }


class MockObservabilityDispatcher:
    """分发与解析仿真查询请求"""

    def __init__(self):
        self.trade_data = MockObservabilityDataset.get_trade_504_incident()
        self.oom_data = MockObservabilityDataset.get_oom_incident()

    def query_prometheus(self, query: str) -> MetricQueryResult:
        """模拟 PromQL 查询"""
        query_lower = query.lower()
        series_list: List[MetricSeries] = []

        # 智能匹配关键词
        if "hikaricp" in query_lower or "connection" in query_lower:
            series_list = self.trade_data["metrics"].get("hikaricp_connections_active", [])
        elif "error" in query_lower or "504" in query_lower:
            series_list = self.trade_data["metrics"].get("http_server_requests_errors_total", [])
        elif "mem" in query_lower or "bytes" in query_lower:
            series_list = self.oom_data["metrics"].get("container_memory_usage_bytes", [])
        elif "cpu" in query_lower:
            series_list = self.trade_data["metrics"].get("container_cpu_usage", [])
        else:
            # 默认返回通用指标
            series_list = [
                MetricSeries(
                    metric_name=query,
                    labels={"instance": "127.0.0.1:9090", "job": "mock_exporter"},
                    values=[MetricPoint(timestamp=time.time(), value=1.0)],
                    latest_value=1.0
                )
            ]

        status = "success" if series_list else "nodata"
        summary = f"[受控仿真模式] 命中 {len(series_list)} 条时间序列 (PromQL: {query})"
        return MetricQueryResult(
            query=query,
            status=status,
            series=series_list,
            summary=summary,
            is_live=False
        )

    def query_loki(self, logql: str) -> LokiQueryResult:
        """模拟 LogQL 查询"""
        logql_lower = logql.lower()
        matched_streams: List[LogStream] = []

        if "auth" in logql_lower or "oom" in logql_lower:
            matched_streams = self.oom_data["loki_streams"]
        elif "pay" in logql_lower or "hikaripool" in logql_lower or "order" in logql_lower or "error" in logql_lower:
            matched_streams = self.trade_data["loki_streams"]
        else:
            # 合并所有日志
            matched_streams = self.trade_data["loki_streams"] + self.oom_data["loki_streams"]

        total_lines = sum(len(s.entries) for s in matched_streams)
        error_lines = sum(1 for s in matched_streams for e in s.entries if e.level in ("ERROR", "FATAL"))

        return LokiQueryResult(
            logql=logql,
            status="success" if matched_streams else "nodata",
            streams=matched_streams,
            total_lines=total_lines,
            error_lines_count=error_lines,
            summary=f"[受控仿真模式] 检索到 {total_lines} 行日志流 (包含 {error_lines} 处异常行)",
            is_live=False
        )

    def query_trace(self, trace_id: str) -> Optional[Trace]:
        """模拟 TraceID 检索"""
        if "4002" in trace_id or "auth" in trace_id or "oom" in trace_id:
            return self.oom_data["trace"]
        # 默认返回交易故障链路
        return self.trade_data["trace"]
