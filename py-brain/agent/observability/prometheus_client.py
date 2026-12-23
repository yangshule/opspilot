"""
Prometheus / VictoriaMetrics 生产级异步可观测性客户端
支持标准 PromQL / MetricsQL 瞬时查询、范围时序采样、步长对齐与双轨仿真降级。
"""
import logging
import time
from typing import Optional, Dict, Any, List
import httpx

from agent.observability.models import (
    MetricPoint, MetricSeries, MetricQueryResult
)
from agent.observability.mock_server import MockObservabilityDispatcher

logger = logging.getLogger("prometheus_client")

class PrometheusClient:
    """Prometheus / VictoriaMetrics 客户端 (支持在线 HTTP 联调与离线沙箱降级)"""

    def __init__(
        self,
        base_url: Optional[str] = None,
        timeout_seconds: float = 8.0,
        enable_simulator_fallback: bool = True
    ):
        self.base_url = base_url.rstrip("/") if base_url else None
        self.timeout_seconds = timeout_seconds
        self.enable_simulator_fallback = enable_simulator_fallback
        self._dispatcher = MockObservabilityDispatcher()

    @property
    def is_live_configured(self) -> bool:
        return bool(self.base_url)

    async def health_check(self) -> Dict[str, Any]:
        """探活 Prometheus/VictoriaMetrics 服务状态"""
        if not self.base_url:
            return {"status": "ok", "mode": "simulator", "detail": "无外部 Prometheus 地址，运行于受控仿真模式"}

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.get(f"{self.base_url}/-/healthy")
                if resp.status_code == 200:
                    return {"status": "ok", "mode": "live", "url": self.base_url, "detail": "Prometheus 实例健康在线"}
                return {"status": "warn", "mode": "live", "status_code": resp.status_code}
        except Exception as e:
            logger.warning(f"Prometheus health check failed: {e}")
            return {"status": "error", "mode": "simulator_fallback", "error": str(e)}

    async def query_instant(self, query: str, time_stamp: Optional[float] = None) -> MetricQueryResult:
        """
        执行 PromQL 瞬时查询 (/api/v1/query)
        """
        if self.base_url:
            try:
                params: Dict[str, Any] = {"query": query}
                if time_stamp is not None:
                    params["time"] = str(time_stamp)

                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.get(f"{self.base_url}/api/v1/query", params=params)
                    resp.raise_for_status()
                    data = resp.json()

                    if data.get("status") == "success":
                        result_data = data.get("data", {})
                        series_list = self._parse_prometheus_results(result_data.get("result", []))
                        return MetricQueryResult(
                            query=query,
                            status="success" if series_list else "nodata",
                            series=series_list,
                            summary=f"在线 Prometheus 查询成功，命中 {len(series_list)} 条时间序列",
                            is_live=True
                        )
            except Exception as e:
                logger.warning(f"Live Prometheus query failed: {e}")
                if not self.enable_simulator_fallback:
                    return MetricQueryResult(
                        query=query,
                        status="error",
                        series=[],
                        summary=f"真实 Prometheus 查询异常: {e}",
                        is_live=True
                    )

        # 降级或默认使用高保真仿真器
        return self._dispatcher.query_prometheus(query)

    async def query_range(
        self,
        query: str,
        start_time: float,
        end_time: float,
        step: str = "15s"
    ) -> MetricQueryResult:
        """
        执行 PromQL 范围时间序列查询 (/api/v1/query_range)
        """
        if self.base_url:
            try:
                params = {
                    "query": query,
                    "start": str(start_time),
                    "end": str(end_time),
                    "step": step
                }
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.get(f"{self.base_url}/api/v1/query_range", params=params)
                    resp.raise_for_status()
                    data = resp.json()

                    if data.get("status") == "success":
                        result_data = data.get("data", {})
                        series_list = self._parse_prometheus_range_results(result_data.get("result", []))
                        return MetricQueryResult(
                            query=query,
                            status="success" if series_list else "nodata",
                            series=series_list,
                            summary=f"在线范围查询成功，包含 {len(series_list)} 条指标序列",
                            is_live=True
                        )
            except Exception as e:
                logger.warning(f"Live Prometheus range query failed: {e}")
                if not self.enable_simulator_fallback:
                    return MetricQueryResult(
                        query=query,
                        status="error",
                        series=[],
                        summary=f"真实 Prometheus 范围查询异常: {e}",
                        is_live=True
                    )

        # 降级返回仿真数据
        return self._dispatcher.query_prometheus(query)

    def _parse_prometheus_results(self, raw_results: List[Dict[str, Any]]) -> List[MetricSeries]:
        """解析 instant query 响应"""
        parsed = []
        for item in raw_results:
            metric_labels = item.get("metric", {})
            name = metric_labels.get("__name__", "unknown_metric")
            val_tuple = item.get("value", [0, 0])
            ts = float(val_tuple[0])
            val = float(val_tuple[1])
            parsed.append(
                MetricSeries(
                    metric_name=name,
                    labels=metric_labels,
                    values=[MetricPoint(timestamp=ts, value=val)],
                    latest_value=val
                )
            )
        return parsed

    def _parse_prometheus_range_results(self, raw_results: List[Dict[str, Any]]) -> List[MetricSeries]:
        """解析 range query 响应"""
        parsed = []
        for item in raw_results:
            metric_labels = item.get("metric", {})
            name = metric_labels.get("__name__", "unknown_metric")
            raw_values = item.get("values", [])
            points = []
            for v in raw_values:
                points.append(MetricPoint(timestamp=float(v[0]), value=float(v[1])))
            latest = points[-1].value if points else None
            parsed.append(
                MetricSeries(
                    metric_name=name,
                    labels=metric_labels,
                    values=points,
                    latest_value=latest
                )
            )
        return parsed

    @staticmethod
    def render_ascii_sparkline(values: List[float], width: int = 16) -> str:
        """为终端生成微型 ASCII 走势火花图"""
        if not values:
            return "[无时序数据]"
        ticks = [" ", "▂", "▃", "▄", "▅", "▆", "▇", "█"]
        min_v = min(values)
        max_v = max(values)
        if max_v == min_v:
            return "▅" * min(len(values), width)
        
        # 降采样到 width
        step = max(1, len(values) // width)
        sampled = values[::step][-width:]
        res = []
        for v in sampled:
            idx = int((v - min_v) / (max_v - min_v) * (len(ticks) - 1))
            res.append(ticks[idx])
        return "".join(res)
