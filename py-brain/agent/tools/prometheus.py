import logging
from typing import Dict, Any, Optional, List
import httpx
from pydantic import BaseModel, Field

logger = logging.getLogger("prometheus_tool")

class MetricQueryRequest(BaseModel):
    query: str = Field(description="PromQL 查询表达式")
    time_range_seconds: int = Field(default=300, description="查询时间范围（秒）")

class MetricQueryResult(BaseModel):
    query: str
    status: str
    metric_values: Dict[str, float] = Field(default_factory=dict)
    summary: str

class PrometheusTool:
    """Prometheus 监控指标查询工具（支持真实 PromQL HTTP API 与离线测试模拟模式）"""

    def __init__(self, prometheus_url: Optional[str] = None):
        self.prometheus_url = prometheus_url.rstrip("/") if prometheus_url else None
        # 离线模拟数据源 (用于靶场及无外部 Prometheus 环境的自评测)
        self._mock_data: Dict[str, Dict[str, float]] = {}

    def set_mock_metric(self, query_key: str, values: Dict[str, float]):
        """注册模拟指标数据"""
        self._mock_data[query_key] = values

    async def query_instant(self, query: str) -> MetricQueryResult:
        """执行瞬时 PromQL 查询"""
        # 1. 如果配置了真实 Prometheus 地址，则发起 HTTP 请求
        if self.prometheus_url:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.get(
                        f"{self.prometheus_url}/api/v1/query",
                        params={"query": query}
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    
                    if data.get("status") == "success":
                        results = data.get("data", {}).get("result", [])
                        parsed_values = {}
                        for item in results:
                            metric_labels = item.get("metric", {})
                            name = metric_labels.get("__name__", query)
                            val = float(item.get("value", [0, 0])[1])
                            parsed_values[name] = val

                        return MetricQueryResult(
                            query=query,
                            status="success",
                            metric_values=parsed_values,
                            summary=f"查询成功，返回 {len(parsed_values)} 条指标数据",
                        )
            except Exception as e:
                logger.warning(f"Live Prometheus query failed: {e}, falling back to simulator")

        # 2. 离线模拟数据查找逻辑
        for key, val_map in self._mock_data.items():
            if key in query:
                return MetricQueryResult(
                    query=query,
                    status="success",
                    metric_values=val_map,
                    summary=f"[模拟模式] 命中模拟指标 {key}",
                )

        # 3. 默认无匹配兜底
        return MetricQueryResult(
            query=query,
            status="nodata",
            metric_values={},
            summary="未查询到相关指标记录",
        )
