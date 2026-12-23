"""
Grafana Loki 生产级异步可观测性客户端
支持标准 LogQL 流查询、管道过滤器 (| json, |= "error")、纳秒级时序切片与上下文回溯。
"""
import logging
import json
import re
import time
from typing import Optional, Dict, Any, List
import httpx

from agent.observability.models import (
    LogLine, LogStream, LokiQueryResult
)
from agent.observability.mock_server import MockObservabilityDispatcher

logger = logging.getLogger("loki_client")

class LokiClient:
    """Grafana Loki 分布式日志客户端 (支持在线 HTTP 联调与离线沙箱降级)"""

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
        """探活 Loki 服务就绪状态"""
        if not self.base_url:
            return {"status": "ok", "mode": "simulator", "detail": "无外部 Loki 地址，运行于受控仿真模式"}

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.get(f"{self.base_url}/ready")
                if resp.status_code == 200:
                    return {"status": "ok", "mode": "live", "url": self.base_url, "detail": "Loki 实例健康在线"}
                return {"status": "warn", "mode": "live", "status_code": resp.status_code}
        except Exception as e:
            logger.warning(f"Loki health check failed: {e}")
            return {"status": "error", "mode": "simulator_fallback", "error": str(e)}

    async def query_range(
        self,
        logql: str,
        start_ns: Optional[int] = None,
        end_ns: Optional[int] = None,
        limit: int = 100,
        direction: str = "BACKWARD"
    ) -> LokiQueryResult:
        """
        执行 LogQL 范围查询 (/loki/api/v1/query_range)
        """
        if self.base_url:
            try:
                params: Dict[str, Any] = {
                    "query": logql,
                    "limit": limit,
                    "direction": direction
                }
                if start_ns is not None:
                    params["start"] = str(start_ns)
                if end_ns is not None:
                    params["end"] = str(end_ns)

                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.get(f"{self.base_url}/loki/api/v1/query_range", params=params)
                    resp.raise_for_status()
                    data = resp.json()

                    if data.get("status") == "success":
                        result_data = data.get("data", {})
                        streams = self._parse_loki_streams(result_data.get("result", []))
                        total_lines = sum(len(s.entries) for s in streams)
                        error_lines = sum(1 for s in streams for e in s.entries if e.level in ("ERROR", "FATAL"))
                        return LokiQueryResult(
                            logql=logql,
                            status="success" if streams else "nodata",
                            streams=streams,
                            total_lines=total_lines,
                            error_lines_count=error_lines,
                            summary=f"在线 Loki 检索成功，共获取 {total_lines} 行日志流 (含 {error_lines} 处异常)",
                            is_live=True
                        )
            except Exception as e:
                logger.warning(f"Live Loki query failed: {e}")
                if not self.enable_simulator_fallback:
                    return LokiQueryResult(
                        logql=logql,
                        status="error",
                        streams=[],
                        total_lines=0,
                        error_lines_count=0,
                        summary=f"真实 Loki 查询异常: {e}",
                        is_live=True
                    )

        # 降级使用内置仿真回放器
        return self._dispatcher.query_loki(logql)

    def _parse_loki_streams(self, raw_streams: List[Dict[str, Any]]) -> List[LogStream]:
        """解析 Loki 返回的标准 stream 响应结构"""
        streams = []
        for item in raw_streams:
            stream_labels = item.get("stream", {})
            raw_values = item.get("values", [])
            entries = []
            for val in raw_values:
                ts_ns = int(val[0])
                line_text = str(val[1])
                
                # 自动提取日志级别
                level = self._detect_level(line_text)
                
                # 自动提取 TraceID
                trace_id = self._extract_trace_id(line_text)

                # 自动解析 JSON 结构体（若包含）
                structured = self._try_parse_json(line_text)

                ts_sec = ts_ns / 1_000_000_000
                ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts_sec))

                entries.append(
                    LogLine(
                        timestamp_ns=ts_ns,
                        timestamp_str=ts_str,
                        line=line_text,
                        level=level,
                        trace_id=trace_id,
                        structured_data=structured
                    )
                )

            streams.append(LogStream(labels=stream_labels, entries=entries))
        return streams

    @staticmethod
    def _detect_level(line: str) -> str:
        """从日志文本启发式提取日志严重等级"""
        upper = line.upper()
        if "FATAL" in upper or "PANIC" in upper or "CRITICAL" in upper:
            return "FATAL"
        if "ERROR" in upper or "ERR" in upper or "EXCEPTION" in upper or "FAIL" in upper:
            return "ERROR"
        if "WARN" in upper:
            return "WARN"
        if "DEBUG" in upper:
            return "DEBUG"
        return "INFO"

    @staticmethod
    def _extract_trace_id(line: str) -> Optional[str]:
        """正则匹配日志中潜入的 trace_id 标识"""
        patterns = [
            r'trace[-_]?id[=:\s"]+([a-zA-Z0-9_\-]+)',
            r'tid[=:\s"]+([a-zA-Z0-9_\-]+)',
            r'\[([a-zA-Z0-9_\-]{16,36})\]'
        ]
        for pat in patterns:
            match = re.search(pat, line, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    @staticmethod
    def _try_parse_json(line: str) -> Dict[str, Any]:
        """尝试从行内解析 JSON Payload"""
        try:
            start_idx = line.find("{")
            end_idx = line.rfind("}")
            if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                return json.loads(line[start_idx:end_idx + 1])
        except Exception:
            pass
        return {}

    @staticmethod
    def extract_surrounding_context(
        stream: LogStream,
        target_timestamp_ns: int,
        window_size: int = 3
    ) -> List[LogLine]:
        """提取目标时间点周围的上下文日志窗口 (前后各 N 行)"""
        entries = stream.entries
        if not entries:
            return []

        # 找到最近的一条日志索引
        closest_idx = 0
        min_diff = abs(entries[0].timestamp_ns - target_timestamp_ns)
        for i, entry in enumerate(entries):
            diff = abs(entry.timestamp_ns - target_timestamp_ns)
            if diff < min_diff:
                min_diff = diff
                closest_idx = i

        start_idx = max(0, closest_idx - window_size)
        end_idx = min(len(entries), closest_idx + window_size + 1)
        return entries[start_idx:end_idx]
