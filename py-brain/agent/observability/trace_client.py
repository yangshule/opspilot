"""
Jaeger / OpenTelemetry / Tempo 分布式链路追踪客户端
支持 Trace 树拓扑重建、关键路径与瓶颈 Span 自动定位、ASCII 耗时瀑布流渲染。
"""
import logging
from typing import Optional, Dict, Any, List
import httpx

from agent.observability.models import (
    Span, Trace, CriticalPathAnalysis
)
from agent.observability.mock_server import MockObservabilityDispatcher

logger = logging.getLogger("trace_client")

class TraceClient:
    """分布式链路追踪客户端 (支持在线 Jaeger/Tempo 与离线沙箱降级)"""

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
        """探活 Jaeger/Tempo 服务状态"""
        if not self.base_url:
            return {"status": "ok", "mode": "simulator", "detail": "无外部 Jaeger 地址，运行于受控仿真模式"}

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.get(f"{self.base_url}/")
                if resp.status_code < 400:
                    return {"status": "ok", "mode": "live", "url": self.base_url, "detail": "链路收集器在线"}
                return {"status": "warn", "mode": "live", "status_code": resp.status_code}
        except Exception as e:
            logger.warning(f"Trace health check failed: {e}")
            return {"status": "error", "mode": "simulator_fallback", "error": str(e)}

    async def get_trace(self, trace_id: str) -> Optional[Trace]:
        """
        通过 TraceID 检索整条分布式调用链 (/api/traces/{trace_id})
        """
        if self.base_url:
            try:
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.get(f"{self.base_url}/api/traces/{trace_id}")
                    resp.raise_for_status()
                    data = resp.json()
                    raw_traces = data.get("data", [])
                    if raw_traces:
                        return self._parse_jaeger_trace(raw_traces[0])
            except Exception as e:
                logger.warning(f"Live Jaeger query failed: {e}")
                if not self.enable_simulator_fallback:
                    return None

        # 降级或离线回放
        return self._dispatcher.query_trace(trace_id)

    def _parse_jaeger_trace(self, raw_trace: Dict[str, Any]) -> Trace:
        """解析 Jaeger 官方 JSON 结构并构建树形拓扑"""
        trace_id = raw_trace.get("traceID", "unknown_trace")
        processes = raw_trace.get("processes", {})
        raw_spans = raw_trace.get("spans", [])

        spans_map: Dict[str, Span] = {}
        flat_spans: List[Span] = []
        services = set()

        for rs in raw_spans:
            sid = rs.get("spanID")
            proc_id = rs.get("processID")
            svc_name = processes.get(proc_id, {}).get("serviceName", "unknown-service")
            services.add(svc_name)

            op_name = rs.get("operationName", "unknown-op")
            st_us = int(rs.get("startTime", 0))
            dur_us = float(rs.get("duration", 0))
            dur_ms = dur_us / 1000.0

            # 提取 tags
            tags = {}
            is_err = False
            for t in rs.get("tags", []):
                k = t.get("key")
                v = t.get("value")
                tags[k] = v
                if k == "error" and v is True:
                    is_err = True
                if k == "http.status_code" and int(v or 0) >= 400:
                    is_err = True

            # 寻找 parent_id
            pid = None
            for ref in rs.get("references", []):
                if ref.get("refType") == "CHILD_OF":
                    pid = ref.get("spanID")
                    break

            span = Span(
                span_id=sid,
                trace_id=trace_id,
                parent_id=pid,
                operation_name=op_name,
                service_name=svc_name,
                start_time_us=st_us,
                duration_ms=dur_ms,
                is_error=is_err,
                tags=tags,
                children=[]
            )
            spans_map[sid] = span
            flat_spans.append(span)

        # 组装父子树与寻找 root_span
        root_span = None
        for s in flat_spans:
            if s.parent_id and s.parent_id in spans_map:
                spans_map[s.parent_id].children.append(s)
            elif not s.parent_id:
                root_span = s

        if not root_span and flat_spans:
            root_span = flat_spans[0]

        total_dur = root_span.duration_ms if root_span else 0.0
        has_error = any(s.is_error for s in flat_spans)

        return Trace(
            trace_id=trace_id,
            root_span=root_span,
            spans=flat_spans,
            total_duration_ms=total_dur,
            has_error=has_error,
            services_involved=list(services)
        )

    @staticmethod
    def analyze_critical_path(trace: Trace) -> CriticalPathAnalysis:
        """
        基于调用拓扑进行关键路径与瓶颈 Span 诊断
        """
        if not trace or not trace.spans:
            return CriticalPathAnalysis(
                trace_id="none",
                total_duration_ms=0.0,
                recommendation="调用链为空"
            )

        # 1. 寻找最耗时 Span 作为候选瓶颈
        # 注意: 排除上游容器 Span 自身包含子 Span 的被动等待耗时
        bottleneck = None
        max_exclusive_ms = -1.0

        for span in trace.spans:
            # 自身净耗时 = 自身总耗时 - 所有直接子 Span 总耗时
            children_time = sum(c.duration_ms for c in span.children)
            exclusive_time = max(0.0, span.duration_ms - children_time)
            
            # 若叶子节点耗时长，或净耗时巨大
            score = exclusive_time if span.children else span.duration_ms
            if score > max_exclusive_ms:
                max_exclusive_ms = score
                bottleneck = span

        # 2. 识别所有异常 Span
        error_spans = [s for s in trace.spans if s.is_error]

        # 3. 计算占比
        total_time = max(1.0, trace.total_duration_ms)
        bottleneck_time = bottleneck.duration_ms if bottleneck else 0.0
        percentage = round((bottleneck_time / total_time) * 100.0, 1)

        # 4. 生成建议
        rec = ""
        if error_spans:
            leaf_error = error_spans[-1]
            rec = f"定位到底层异常 Span: [{leaf_error.service_name}] {leaf_error.operation_name}"
            if "error.message" in leaf_error.tags:
                rec += f", 详情: {leaf_error.tags['error.message']}"
        elif bottleneck:
            rec = f"定位到耗时瓶颈 Span: [{bottleneck.service_name}] {bottleneck.operation_name} (占全链路耗时 {percentage}%)"

        return CriticalPathAnalysis(
            trace_id=trace.trace_id,
            total_duration_ms=trace.total_duration_ms,
            bottleneck_span=bottleneck,
            bottleneck_percentage=percentage,
            error_spans=error_spans,
            recommendation=rec
        )

    @staticmethod
    def render_ascii_waterfall(trace: Trace) -> str:
        """为终端渲染层级调用链瀑布流"""
        if not trace or not trace.root_span:
            return " [空调用链]"

        lines = []
        lines.append(f"TraceID: {trace.trace_id} (全链总耗时: {trace.total_duration_ms:.1f}ms, 涉及服务: {', '.join(trace.services_involved)})")
        lines.append("-" * 75)

        base_start = trace.root_span.start_time_us

        def _walk(span: Span, depth: int):
            offset_ms = (span.start_time_us - base_start) / 1000.0
            indent = "  " * depth
            branch = "+--" if depth > 0 else "[ROOT] "
            
            status_flag = "[ERROR]" if span.is_error else "[OK]"
            if "http.status_code" in span.tags:
                status_flag = f"[{span.tags['http.status_code']}]"

            # 突出显示极端耗时
            dur_str = f"{span.duration_ms:.1f}ms"
            if span.duration_ms > 2000:
                dur_str = f"[HOT] {dur_str}"

            lines.append(
                f"{indent}{branch} +{offset_ms:7.1f}ms | {status_flag:7} | [{span.service_name}] {span.operation_name} ({dur_str})"
            )
            for child in span.children:
                _walk(child, depth + 1)

        _walk(trace.root_span, 0)
        return "\n".join(lines)
