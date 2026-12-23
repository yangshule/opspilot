"""
多模态跨模态穿透分析聚合中枢 (Multimodal Observability Hub)
以 TraceID 与时间窗口为锚点，跨模态联动 Traces、Logs、Metrics，实现端到端证据链融合。
"""
import logging
import time
from typing import Optional, Dict, Any, List

from agent.observability.models import (
    CrossModalCorrelationResult, CriticalPathAnalysis, LogLine, Trace
)
from agent.observability.prometheus_client import PrometheusClient
from agent.observability.loki_client import LokiClient
from agent.observability.trace_client import TraceClient
from agent.models import Evidence

logger = logging.getLogger("multimodal_hub")

class MultimodalObservabilityHub:
    """可观测性三大支柱统一调度中枢与关联分析引擎"""

    def __init__(
        self,
        prom_client: Optional[PrometheusClient] = None,
        loki_client: Optional[LokiClient] = None,
        trace_client: Optional[TraceClient] = None,
    ):
        self.prom_client = prom_client or PrometheusClient()
        self.loki_client = loki_client or LokiClient()
        self.trace_client = trace_client or TraceClient()

    async def health_check_all(self) -> Dict[str, Any]:
        """批量检测三大支柱客户端健康状态"""
        p_stat = await self.prom_client.health_check()
        l_stat = await self.loki_client.health_check()
        t_stat = await self.trace_client.health_check()
        return {
            "prometheus": p_stat,
            "loki": l_stat,
            "trace": t_stat,
            "all_healthy": p_stat["status"] in ("ok", "warn") and l_stat["status"] in ("ok", "warn") and t_stat["status"] in ("ok", "warn")
        }

    async def correlate_incident(
        self,
        trace_id: Optional[str] = None,
        service_name: Optional[str] = None,
        timestamp: Optional[float] = None,
        window_seconds: int = 60
    ) -> CrossModalCorrelationResult:
        """
        核心跨模态穿透分析:
        TraceID -> 链路瓶颈定位 -> Loki 关联日志抽取 -> Prometheus 突变指标印证 -> 证据链融合
        """
        now = timestamp or time.time()
        incident_id = f"INC-{int(now)}-{trace_id or 'auto'}"

        # 1. 模态一: 链路追踪排查 (Traces)
        trace: Optional[Trace] = None
        critical_path: Optional[CriticalPathAnalysis] = None
        anchor_service = service_name or "unknown-service"

        if trace_id:
            trace = await self.trace_client.get_trace(trace_id)
            if trace:
                critical_path = self.trace_client.analyze_critical_path(trace)
                if critical_path.bottleneck_span:
                    anchor_service = critical_path.bottleneck_span.service_name
                elif trace.services_involved:
                    anchor_service = trace.services_involved[-1]

        # 2. 模态二: 分布式日志流检索 (Logs - Loki)
        # 针对目标锚定服务构建 LogQL
        logql = f'{{app="{anchor_service}"}} |= "error"'
        if trace_id:
            logql = f'{{app="{anchor_service}"}} |= "{trace_id}"'

        loki_res = await self.loki_client.query_range(
            logql=logql,
            start_ns=int((now - window_seconds) * 1_000_000_000),
            end_ns=int((now + 10) * 1_000_000_000),
            limit=50
        )
        correlated_logs: List[LogLine] = []
        for s in loki_res.streams:
            for entry in s.entries:
                correlated_logs.append(entry)

        # 3. 模态三: 时序指标突变印证 (Metrics - Prometheus)
        # 根据锚定服务名称自适应查询关键监控指标 (如连接池、CPU、内存)
        metric_anomalies: List[Dict[str, Any]] = []

        # 查询指标 1: 连接池
        conn_res = await self.prom_client.query_instant(f'hikaricp_connections_active{{app="{anchor_service}"}}')
        for s in conn_res.series:
            val = s.latest_value or 0.0
            if val >= 3.0:  # 超过或达到上限
                metric_anomalies.append({
                    "metric": s.metric_name,
                    "value": val,
                    "threshold": 3.0,
                    "description": f"数据库连接池活跃连接数达上限 ({val}/3), 处于枯竭状态"
                })

        # 查询指标 2: 网关 5xx 错误率
        err_res = await self.prom_client.query_instant('http_server_requests_errors_total{status="504"}')
        for s in err_res.series:
            val = s.latest_value or 0.0
            if val > 0:
                metric_anomalies.append({
                    "metric": s.metric_name,
                    "value": val,
                    "description": f"504 Gateway Timeout 报错频次激增至 {val} 次"
                })

        # 查询指标 3: 内存占用
        mem_res = await self.prom_client.query_instant(f'container_memory_usage_bytes{{container="{anchor_service}"}}')
        for s in mem_res.series:
            val = s.latest_value or 0.0
            val_mb = val / (1024 * 1024)
            if val_mb > 50:
                metric_anomalies.append({
                    "metric": s.metric_name,
                    "value": f"{val_mb:.1f} MB",
                    "description": f"容器堆内存已升至 {val_mb:.1f} MB (高危警戒线)"
                })

        # 4. 跨模态证据融合与根因归纳
        confidence = 0.5
        root_causes = []
        actions = []

        if critical_path and critical_path.bottleneck_span:
            b_span = critical_path.bottleneck_span
            confidence += 0.2
            root_causes.append(f"链路瓶颈指向 [{b_span.service_name}] 的 `{b_span.operation_name}` 操作 (耗时 {b_span.duration_ms:.1f}ms, 占比 {critical_path.bottleneck_percentage}%)")

        if correlated_logs:
            err_log = next((l for l in correlated_logs if l.level in ("ERROR", "FATAL")), correlated_logs[0])
            confidence += 0.2
            root_causes.append(f"服务日志抛出异常: \"{err_log.line}\"")

        if metric_anomalies:
            confidence += 0.1
            anom_desc = "; ".join(a["description"] for a in metric_anomalies)
            root_causes.append(f"物理监控指标印证: {anom_desc}")

        confidence = min(0.99, confidence)

        # 归纳自愈建议
        full_text_search = " ".join(root_causes).lower()
        if "hikari" in full_text_search or "connection" in full_text_search or "pool" in full_text_search:
            fused_cause = "下游数据库连接池耗尽与长事务死锁，导致 HTTP 504 级联网关超时"
            suggested_action = "下发连接池强制排空指令并热重启目标服务容器，释放僵死连接"
        elif "oom" in full_text_search or "memory" in full_text_search:
            fused_cause = "应用堆内存严重泄漏击穿配额上限，触发 Linux OOM-Killer 物理退出"
            suggested_action = "隔离故障容器节点，拉起新实例副本并重置 JVM/堆内存参数"
        else:
            fused_cause = " ; ".join(root_causes) or "未知跨模态综合异常"
            suggested_action = "执行服务健康探针，结合多模态上下文转人工二次复核"

        return CrossModalCorrelationResult(
            incident_id=incident_id,
            anchor_trace_id=trace_id,
            anchor_service=anchor_service,
            anomaly_timestamp=now,
            critical_path=critical_path,
            correlated_logs=correlated_logs,
            metric_anomalies=metric_anomalies,
            confidence_score=round(confidence, 2),
            fused_root_cause=fused_cause,
            suggested_action=suggested_action
        )

    def to_workflow_evidences(self, result: CrossModalCorrelationResult) -> List[Evidence]:
        """将多模态分析结果转换为 LangGraph 状态机兼容的 Evidence 证据链条"""
        evidences: List[Evidence] = []
        
        # 1. 链路证据
        if result.critical_path and result.critical_path.bottleneck_span:
            b = result.critical_path.bottleneck_span
            evidences.append(
                Evidence(
                    source_type="trace",
                    query_or_target=f"jaeger:/api/traces/{result.anchor_trace_id or 'auto'}",
                    observed_value=f"Bottleneck Span: [{b.service_name}] {b.operation_name} (duration={b.duration_ms:.1f}ms, ratio={result.critical_path.bottleneck_percentage}%)",
                    indicates_fault=True
                )
            )

        # 2. 日志证据
        for log in result.correlated_logs[:3]:
            if log.level in ("ERROR", "FATAL"):
                evidences.append(
                    Evidence(
                        source_type="log",
                        query_or_target=f'loki:{{app="{result.anchor_service}"}}',
                        observed_value=log.line,
                        indicates_fault=True
                    )
                )

        # 3. 指标证据
        for m in result.metric_anomalies:
            evidences.append(
                Evidence(
                    source_type="metric",
                    query_or_target=f"prometheus:{m['metric']}",
                    observed_value=f"{m['metric']} = {m['value']} ({m.get('description', '')})",
                    indicates_fault=True
                )
            )

        return evidences

