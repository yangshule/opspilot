"""
多模态可观测性 (Multimodal Observability) 核心数据模型
涵盖时序指标 (Metrics)、分布式日志流 (Logs)、调用链路 (Traces) 及跨模态联合分析模型。
"""
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field

# ============================================================================
# 1. 时序指标模型 (Metrics - Prometheus / VictoriaMetrics)
# ============================================================================

class MetricPoint(BaseModel):
    timestamp: float = Field(description="时间戳（秒）")
    value: float = Field(description="指标标量值")

class MetricSeries(BaseModel):
    metric_name: str = Field(description="指标标识或 __name__")
    labels: Dict[str, str] = Field(default_factory=dict, description="指标维度标签字典")
    values: List[MetricPoint] = Field(default_factory=list, description="时序数据点列表")
    latest_value: Optional[float] = Field(default=None, description="最新采样值")

class MetricQueryResult(BaseModel):
    query: str = Field(description="执行的 PromQL/MetricsQL 表达式")
    status: str = Field(description="查询状态: success / nodata / error")
    series: List[MetricSeries] = Field(default_factory=list, description="匹配的时间序列列表")
    summary: str = Field(description="可读性摘要")
    is_live: bool = Field(default=False, description="是否来自真实线上实例")


# ============================================================================
# 2. 分布式日志流模型 (Logs - Grafana Loki)
# ============================================================================

class LogLine(BaseModel):
    timestamp_ns: int = Field(description="纳秒级时间戳")
    timestamp_str: str = Field(default="", description="格式化时间字符串")
    line: str = Field(description="原始日志文本")
    level: str = Field(default="INFO", description="提取的日志级别: INFO/WARN/ERROR/FATAL")
    trace_id: Optional[str] = Field(default=None, description="内嵌关联的 TraceID")
    structured_data: Dict[str, Any] = Field(default_factory=dict, description="JSON 解构字段")

class LogStream(BaseModel):
    labels: Dict[str, str] = Field(default_factory=dict, description="Loki 流标签 (如 app, instance, job)")
    entries: List[LogLine] = Field(default_factory=list, description="日志行记录序列")

class LokiQueryResult(BaseModel):
    logql: str = Field(description="执行的 LogQL 查询表达式")
    status: str = Field(description="查询状态: success / nodata / error")
    streams: List[LogStream] = Field(default_factory=list, description="返回的日志流列表")
    total_lines: int = Field(default=0, description="命中总日志行数")
    error_lines_count: int = Field(default=0, description="其中 ERROR 级别行数")
    summary: str = Field(description="可读性摘要")
    is_live: bool = Field(default=False, description="是否来自真实线上实例")


# ============================================================================
# 3. 分布式调用链路模型 (Traces - Jaeger / OpenTelemetry / Tempo)
# ============================================================================

class Span(BaseModel):
    span_id: str = Field(description="Span 唯一 ID")
    trace_id: str = Field(description="所属 Trace ID")
    parent_id: Optional[str] = Field(default=None, description="父级 Span ID，根 Span 为 None")
    operation_name: str = Field(description="操作名称/接口名称")
    service_name: str = Field(description="归属微服务名")
    start_time_us: int = Field(description="微秒级起始时间戳")
    duration_ms: float = Field(description="Span 耗时（毫秒）")
    is_error: bool = Field(default=False, description="是否存在异常/错误标记")
    tags: Dict[str, Any] = Field(default_factory=dict, description="Span 属性标签 (http.status_code, db.statement 等)")
    children: List['Span'] = Field(default_factory=list, description="直接子级 Span 节点")

class Trace(BaseModel):
    trace_id: str = Field(description="全局链路 Trace ID")
    root_span: Optional[Span] = Field(default=None, description="调用链根节点")
    spans: List[Span] = Field(default_factory=list, description="扁平 Span 列表")
    total_duration_ms: float = Field(default=0.0, description="链路全流程耗时（毫秒）")
    has_error: bool = Field(default=False, description="全链路是否存在错误 Span")
    services_involved: List[str] = Field(default_factory=list, description="涉及的所有微服务集合")

class CriticalPathAnalysis(BaseModel):
    trace_id: str
    total_duration_ms: float
    bottleneck_span: Optional[Span] = Field(default=None, description="关键耗时瓶颈 Span")
    bottleneck_percentage: float = Field(default=0.0, description="瓶颈 Span 耗时占全链百分比")
    error_spans: List[Span] = Field(default_factory=list, description="所有标注错误的 Span 列表")
    recommendation: str = Field(default="", description="基于拓扑分析的根因建议")


# ============================================================================
# 4. 跨模态联合分析模型 (Cross-Modal Correlation)
# ============================================================================

class CrossModalCorrelationResult(BaseModel):
    incident_id: str = Field(description="故障关联分析事件 ID")
    anchor_trace_id: Optional[str] = Field(default=None, description="锚点 Trace ID")
    anchor_service: str = Field(description="主责任微服务")
    anomaly_timestamp: float = Field(description="故障时间戳（秒）")
    
    # 三大模态证据聚合
    critical_path: Optional[CriticalPathAnalysis] = Field(default=None, description="链路瓶颈分析")
    correlated_logs: List[LogLine] = Field(default_factory=list, description="时间窗口内关联错误日志")
    metric_anomalies: List[Dict[str, Any]] = Field(default_factory=list, description="突变指标峰值点")
    
    # 综合研判
    confidence_score: float = Field(default=0.0, description="多模态印证置信度 (0.0~1.0)")
    fused_root_cause: str = Field(description="多模态交叉印证后的综合根因")
    suggested_action: str = Field(description="自愈处置建议")
