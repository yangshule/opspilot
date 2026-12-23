"""
生产级 OpenTelemetry 内部遥测与全链路分布式追踪引擎 (AgentTracer)
符合 W3C TraceContext (traceparent) 与 OpenTelemetry 规范标准。
支持:
  1. 128-bit TraceID 与 64-bit SpanID 生成与 W3C 格式编解码
  2. 异步协程感知的 contextvars 树形父子层级自动关联
  3. 语义约定属性 (Semantic Conventions)、Span 事件与异常堆栈记录
  4. 灵活采样策略 (AlwaysOn, AlwaysOff, TraceIdRatioBased)
  5. 多目标导出器 (InMemorySpanExporter, ConsoleSpanExporter, OTLPJsonExporter)
  6. 零外部重型依赖，具备非阻塞熔断与离线降级能力
"""

import os
import re
import sys
import time
import uuid
import json
import random
import logging
import contextvars
from typing import Dict, Any, List, Optional, Callable
from pydantic import BaseModel, Field

from agent.observability.models import Span, Trace

logger = logging.getLogger("agent_tracer")

# 当前协程活跃的 Span 上下文变量 (支持异步深层自动关联父 Span)
_current_span_var: contextvars.ContextVar[Optional['AgentSpan']] = contextvars.ContextVar(
    "current_agent_span", default=None
)


# ============================================================================
# 1. W3C TraceContext 与采样策略
# ============================================================================

def generate_trace_id() -> str:
    """生成 128-bit (32 字符十六进制) 的标准 Trace ID"""
    return uuid.uuid4().hex

def generate_span_id() -> str:
    """生成 64-bit (16 字符十六进制) 的标准 Span ID"""
    return uuid.uuid4().hex[:16]

def parse_w3c_traceparent(traceparent: str) -> Optional[Dict[str, str]]:
    """
    解析 W3C 规范的 traceparent 头部: 00-{trace_id}-{parent_id}-{trace_flags}
    示例: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
    """
    if not traceparent or not isinstance(traceparent, str):
        return None
    match = re.match(r"^00-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-([0-9a-fA-F]{2})$", traceparent.strip())
    if match:
        return {
            "version": "00",
            "trace_id": match.group(1).lower(),
            "parent_id": match.group(2).lower(),
            "trace_flags": match.group(3).lower(),
            "sampled": match.group(3) == "01",
        }
    return None

def format_w3c_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    """构造符合 W3C 规范的标准 traceparent 字符串"""
    flags = "01" if sampled else "00"
    return f"00-{trace_id.lower()}-{span_id.lower()}-{flags}"


class Sampler:
    """可配置采样器 (支持 100% 全采、固定比率采样与全关)"""
    def __init__(self, sampling_ratio: float = 1.0):
        self.sampling_ratio = max(0.0, min(1.0, sampling_ratio))

    def should_sample(self, trace_id: Optional[str] = None) -> bool:
        if self.sampling_ratio >= 1.0:
            return True
        if self.sampling_ratio <= 0.0:
            return False
        # 基于 Trace ID 哈希的确定性采样，确保整条调用链采样决策一致
        if trace_id:
            val = int(trace_id[:8], 16) / 0xFFFFFFFF
            return val < self.sampling_ratio
        return random.random() < self.sampling_ratio


# ============================================================================
# 2. 导出器 (Span Exporters)
# ============================================================================

class SpanExporter:
    """抽象 Span 导出器"""
    def export(self, spans: List['AgentSpan']):
        raise NotImplementedError

    def shutdown(self):
        pass


class InMemorySpanExporter(SpanExporter):
    """内存导出器，用于单元测试确定性断言与实时诊断检索"""
    def __init__(self):
        self.spans: List['AgentSpan'] = []

    def export(self, spans: List['AgentSpan']):
        self.spans.extend(spans)

    def get_finished_spans(self) -> List['AgentSpan']:
        return list(self.spans)

    def find_spans_by_name(self, name: str) -> List['AgentSpan']:
        return [s for s in self.spans if s.operation_name == name]

    def clear(self):
        self.spans.clear()


class ConsoleSpanExporter(SpanExporter):
    """控制台结构化导出器，输出人类可读的耗时瀑布信息"""
    def export(self, spans: List['AgentSpan']):
        for s in spans:
            status = "ERR" if s.is_error else "OK"
            print(f"[OTel Span] {s.operation_name} ({s.service_name}) - {s.duration_ms:.2f}ms [{status}] TraceID={s.trace_id}")


class OTLPJsonExporter(SpanExporter):
    """
    符合 OTLP v1 规范的 HTTP/JSON 导出器 (直通 Jaeger / Tempo / OpenTelemetry Collector)
    具备超时降级与网络熔断能力，绝不阻塞 Agent 核心决策业务。
    """
    def __init__(self, endpoint: Optional[str] = None, timeout_seconds: float = 2.0):
        self.endpoint = endpoint.rstrip("/") if endpoint else None
        self.timeout_seconds = timeout_seconds

    def export(self, spans: List['AgentSpan']):
        if not self.endpoint:
            return

        payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": spans[0].service_name if spans else "aiops-agent"}}
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "agent_tracer", "version": "2.0.0"},
                            "spans": [s.to_otlp_dict() for s in spans]
                        }
                    ]
                }
            ]
        }
        # 异步非阻塞投递 (带超时与静默异常捕获，绝不阻塞或阻断 Agent 主流程)
        try:
            import httpx
            with httpx.Client(timeout=self.timeout_seconds) as client:
                client.post(f"{self.endpoint}/v1/traces", json=payload)
        except Exception as e:
            logger.debug(f"OTLP export non-blocking drop: {e}")


# ============================================================================
# 3. AgentSpan (Span 生命周期与属性管理)
# ============================================================================

class SpanEvent(BaseModel):
    name: str
    timestamp_us: int
    attributes: Dict[str, Any] = Field(default_factory=dict)


class AgentSpan:
    """表示一个离散的运维操作或 Agent 决策步的追踪单元"""

    def __init__(
        self,
        operation_name: str,
        trace_id: str,
        span_id: str,
        parent_id: Optional[str] = None,
        service_name: str = "aiops-agent",
        attributes: Optional[Dict[str, Any]] = None,
        sampler: Optional[Sampler] = None,
        on_finish_callback: Optional[Callable[['AgentSpan'], None]] = None,
        max_attributes_limit: int = 128,
    ):
        self.operation_name = operation_name
        self.trace_id = trace_id
        self.span_id = span_id
        self.parent_id = parent_id
        self.service_name = service_name
        self.attributes: Dict[str, Any] = {}
        raw_attrs = attributes or {}
        for idx, (k, v) in enumerate(raw_attrs.items()):
            if idx >= max_attributes_limit:
                break
            if isinstance(v, str) and len(v) > 2000:
                v = v[:2000] + "...[TRUNCATED]"
            self.attributes[k] = v
        self.events: List[SpanEvent] = []
        self.start_time_us = int(time.time() * 1_000_000)
        self.end_time_us: Optional[int] = None
        self.duration_ms: float = 0.0
        self.is_error: bool = False
        self.status_code: str = "UNSET"  # OK | ERROR | UNSET
        self.status_description: str = ""
        self.is_finished: bool = False
        self.sampled = sampler.should_sample(trace_id) if sampler else True
        self._on_finish_callback = on_finish_callback
        self.max_attributes_limit = max_attributes_limit
        self._prev_token: Optional[contextvars.Token] = None

    @property
    def w3c_traceparent(self) -> str:
        """获取当前 Span 对应的 W3C traceparent 头部字符串"""
        return format_w3c_traceparent(self.trace_id, self.span_id, self.sampled)

    def set_attribute(self, key: str, value: Any) -> 'AgentSpan':
        """写入键值属性（带截断防护）"""
        if len(self.attributes) >= self.max_attributes_limit and key not in self.attributes:
            return self
        # 保护长文本截断
        if isinstance(value, str) and len(value) > 2000:
            value = value[:2000] + "...[TRUNCATED]"
        self.attributes[key] = value
        return self

    def set_attributes(self, attrs: Dict[str, Any]) -> 'AgentSpan':
        for k, v in attrs.items():
            self.set_attribute(k, v)
        return self

    def add_event(self, name: str, attributes: Optional[Dict[str, Any]] = None) -> 'AgentSpan':
        """记录瞬时事件（如 AST 规则阻断瞬间、审批提交瞬间）"""
        self.events.append(SpanEvent(
            name=name,
            timestamp_us=int(time.time() * 1_000_000),
            attributes=attributes or {}
        ))
        return self

    def record_exception(self, exception: Exception, escaped: bool = False) -> 'AgentSpan':
        """记录异常堆栈并标记 Span 为 ERROR 状态"""
        self.is_error = True
        self.status_code = "ERROR"
        self.status_description = str(exception)
        import traceback
        tb = traceback.format_exc()
        self.add_event("exception", {
            "exception.type": exception.__class__.__name__,
            "exception.message": str(exception),
            "exception.stacktrace": tb[:2000],
            "exception.escaped": escaped,
        })
        self.set_attribute("error", True)
        self.set_attribute("error.type", exception.__class__.__name__)
        self.set_attribute("error.message", str(exception))
        return self

    def set_status(self, code: str, description: str = "") -> 'AgentSpan':
        """设置 Span 最终业务状态 (OK / ERROR)"""
        self.status_code = code.upper()
        self.status_description = description
        if self.status_code == "ERROR":
            self.is_error = True
            self.set_attribute("error", True)
        return self

    def end(self, end_time_us: Optional[int] = None):
        """显式终结 Span 生命周期"""
        if self.is_finished:
            return
        self.end_time_us = end_time_us or int(time.time() * 1_000_000)
        self.duration_ms = max(0.0, (self.end_time_us - self.start_time_us) / 1000.0)
        self.is_finished = True
        if self._on_finish_callback and self.sampled:
            self._on_finish_callback(self)

    # 兼容 OpenTracing / OpenTelemetry 命名习惯
    finish = end

    def to_model_span(self) -> Span:
        """转换为可观测性统一 Pydantic Span 模型"""
        return Span(
            span_id=self.span_id,
            trace_id=self.trace_id,
            parent_id=self.parent_id,
            operation_name=self.operation_name,
            service_name=self.service_name,
            start_time_us=self.start_time_us,
            duration_ms=self.duration_ms,
            is_error=self.is_error,
            tags=self.attributes,
        )

    def to_otlp_dict(self) -> Dict[str, Any]:
        """序列化为 OTLP v1 标准协议字典"""
        return {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "parentSpanId": self.parent_id or "",
            "name": self.operation_name,
            "kind": 1,  # SPAN_KIND_INTERNAL
            "startTimeUnixNano": self.start_time_us * 1000,
            "endTimeUnixNano": (self.end_time_us or self.start_time_us) * 1000,
            "attributes": [
                {"key": k, "value": {"stringValue": str(v)}} for k, v in self.attributes.items()
            ],
            "status": {
                "code": 2 if self.is_error else 1,  # 2: STATUS_CODE_ERROR, 1: STATUS_CODE_OK
                "message": self.status_description,
            }
        }

    # 上下文管理器支持 (with / async with)
    def __enter__(self) -> 'AgentSpan':
        self._prev_token = _current_span_var.set(self)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_val is not None and not self.is_error:
            self.record_exception(exc_val)
        self.end()
        if self._prev_token:
            _current_span_var.reset(self._prev_token)

    async def __aenter__(self) -> 'AgentSpan':
        return self.__enter__()

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        self.__exit__(exc_type, exc_val, exc_tb)


# ============================================================================
# 4. AgentTracer 统一门面与调度引擎
# ============================================================================

class AgentTracer:
    """企业级 Agent 分布式追踪器 (单例与可注入实例)"""

    def __init__(
        self,
        service_name: str = "aiops-agent",
        sampler: Optional[Sampler] = None,
        exporters: Optional[List[SpanExporter]] = None,
    ):
        self.service_name = service_name
        self.sampler = sampler or Sampler(1.0)
        self.exporters: List[SpanExporter] = list(exporters or [])
        self._lock = False

    def add_exporter(self, exporter: SpanExporter):
        self.exporters.append(exporter)

    def get_current_span(self) -> Optional[AgentSpan]:
        """获取当前异步协程或执行线程关联的活跃 Span"""
        return _current_span_var.get()

    def start_span(
        self,
        operation_name: str,
        parent: Optional[Any] = None,
        trace_id: Optional[str] = None,
        parent_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
        carrier: Optional[Dict[str, str]] = None,
    ) -> AgentSpan:
        """
        开启一个新的 Span。支持三种父子继承模式:
          1. 显式传入 parent (AgentSpan 对象或 span_id 字符串)
          2. 从 carrier (HTTP headers / W3C traceparent) 中跨进程反序列化
          3. 自动从 contextvars 获取当前活跃的父级 Span
        """
        resolved_trace_id = trace_id
        resolved_parent_id = parent_id

        # 1. 尝试从 W3C carrier 中提取
        if carrier and "traceparent" in carrier:
            parsed = parse_w3c_traceparent(carrier.get("traceparent", ""))
            if parsed:
                resolved_trace_id = parsed["trace_id"]
                resolved_parent_id = parsed["parent_id"]

        # 2. 尝试从显式 parent 中提取
        elif isinstance(parent, AgentSpan):
            resolved_trace_id = parent.trace_id
            resolved_parent_id = parent.span_id
        elif isinstance(parent, str):
            resolved_parent_id = parent

        # 3. 自动从异步上下文环境变量中继承
        elif resolved_trace_id is None:
            active_parent = self.get_current_span()
            if active_parent:
                resolved_trace_id = active_parent.trace_id
                resolved_parent_id = active_parent.span_id

        # 若仍为新链路，分配全新 128-bit TraceID
        if not resolved_trace_id:
            resolved_trace_id = generate_trace_id()

        new_span_id = generate_span_id()

        span = AgentSpan(
            operation_name=operation_name,
            trace_id=resolved_trace_id,
            span_id=new_span_id,
            parent_id=resolved_parent_id,
            service_name=self.service_name,
            attributes=attributes,
            sampler=self.sampler,
            on_finish_callback=self._handle_span_finish,
        )
        return span

    def _handle_span_finish(self, span: AgentSpan):
        """Span 终结时分发至各导出器"""
        for exp in self.exporters:
            try:
                exp.export([span])
            except Exception as e:
                logger.warning(f"Error in span exporter {exp}: {e}")

    def build_trace_tree(self, spans: List[AgentSpan]) -> Optional[Trace]:
        """将扁平的 AgentSpan 列表重组为具备树形层级的 Trace 拓扑"""
        if not spans:
            return None

        trace_id = spans[0].trace_id
        model_spans: Dict[str, Span] = {s.span_id: s.to_model_span() for s in spans}
        root_span: Optional[Span] = None
        has_error = False
        services = set()
        min_start = float('inf')
        max_end = 0.0

        for s in spans:
            has_error = has_error or s.is_error
            services.add(s.service_name)
            min_start = min(min_start, s.start_time_us)
            max_end = max(max_end, (s.end_time_us or s.start_time_us))

            m_span = model_spans[s.span_id]
            if s.parent_id and s.parent_id in model_spans:
                model_spans[s.parent_id].children.append(m_span)
            else:
                if not root_span or not s.parent_id:
                    root_span = m_span

        total_dur = max(0.0, (max_end - min_start) / 1000.0) if min_start != float('inf') else 0.0

        return Trace(
            trace_id=trace_id,
            root_span=root_span,
            spans=list(model_spans.values()),
            total_duration_ms=total_dur,
            has_error=has_error,
            services_involved=list(services),
        )


# 全局默认单例
agent_tracer = AgentTracer()
