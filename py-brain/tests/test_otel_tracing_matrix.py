"""
生产级 OpenTelemetry 内部遥测与全链路分布式追踪 (OTel Agent Distributed Tracing) 矩阵测试套件
覆盖:
  一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04)
  二、 业务逻辑交互测试 (TC-BIZ-01 ~ TC-BIZ-04)
  三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
  四、 异常与安全专项测试 (TC-ERR-01, TC-SEC-01, TC-SEC-02, TC-PERF-01)
"""

import asyncio
import time
import re
import unittest
from typing import Dict, Any, List, Optional
from unittest.mock import AsyncMock, MagicMock

from agent.models import (
    TelemetryEvent,
    IncidentSeverity,
    RemediationPlan,
    RemediationAction,
    PreflightSnapshot,
)
from agent.observability.tracer import (
    AgentTracer,
    AgentSpan,
    InMemorySpanExporter,
    ConsoleSpanExporter,
    OTLPJsonExporter,
    Sampler,
    SpanEvent,
    generate_trace_id,
    generate_span_id,
    parse_w3c_traceparent,
    format_w3c_traceparent,
)
from agent.workflows.diagnostics import MultiAgentDiagnosticsWorkflow, IncidentState
from langgraph.checkpoint.memory import MemorySaver


class MockOpsDaemonClient:
    """可控模拟 Go 底座通信客户端"""
    def __init__(self):
        self.sanitize_map: Dict[str, str] = {}
        self.desanitize_map: Dict[str, str] = {}
        self.executed_commands: List[str] = []
        self.simulate_audit_block = False
        self.simulate_exec_failure = False

    async def sanitize(self, session_id: str, raw_text: str) -> Dict[str, Any]:
        # 简单模拟会话级 IP 脱敏: 192.168.1.100 -> __IP_1__
        sanitized = raw_text
        if "192.168.1.100" in sanitized:
            sanitized = sanitized.replace("192.168.1.100", "__IP_1__")
            self.sanitize_map["__IP_1__"] = "192.168.1.100"
        return {"sanitized_text": sanitized, "masked_entities_count": 1}

    async def desanitize(self, session_id: str, sanitized_text: str) -> Dict[str, Any]:
        desanitized = sanitized_text
        if "__IP_1__" in desanitized:
            desanitized = desanitized.replace("__IP_1__", "192.168.1.100")
        if "__IP_2__" in desanitized:
            desanitized = desanitized.replace("__IP_2__", "192.168.1.101")
        return {"desanitized_text": desanitized}

    async def execute_command(self, command: str, execution_id: str, is_dry_run: bool = False):
        self.executed_commands.append(command)
        res = MagicMock()
        res.execution_id = execution_id
        res.is_dry_run = is_dry_run

        if self.simulate_audit_block or any(bad in command for bad in ["rm -rf /", "curl http://evil", "mkfs"]):
            res.blocked_by_audit = True
            res.audit_reason = "Blocked by AST rule: high risk command detected"
            res.exit_code = 126
            res.stdout = ""
            res.command_level = "BLOCKED"
        elif self.simulate_exec_failure:
            res.blocked_by_audit = False
            res.exit_code = 1
            res.stdout = "Command execution failed: quota exceeded"
            res.command_level = "LEVEL_2"
        else:
            res.blocked_by_audit = False
            res.exit_code = 0
            res.stdout = "Command output: success"
            res.command_level = "LEVEL_1"
        return res


class TestOTelTracingMatrix(unittest.IsolatedAsyncioTestCase):
    """OpenTelemetry 分布式追踪 16 项全矩阵测试"""

    def setUp(self):
        self.exporter = InMemorySpanExporter()
        self.tracer = AgentTracer(service_name="test-aiops-agent", sampler=Sampler(1.0), exporters=[self.exporter])
        self.mock_client = MockOpsDaemonClient()

    # ========================================================================
    # 一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04)
    # ========================================================================

    def test_tc_func_01_w3c_traceparent_format_and_hierarchy(self):
        """TC-FUNC-01: W3C TraceContext 格式验证与父子 Span 树形层级关联"""
        trace_id = generate_trace_id()
        span_id = generate_span_id()
        tp = format_w3c_traceparent(trace_id, span_id, sampled=True)

        # 1. 验证 W3C traceparent 标准格式: 00-{32hex}-{16hex}-01
        self.assertTrue(re.match(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$", tp))
        parsed = parse_w3c_traceparent(tp)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["trace_id"], trace_id)
        self.assertEqual(parsed["parent_id"], span_id)
        self.assertTrue(parsed["sampled"])

        # 2. 验证父子 Span 级联继承
        with self.tracer.start_span("parent_op") as p_span:
            with self.tracer.start_span("child_op", parent=p_span) as c_span:
                with self.tracer.start_span("grandchild_op", parent=c_span) as gc_span:
                    pass

        spans = self.exporter.get_finished_spans()
        self.assertEqual(len(spans), 3)

        p = [s for s in spans if s.operation_name == "parent_op"][0]
        c = [s for s in spans if s.operation_name == "child_op"][0]
        gc = [s for s in spans if s.operation_name == "grandchild_op"][0]

        self.assertEqual(c.parent_id, p.span_id)
        self.assertEqual(gc.parent_id, c.span_id)
        self.assertEqual(c.trace_id, p.trace_id)
        self.assertEqual(gc.trace_id, p.trace_id)

        # 3. 验证 build_trace_tree 拓扑构造
        trace_tree = self.tracer.build_trace_tree(spans)
        self.assertIsNotNone(trace_tree)
        self.assertEqual(trace_tree.trace_id, p.trace_id)
        self.assertEqual(trace_tree.root_span.span_id, p.span_id)
        self.assertEqual(len(trace_tree.root_span.children), 1)
        self.assertEqual(trace_tree.root_span.children[0].span_id, c.span_id)
        self.assertEqual(len(trace_tree.root_span.children[0].children), 1)

    async def test_tc_func_02_langgraph_full_node_span_instrumentation(self):
        """TC-FUNC-02: LangGraph 状态图全节点自动化 Span 埋点与耗时监控"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        event = TelemetryEvent(
            incident_id="INC-OTEL-FULL-01",
            service_name="payment-svc",
            alert_name="RedisConnectionPoolExhausted",
            severity=IncidentSeverity.P1,
            timestamp=str(time.time()),
            metrics={"error_rate": 0.15},
            raw_logs="Exception in payment service: connection reset",
        )

        state: IncidentState = {
            "session_id": "sess-otel-full",
            "event": event,
            "thread_id": "thread-otel-full",
        }

        result = await app.ainvoke(state)
        self.assertIsNotNone(result.get("final_healing_report"))

        finished_spans = self.exporter.get_finished_spans()
        op_names = [s.operation_name for s in finished_spans]

        # 验证全量节点均有生成 Span
        expected_ops = [
            "agent.sanitize",
            "agent.triage",
            "agent.metric_worker",
            "agent.log_worker",
            "agent.supervisor",
            "agent.planner",
            "agent.safety_dryrun",
            "agent.execute_and_verify",
            "agent.finalize_report",
        ]
        for op in expected_ops:
            self.assertIn(op, op_names, f"Node operation {op} must have an active span")

        # 验证所有 Span 耗时均合法 (duration_ms >= 0)
        for s in finished_spans:
            self.assertGreaterEqual(s.duration_ms, 0.0)
            self.assertTrue(s.is_finished)
            self.assertIsNotNone(s.end_time_us)

    async def test_tc_func_03_semantic_convention_attribute_mapping(self):
        """TC-FUNC-03: 语义约定属性 (Semantic Conventions) 映射与标准化校验"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        event = TelemetryEvent(
            incident_id="INC-SEM-003",
            service_name="order-center",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp=str(time.time()),
            metrics={"memory_usage_percent": 95.0, "error_rate": 0.08},
            raw_logs="Fatal error: Out of memory killer invoked",
        )

        await app.ainvoke({"event": event, "thread_id": "thread-sem"})

        spans = self.exporter.get_finished_spans()
        supervisor_span = [s for s in spans if s.operation_name == "agent.supervisor"][0]
        exec_span = [s for s in spans if s.operation_name == "agent.execute_and_verify"][0]

        # 验证语义约定属性
        self.assertEqual(supervisor_span.attributes.get("incident.id"), "INC-SEM-003")
        self.assertEqual(supervisor_span.attributes.get("service.name"), "order-center")
        self.assertIn("OOM", supervisor_span.attributes.get("rca.primary_fault", "") or supervisor_span.attributes.get("rca.component", ""))
        self.assertGreater(supervisor_span.attributes.get("rca.confidence", 0.0), 0.8)

        self.assertTrue(exec_span.attributes.get("execution.success"))
        self.assertTrue(exec_span.attributes.get("verifier.passed"))

    async def test_tc_func_04_w3c_traceparent_carrier_extraction_and_injection(self):
        """TC-FUNC-04: 跨进程 W3C traceparent Carrier 上下文解包与下发传递"""
        incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
        incoming_parent_id = "00f067aa0ba902b7"
        w3c_header = f"00-{incoming_trace_id}-{incoming_parent_id}-01"

        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        event = TelemetryEvent(
            incident_id="INC-W3C-CARRIER",
            service_name="cart-svc",
            alert_name="DiskFullAlert",
            severity=IncidentSeverity.P2,
            timestamp=str(time.time()),
            metrics={"disk_usage_percent": 92.0},
            raw_logs="No space left on device",
        )

        # 注入外部传入的 w3c_traceparent
        state: IncidentState = {
            "event": event,
            "w3c_traceparent": w3c_header,
            "thread_id": "thread-w3c",
        }

        res = await app.ainvoke(state)

        # 验证所有生成的 Span 的 TraceID 完全继承外部 TraceID
        spans = self.exporter.get_finished_spans()
        for s in spans:
            self.assertEqual(s.trace_id, incoming_trace_id)

        # 验证首个 Span (agent.sanitize) 的 parent_id 正好是外部 incoming_parent_id
        sanitize_span = [s for s in spans if s.operation_name == "agent.sanitize"][0]
        self.assertEqual(sanitize_span.parent_id, incoming_parent_id)

        # 验证返回的状态中含有有效的下传 traceparent
        self.assertIn(incoming_trace_id, res.get("w3c_traceparent", ""))

    # ========================================================================
    # 二、 业务逻辑交互测试 (TC-BIZ-01 ~ TC-BIZ-04)
    # ========================================================================

    async def test_tc_biz_01_hitl_interrupt_span_persistence_and_resume(self):
        """TC-BIZ-01: 人机审批 (HITL) 中断挂起与断点恢复 Span 链路串联"""
        saver = MemorySaver()
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=True,
        )
        app = workflow.build_graph(checkpointer=saver)

        # 构造高危审批预案
        mock_retriever = MagicMock()
        mock_retriever.search_runbook.return_value = [
            MagicMock(
                score=0.95,
                refusal_message="",
                runbook=MagicMock(
                    id="RB-HIGH-RISK",
                    standard_remediation={
                        "command": "kubectl delete pod -l app=order",
                        "requires_approval": True,
                        "description": "高危强制重建",
                    }
                ),
                model_dump=lambda: {"id": "RB-HIGH-RISK"}
            )
        ]
        workflow.runbook_retriever = mock_retriever

        event = TelemetryEvent(
            incident_id="INC-HITL-OTEL",
            service_name="order-db",
            alert_name="DBDeadlock",
            severity=IncidentSeverity.P1,
            timestamp=str(time.time()),
            metrics={"deadlock": 1.0},
        )
        config = {"configurable": {"thread_id": "thread-hitl-otel"}}

        # 1. 运行至中断点
        await app.ainvoke({"event": event, "thread_id": "thread-hitl-otel"}, config=config)

        # 验证 approval_gate 记录了中断事件
        spans_before = list(self.exporter.get_finished_spans())
        gate_span = [s for s in spans_before if s.operation_name == "agent.approval_gate"][0]
        event_names = [e.name for e in gate_span.events]
        self.assertIn("approval_interrupted", event_names)
        self.assertTrue(gate_span.attributes.get("approval.requires_human"))

        initial_trace_id = gate_span.trace_id

        # 2. 人工核准恢复执行
        from langgraph.types import Command
        resume_cmd = Command(resume={"action": "approved", "comment": "SRE 审批通过"})
        res = await app.ainvoke(resume_cmd, config=config)

        # 验证后续继续执行，且全链路 TraceID 保持一致
        spans_after = self.exporter.get_finished_spans()
        exec_span = [s for s in spans_after if s.operation_name == "agent.execute_and_verify"][0]
        self.assertEqual(exec_span.trace_id, initial_trace_id)
        resumed_gate_span = [s for s in spans_after if s.operation_name == "agent.approval_gate"][-1]
        self.assertEqual(resumed_gate_span.attributes.get("approval.status"), "approved")

    async def test_tc_biz_02_rollback_and_phase2_nested_span_tagging(self):
        """TC-BIZ-02: 自愈失败反向回滚与二阶段重规划嵌套 Span 标签打标"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        event = TelemetryEvent(
            incident_id="INC-REPLAN-TRACE",
            service_name="payment-svc",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp=str(time.time()),
            metrics={"http_5xx_rate": 0.50, "memory_usage_percent": 95.0},  # 触发负向劣化导致回滚
            raw_logs="Out of memory: Kill process 137",
        )

        await app.ainvoke({"event": event, "thread_id": "test-replan-func-03"})

        spans = self.exporter.get_finished_spans()
        rb_span = [s for s in spans if s.operation_name == "agent.rollback"][0]
        replan_span = [s for s in spans if s.operation_name == "agent.replan"][0]

        # 验证回滚 Span 打标
        self.assertTrue(rb_span.attributes.get("rollback.executed"))
        self.assertEqual(rb_span.attributes.get("rollback.status"), "SUCCESS")

        # 验证二阶段重规划 Span 打标
        self.assertEqual(replan_span.attributes.get("plan_phase"), 2)
        self.assertIn("只读", replan_span.attributes.get("fallback_strategy", ""))

        # 验证处于同一 TraceID
        self.assertEqual(rb_span.trace_id, replan_span.trace_id)

    async def test_tc_biz_03_saga_reverse_compensation_child_spans(self):
        """TC-BIZ-03: Saga 多步事务自愈逆序补偿子事件记录"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        # 预设 3 步执行动作
        executed_steps = [
            {"action_id": "act-1", "step_number": 1, "command": "cmd1", "rollback_command": "rb1"},
            {"action_id": "act-2", "step_number": 2, "command": "cmd2", "rollback_command": "rb2"},
            {"action_id": "act-3", "step_number": 3, "command": "cmd3", "rollback_command": "rb3"},
        ]

        state: IncidentState = {
            "event": TelemetryEvent(incident_id="INC-SAGA-TRACE", service_name="order", alert_name="FatalErr", timestamp=str(time.time())),
            "executed_actions": executed_steps,
            "session_id": "sess-saga",
            "thread_id": "thread-saga",
            "trace_id": "saga1234567890123456789012345678",
            "current_span_id": "span123456789012",
        }

        res = await workflow.rollback_node(state)
        self.assertEqual(res["rollback_status"], "SUCCESS")

        spans = self.exporter.get_finished_spans()
        rb_span = [s for s in spans if s.operation_name == "agent.rollback"][0]

        # 验证 Saga 逆序补偿事件记录
        saga_events = [e for e in rb_span.events if e.name == "saga_step_rollback"]
        self.assertEqual(len(saga_events), 3)

        # 逆序验证: 先补偿 step 3，再 step 2，再 step 1
        step_numbers = [e.attributes.get("step_number") for e in saga_events]
        self.assertEqual(step_numbers, [3, 2, 1])

    async def test_tc_biz_04_data_desanitization_isolation_in_span_tags(self):
        """TC-BIZ-04: 数据脱敏隔离防护 (Span 标签与事件绝不泄露明文 IP)"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        event = TelemetryEvent(
            incident_id="INC-LEAK-PREVENT",
            service_name="auth-svc",
            alert_name="LoginFailedSpike",
            severity=IncidentSeverity.P1,
            timestamp=str(time.time()),
            metrics={"error_rate": 0.20},
            raw_logs="Failed auth attempt from raw ip 192.168.1.100 with token secret-token-xyz",
        )

        await app.ainvoke({"event": event, "thread_id": "thread-leak-check"})

        spans = self.exporter.get_finished_spans()
        for s in spans:
            for k, v in s.attributes.items():
                self.assertNotIn("192.168.1.100", str(v), f"Raw IP leaked in attribute {k} of span {s.operation_name}")
                self.assertNotIn("secret-token-xyz", str(v), f"Raw Secret leaked in attribute {k} of span {s.operation_name}")

            for ev in s.events:
                for ek, ev_val in ev.attributes.items():
                    self.assertNotIn("192.168.1.100", str(ev_val), f"Raw IP leaked in event {ev.name} tag {ek}")

    # ========================================================================
    # 三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
    # ========================================================================

    async def test_tc_edge_01_multi_coroutine_async_context_isolation(self):
        """TC-EDGE-01: 多协程高并发下的 contextvars 链路上下文严格隔离"""
        async def coroutine_task(name: str, expected_trace_id: str):
            with self.tracer.start_span(f"op_{name}", trace_id=expected_trace_id) as s:
                current = self.tracer.get_current_span()
                self.assertIsNotNone(current)
                self.assertEqual(current.trace_id, expected_trace_id)
                await asyncio.sleep(0.01)
                # 再次核验防止协程切换后上下文被覆写
                current_after = self.tracer.get_current_span()
                self.assertEqual(current_after.trace_id, expected_trace_id)

        t1 = "11111111111111111111111111111111"
        t2 = "22222222222222222222222222222222"
        await asyncio.gather(
            coroutine_task("task_1", t1),
            coroutine_task("task_2", t2),
        )

        spans = self.exporter.get_finished_spans()
        s1 = [s for s in spans if s.operation_name == "op_task_1"][0]
        s2 = [s for s in spans if s.operation_name == "op_task_2"][0]
        self.assertEqual(s1.trace_id, t1)
        self.assertEqual(s2.trace_id, t2)

    async def test_tc_edge_02_early_exit_graceful_trace_closing(self):
        """TC-EDGE-02: 研判误报与无 SOP 早退场景下的 Trace 优雅收口"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        # P3 且无错误率，判定为误报抖动
        false_alarm_event = TelemetryEvent(
            incident_id="INC-FALSE-ALARM",
            service_name="cron-svc",
            alert_name="MinorJitter",
            severity=IncidentSeverity.P3,
            timestamp=str(time.time()),
            metrics={"error_rate": 0.0},
        )

        res = await app.ainvoke({"event": false_alarm_event, "thread_id": "thread-false-alarm"})
        self.assertTrue(res.get("is_false_alarm"))

        spans = self.exporter.get_finished_spans()
        # 仅执行 sanitize 与 triage，随后优雅收口
        self.assertEqual(len(spans), 2)
        for s in spans:
            self.assertTrue(s.is_finished)
            self.assertEqual(s.status_code, "UNSET")

    def test_tc_edge_03_max_attribute_count_truncation_guardrail(self):
        """TC-EDGE-03: Span 属性键值数量上限 (<=128) 与超长字符截断保护"""
        span = self.tracer.start_span("test_truncation_span")

        # 写入 200 个属性，验证最多截断为 128 个
        for i in range(200):
            span.set_attribute(f"key_{i}", f"value_{i}")
        self.assertLessEqual(len(span.attributes), 128)
        span.end()

        # 写入 5000 字符的巨大文本，验证截断为 <= 2050 字符
        span2 = self.tracer.start_span("test_huge_val_span")
        huge_str = "A" * 5000
        span2.set_attribute("huge_key", huge_str)
        val = span2.attributes["huge_key"]
        self.assertTrue(val.endswith("...[TRUNCATED]"))
        self.assertLess(len(val), 2050)
        span2.end()

    def test_tc_edge_04_sampling_rate_control(self):
        """TC-EDGE-04: 采样率控制 (Sampler: AlwaysOff, AlwaysOn, Ratio)"""
        # 1. 0.0% 全关采样
        exp_off = InMemorySpanExporter()
        tracer_off = AgentTracer(sampler=Sampler(0.0), exporters=[exp_off])
        with tracer_off.start_span("span_off"):
            pass
        self.assertEqual(len(exp_off.get_finished_spans()), 0)

        # 2. 100% 全开采样
        exp_on = InMemorySpanExporter()
        tracer_on = AgentTracer(sampler=Sampler(1.0), exporters=[exp_on])
        with tracer_on.start_span("span_on"):
            pass
        self.assertEqual(len(exp_on.get_finished_spans()), 1)

        # 3. 50% 比率采样 (确定性 Hash 验证)
        sampler_half = Sampler(0.5)
        # 验证基于 TraceID 哈希的确定性
        sampled_count = 0
        total = 100
        for _ in range(total):
            tid = generate_trace_id()
            if sampler_half.should_sample(tid):
                sampled_count += 1
        # 100 次在 0.5 概率下，大致在 30 ~ 70 之间
        self.assertTrue(30 <= sampled_count <= 70)

    # ========================================================================
    # 四、 异常与安全专项测试 (TC-ERR-01, TC-SEC-01, TC-SEC-02, TC-PERF-01)
    # ========================================================================

    def test_tc_err_01_uncaught_exception_span_recording(self):
        """TC-ERR-01: 未捕获异常自动堆栈记录 (record_exception) 与状态置 ERROR"""
        span = None
        try:
            with self.tracer.start_span("crashing_op") as s:
                span = s
                raise RuntimeError("Database connection pool fatal crash")
        except RuntimeError:
            pass

        self.assertIsNotNone(span)
        self.assertTrue(span.is_error)
        self.assertEqual(span.status_code, "ERROR")
        self.assertIn("Database connection pool fatal crash", span.status_description)

        # 验证异常事件包含 stacktrace
        exc_event = [e for e in span.events if e.name == "exception"][0]
        self.assertEqual(exc_event.attributes.get("exception.type"), "RuntimeError")
        self.assertIn("RuntimeError", exc_event.attributes.get("exception.stacktrace", ""))

    async def test_tc_sec_01_ast_security_audit_blocked_span_event(self):
        """TC-SEC-01: AST 安全审计阻断违规指令瞬时事件与状态标脏"""
        workflow = MultiAgentDiagnosticsWorkflow(
            client=self.mock_client,
            tracer=self.tracer,
            enable_hitl=False,
        )
        app = workflow.build_graph()

        # 制造越界沙箱逃逸指令 (rm -rf /)
        dangerous_plan = RemediationPlan(
            incident_id="INC-SEC-BLOCKED",
            risk_assessment="High risk destructive command",
            actions=[
                RemediationAction(
                    action_id="act-danger-1",
                    command="rm -rf /",
                    description="高危越界清除",
                )
            ]
        )

        state: IncidentState = {
            "event": TelemetryEvent(incident_id="INC-SEC-BLOCKED", service_name="auth", alert_name="DangerousCommand", timestamp=str(time.time())),
            "remediation_plan": dangerous_plan,
            "session_id": "sess-sec",
            "thread_id": "thread-sec",
        }

        res = await workflow.safety_dryrun_node(state)
        self.assertFalse(res.get("dry_run_passed"))

        spans = self.exporter.get_finished_spans()
        dryrun_span = [s for s in spans if s.operation_name == "agent.safety_dryrun"][0]

        # 验证 Span 状态为 ERROR 且记录 ast_blocked 事件
        self.assertTrue(dryrun_span.is_error)
        self.assertEqual(dryrun_span.status_code, "ERROR")
        blocked_events = [e for e in dryrun_span.events if e.name == "ast_blocked"]
        self.assertEqual(len(blocked_events), 1)

    def test_tc_sec_02_otlp_exporter_network_failure_non_blocking_fallback(self):
        """TC-SEC-02: OTLP 远端采集器失联/不可达时的非阻塞静默熔断降级"""
        # 指向一个不存在的黑洞端口
        dead_endpoint = "http://127.0.0.1:59999"
        otlp_exporter = OTLPJsonExporter(endpoint=dead_endpoint, timeout_seconds=0.1)

        tracer = AgentTracer(service_name="test-otlp", exporters=[otlp_exporter])

        # 执行 Span 结束导出，断言绝不抛出异常导致流程挂起或中断
        start_t = time.time()
        with tracer.start_span("op_drop") as s:
            s.set_attribute("test_idx", 1)

        elapsed = time.time() - start_t
        # 验证非阻塞平稳降级 (无未捕获异常抛出，耗时受控)
        self.assertLess(elapsed, 5.0)

    def test_tc_perf_01_tracer_overhead_latency_benchmark(self):
        """TC-PERF-01: Tracer 内部遥测性能基准测试 (< 1ms per span)"""
        count = 1000
        start_t = time.perf_counter()

        for i in range(count):
            with self.tracer.start_span("benchmark_span") as s:
                s.set_attribute("index", i)
                s.set_attribute("service", "benchmark")
                s.add_event("tick", {"step": i})

        total_elapsed_s = time.perf_counter() - start_t
        avg_latency_ms = (total_elapsed_s / count) * 1000.0

        # 断言单 Span 追踪开销低于 0.2ms (严格远优于 1ms 要求)
        self.assertLess(avg_latency_ms, 0.2, f"Span overhead {avg_latency_ms:.4f}ms exceeds 0.2ms threshold")


if __name__ == "__main__":
    unittest.main()
