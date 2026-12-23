"""
大模型动态自适应回滚与二阶段重规划 (Adaptive Fallback & Re-Planning 2.0) 全矩阵评测套件
涵盖 16 项高标准生产级评测用例:
  一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04): 变更前快照、动态回滚、二阶段闭环、配额超限降级
  二、 业务逻辑交互 (TC-BIZ-01 ~ TC-BIZ-04): 失败路径剪枝、风险跃迁HITL、Saga逆序补偿、跨主机脱敏一致性
  三、 边界值与等价类 (TC-EDGE-01 ~ TC-EDGE-04): 抖动容忍带、不可逆动作备份转换、两阶段上限硬熔断、RAG空集诚实早退
  四、 异常安全与性能 (TC-ERR-01, TC-SEC-01, TC-SEC-02, TC-PERF-01): 回滚失败P0熔断、沙箱逃逸AST拦截、假指标欺骗防御、延迟基准
"""

import os
import sys
import time
import asyncio
import unittest
from typing import Dict, Any, List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from langgraph.checkpoint.memory import MemorySaver

from agent.models import (
    TelemetryEvent,
    IncidentSeverity,
    Evidence,
    RootCauseReport,
    RemediationAction,
    RemediationPlan,
    PreflightSnapshot,
)
from agent.workflows.diagnostics import MultiAgentDiagnosticsWorkflow, IncidentState
from agent.client import CommandExecutionResult


# ============================================================================
# 自治高效 Mock 客户端 (支持模拟回滚失败、脱敏还原与 AST 审计)
# ============================================================================

class MockAdaptiveOpsClient:
    """自包含 Mock 客户端，支持可编程的命令执行与回滚失败模拟"""
    def __init__(self, fail_rollback: bool = False, fail_command: Optional[str] = None, fail_stdout: Optional[str] = None):
        self.sessions: Dict[str, Dict[str, str]] = {}
        self.executed_commands: List[str] = []
        self.fail_rollback = fail_rollback
        self.fail_command = fail_command
        self.fail_stdout = fail_stdout

    async def sanitize(self, session_id: str, text: str) -> Dict[str, Any]:
        import re
        self.sessions.setdefault(session_id, {})
        mapping = self.sessions[session_id]

        def ip_sub(m):
            ip = m.group(0)
            for ph, val in mapping.items():
                if val == ip:
                    return ph
            ph = f"__IP_{len(mapping) + 1}__"
            mapping[ph] = ip
            return ph

        sanitized = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', ip_sub, text)
        sanitized = re.sub(r'Bearer\s+[a-zA-Z0-9_\-\.]+', 'Bearer __TOKEN_1__', sanitized)
        return {"session_id": session_id, "sanitized_text": sanitized}

    async def desanitize(self, session_id: str, text: str) -> Dict[str, Any]:
        mapping = self.sessions.get(session_id, {})
        res = text
        for ph, val in mapping.items():
            res = res.replace(ph, val)
        return {"session_id": session_id, "desanitized_text": res}

    async def execute_command(self, command: str, execution_id: str = "exec", is_dry_run: bool = False, **kwargs):
        self.executed_commands.append(command)

        # 模拟回滚指令失败场景 (TC-ERR-01)
        if "rollback" in execution_id and self.fail_rollback:
            return CommandExecutionResult(
                execution_id=execution_id,
                exit_code=1,
                stdout="Rollback Error: failed to restore previous state (Resource busy / permission denied)",
                blocked_by_audit=False,
                command_level="Mutating",
            )

        # 模拟特定指令失败
        if self.fail_command and self.fail_command in command:
            return CommandExecutionResult(
                execution_id=execution_id,
                exit_code=1,
                stdout=self.fail_stdout or f"Error: command failed [{command}]",
                blocked_by_audit=False,
                command_level="Mutating",
            )

        # 模拟 AST 审计拦截高危破坏性指令与沙箱逃逸 (TC-SEC-01)
        if any(bad in command for bad in ["curl http://evil", "rm -rf /", "mkfs", "rm -rf /var/log/*"]):
            return CommandExecutionResult(
                execution_id=execution_id,
                exit_code=1,
                blocked_by_audit=True,
                audit_reason="Go AST Guardrail: 拦截到高危破坏性指令与越界逃逸路径",
            )

        return CommandExecutionResult(
            execution_id=execution_id,
            exit_code=0,
            stdout=f"[Exec] {command} 执行完成",
            blocked_by_audit=False,
            command_level="Mutating",
        )


# ============================================================================
# 自适应回滚与二阶段重规划评测套件 (TestAdaptiveReplanMatrix)
# ============================================================================

class TestAdaptiveReplanMatrix(unittest.IsolatedAsyncioTestCase):
    """
    大模型动态自适应重试与回滚策略强化 (Adaptive Fallback & Re-Planning 2.0) 16 项全景矩阵测试
    """

    # ------------------------------------------------------------------------
    # 一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04)
    # ------------------------------------------------------------------------

    async def test_tc_func_01_preflight_snapshot_and_reverse_primitive(self):
        """TC-FUNC-01: 一阶段变更前基线快照 (Pre-flight Snapshot) 与逆向回滚原语自动生成"""
        event = TelemetryEvent(
            incident_id="tc-func-01",
            service_name="order-svc",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Out of memory: Kill process 137",
            metrics={"replicas": 3, "memory_usage_percent": 94.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-func-01",
            "event": event,
            "thread_id": "test-func-01",
        }

        final_state = await graph.ainvoke(initial_state)

        # 1. 验证 Pre-flight 快照成功持久化并记录基线
        snapshot = final_state.get("preflight_snapshot")
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.resource_id, "deployment/order-svc")
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(snapshot.replicas, 3)
        self.assertIn("REVISION", snapshot.env_baseline)

        # 2. 验证预先生成的成对逆向回滚原语
        self.assertEqual(snapshot.rollback_primitive, "kubectl rollout undo deployment/order-svc")

    async def test_tc_func_02_negative_side_effect_dynamic_rollback(self):
        """TC-FUNC-02: 一阶段修复引发指标负向劣化时的动态自适应回滚 (5xx 飙升至 45% 触发回滚)"""
        event = TelemetryEvent(
            incident_id="tc-func-02",
            service_name="payment-svc",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Out of memory: Kill process 137",
            # 模拟执行调大线程池后下游连接打满，5xx 错误率飙升至 45%
            metrics={"http_5xx_rate": 0.45, "memory_usage_percent": 95.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-func-02",
            "event": event,
            "thread_id": "test-func-02",
        }

        final_state = await graph.ainvoke(initial_state)

        # 验证检测到负向劣化并触发自动动态回滚
        self.assertTrue(final_state.get("negative_side_effect"))
        self.assertTrue(final_state.get("rollback_executed"))
        self.assertEqual(final_state.get("rollback_status"), "SUCCESS")
        history = final_state.get("rollback_history", [])
        self.assertGreaterEqual(len(history), 1)
        self.assertIn("docker stop payment-svc", history[0]["rollback_command"])

    async def test_tc_func_03_two_stage_replanning_closed_loop(self):
        """TC-FUNC-03: 携带失败上下文的二阶段重规划 (Two-Stage Re-planning) 达成自愈闭环"""
        event = TelemetryEvent(
            incident_id="tc-func-03",
            service_name="order-gateway",
            alert_name="ServiceReloadFailure",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="unknown directive 'proxy_pas' in nginx.conf:45",
            metrics={"status_code_5xx": 15.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-func-03",
            "event": event,
            "thread_id": "test-replan-func-03",  # 首轮模拟验证未通过
        }

        final_state = await graph.ainvoke(initial_state)

        # 验证二阶段重规划生效并切换到只读降级开关方案闭环
        self.assertEqual(final_state.get("plan_phase"), 2)
        self.assertTrue(final_state.get("verifier_passed"))
        plan = final_state.get("remediation_plan")
        self.assertIsNotNone(plan)
        self.assertIn("read_only=true", plan.actions[0].command)
        self.assertIn("故障自愈完成报告", final_state.get("final_healing_report", ""))

    async def test_tc_func_04_resource_quota_exceeded_adaptive_fallback(self):
        """TC-FUNC-04: 底层资源受限 (ResourceQuota Exceeded) 驱动自适应降级重规划"""
        event = TelemetryEvent(
            incident_id="tc-func-04",
            service_name="batch-worker",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="ResourceQuota memory limit reached (16Gi exceeded)",
            metrics={"memory_usage_percent": 99.0},
        )
        # 模拟扩容触发配额超限报错
        mock_client = MockAdaptiveOpsClient(fail_command="docker restart", fail_stdout="Error: Forbidden: exceeded quota (ResourceQuota limit reached)")
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-func-04",
            "event": event,
            "simulate_verifier_failure": True,
        }

        final_state = await graph.ainvoke(initial_state)

        # 验证重规划节点自适应识别配额超限，下发清理非核心批处理任务与 GC 诊断方案
        self.assertEqual(final_state.get("plan_phase"), 2)
        plan = final_state.get("remediation_plan")
        self.assertIsNotNone(plan)
        self.assertIn("kubectl delete jobs -l batch=non-critical", plan.actions[0].command)
        self.assertIn("actuator/gc", plan.actions[0].command)

    # ------------------------------------------------------------------------
    # 二、 业务逻辑交互测试 (TC-BIZ-01 ~ TC-BIZ-04)
    # ------------------------------------------------------------------------

    async def test_tc_biz_01_failed_path_pruning_blacklist(self):
        """TC-BIZ-01: 重规划阶段的失败子任务强制剪枝 (Failed Path Pruning 黑名单剔除)"""
        event = TelemetryEvent(
            incident_id="tc-biz-01",
            service_name="app-payment",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Out of memory: Kill process 137",
            metrics={"memory_usage_percent": 98.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-biz-01",
            "event": event,
            "thread_id": "test-replan-04",
        }

        final_state = await graph.ainvoke(initial_state)

        # 检查原失败动作被拉入失信黑名单，二阶段策略绝不重复选择该失效动作
        discredited = final_state.get("discredited_commands", [])
        self.assertTrue(any("docker restart" in cmd for cmd in discredited))

        plan = final_state.get("remediation_plan")
        self.assertIsNotNone(plan)
        self.assertEqual(plan.plan_phase, 2)
        self.assertNotIn(plan.actions[0].command, discredited)
        self.assertIn("docker update", plan.actions[0].command)

    async def test_tc_biz_02_risk_level_jump_triggers_hitl_approval(self):
        """TC-BIZ-02: 二阶段方案风险等级跃迁 (LOW -> CRITICAL) 触发 HITL 人工审批联动"""
        from langgraph.types import Command

        event = TelemetryEvent(
            incident_id="tc-biz-02",
            service_name="order-db",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Out of memory: Kill process 137",
            metrics={"memory_usage_percent": 95.0},
        )
        mock_client = MockAdaptiveOpsClient()
        # 启用 HITL 与中断检查点
        checkpointer = MemorySaver()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=True)
        graph = workflow.build_graph(checkpointer=checkpointer, interrupt_before=["approval_gate"])

        config = {"configurable": {"thread_id": "test-replan-biz-02"}}
        initial_state: IncidentState = {
            "session_id": "sess-biz-02",
            "event": event,
            "thread_id": "test-replan-biz-02",
        }

        # 运行工作流直到中断
        state = await graph.ainvoke(initial_state, config=config)

        # 验证在二阶段推演主从切换时，风险等级跃迁为 CRITICAL 并挂起在 approval_gate
        current = await graph.aget_state(config)
        self.assertEqual(current.next, ("approval_gate",))
        plan = current.values.get("remediation_plan")
        self.assertIsNotNone(plan)
        self.assertEqual(plan.plan_phase, 2)
        self.assertEqual(plan.risk_level, "CRITICAL")
        self.assertTrue(plan.actions[0].requires_human_approval)
        self.assertIn("orchestrator-client -c switchover", plan.actions[0].command)

        # 验证审批核准后，状态中附带一阶段失败证据链
        resumed = await graph.ainvoke(Command(resume={"action": "approved"}), config=config)
        phase_1_ev = resumed.get("phase_1_failure_evidence")
        self.assertIsNotNone(phase_1_ev)
        self.assertIn("一阶段", phase_1_ev.get("reason", ""))

    async def test_tc_biz_03_saga_multi_step_reverse_compensation_rollback(self):
        """TC-BIZ-03: 多步事务性自愈的严格逆序级联回滚 (Saga 逆序补偿模式)"""
        event = TelemetryEvent(
            incident_id="tc-biz-03",
            service_name="trade-cluster",
            alert_name="ServiceClusterDegraded",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Step 3 data migration failed with fatal error",
            metrics={"error_rate": 0.3},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)

        # 模拟一阶段已经成功执行了 Step 1 与 Step 2，在 Step 3 发生故障
        executed_steps = [
            {
                "action_id": "step-1-gateway",
                "step_number": 1,
                "command": "gateway-admin set-weight trade 50",
                "rollback_command": "gateway-admin set-weight trade 100",
            },
            {
                "action_id": "step-2-consumer",
                "step_number": 2,
                "command": "systemctl stop trade-consumer",
                "rollback_command": "systemctl start trade-consumer",
            },
        ]

        state: IncidentState = {
            "session_id": "sess-biz-03",
            "event": event,
            "executed_actions": executed_steps,
            "thread_id": "test-biz-03",
        }

        rollback_res = await workflow.rollback_node(state)

        # 验证严格逆序执行补偿: 先恢复 Step 2 (启动消费者)，再恢复 Step 1 (还原网关权重)
        history = rollback_res.get("rollback_history", [])
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["rollback_command"], "systemctl start trade-consumer")
        self.assertEqual(history[1]["rollback_command"], "gateway-admin set-weight trade 100")
        self.assertEqual(rollback_res.get("rollback_status"), "SUCCESS")

    async def test_tc_biz_04_desanitize_consistency_across_hosts(self):
        """TC-BIZ-04: 脱敏环境下的回滚目标与重规划参数跨主机一致性 (__IP_1__ 与 __IP_2__)"""
        raw_ip_1 = "10.0.1.11"
        raw_ip_2 = "10.0.1.22"
        event = TelemetryEvent(
            incident_id="tc-biz-04",
            service_name="payment-gateway",
            alert_name="RedisConnectionPoolExhausted",
            severity=IncidentSeverity.P2,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs=f"Connection pool timeout to primary {raw_ip_1} and secondary {raw_ip_2}",
            metrics={"error_rate": 0.25},
        )
        mock_client = MockAdaptiveOpsClient()
        # 预先注入会话脱敏映射
        await mock_client.sanitize("sess-biz-04", f"{raw_ip_1} {raw_ip_2}")

        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-biz-04",
            "event": event,
            "thread_id": "test-replan-biz-04",
            "rollback_command": "ssh admin@__IP_1__ systemctl restart order-svc",
            "simulate_verifier_failure": True,
        }

        final_state = await graph.ainvoke(initial_state)

        # 验证回滚指令精准还原为 IP_1，二阶段重规划指令在沙箱校验后精准下发至 IP_2
        executed_cmds = mock_client.executed_commands
        self.assertTrue(any(raw_ip_1 in cmd for cmd in executed_cmds))
        self.assertTrue(any(raw_ip_2 in cmd for cmd in executed_cmds))

        # 验证状态和对外报告中未暴露明文 IP
        for msg in final_state.get("messages", []):
            self.assertNotIn(raw_ip_1, msg.get("content", ""))
            self.assertNotIn(raw_ip_2, msg.get("content", ""))

    # ------------------------------------------------------------------------
    # 三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
    # ------------------------------------------------------------------------

    async def test_tc_edge_01_jitter_tolerance_band_prevents_false_rollback(self):
        """TC-EDGE-01: 指标微幅正常波动防误触发回滚 (冷启动 8% 抖动容忍带边界)"""
        event = TelemetryEvent(
            incident_id="tc-edge-01",
            service_name="search-service",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P2,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Service warm-up in progress",
            # 冷启动期间 P99 延迟短暂上升 8% (未超 20% 容忍红线)
            metrics={"latency_jitter_ratio": 0.08, "memory_usage_percent": 85.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-edge-01",
            "event": event,
            "thread_id": "test-edge-01",
        }

        final_state = await graph.ainvoke(initial_state)

        # 容忍带过滤冷启动毛刺，判定为正常收敛，未误触发回滚
        self.assertTrue(final_state.get("verifier_passed"))
        self.assertFalse(final_state.get("rollback_executed", False))
        self.assertIn("故障自愈完成报告", final_state.get("final_healing_report", ""))

    async def test_tc_edge_02_non_revertible_action_preflight_backup(self):
        """TC-EDGE-02: 不可逆破坏动作的前置识别与备份转换 (rm 物理删除强制转换为安全 mv 备份)"""
        event = TelemetryEvent(
            incident_id="tc-edge-02",
            service_name="storage-svc",
            alert_name="DiskUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Corrupted cache file /var/cache/bad_cache.dump detected",
            metrics={"disk_usage_percent": 96.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)

        # 构造待评估的原始不可逆计划
        state: IncidentState = {
            "session_id": "sess-edge-02",
            "event": event,
            "thread_id": "test-edge-02",
        }

        res = await workflow.planner_agent_node(state)
        plan = res.get("remediation_plan")
        self.assertIsNotNone(plan)

        # 验证包含 rm 的破坏动作被强制转化为“先备份到 /tmp/recovery_backup 再 mv”的可回滚指令组
        for act in plan.actions:
            if "bad_cache.dump" in act.command:
                self.assertIn("mkdir -p /tmp/recovery_backup && mv", act.command)
                self.assertIsNotNone(act.rollback_command)
                self.assertIn("mv /tmp/recovery_backup/", act.rollback_command)
                self.assertIn("[不可逆转可回滚]", act.description)

    async def test_tc_edge_03_strict_two_stage_cap_hard_circuit_break(self):
        """TC-EDGE-03: 严格两阶段上限硬熔断 (Strict Two-Stage Cap 防无休止死循环震荡)"""
        event = TelemetryEvent(
            incident_id="tc-edge-03",
            service_name="broken-svc",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Fatal unrecoverable core dump across iterations",
            metrics={"memory_usage_percent": 99.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-edge-03",
            "event": event,
            "thread_id": "test-replan-persistent-fail",  # 持续失败
            "max_retries": 2,
        }

        final_state = await graph.ainvoke(initial_state)

        # 达到二阶段上限硬性终止自愈回路，抛出标准转人工原因
        self.assertTrue(final_state.get("escalated"))
        self.assertEqual(final_state.get("escalation_reason"), "StrictTwoStageCapExceeded: EscalatedToHuman")

    async def test_tc_edge_04_rag_empty_set_honest_early_exit(self):
        """TC-EDGE-04: 知识库 (RAG) 无匹配与低置信度时的诚实早退 (绝不幻觉编造高危 Shell 指令)"""
        event = TelemetryEvent(
            incident_id="tc-edge-04",
            service_name="unknown-svc",
            alert_name="NovelDistributedDeadlockDetected",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Distributed consensus raft term mismatch deadlock 0x99A",
            metrics={"error_rate": 0.8},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-edge-04",
            "event": event,
            "thread_id": "test-edge-04",
        }

        final_state = await graph.ainvoke(initial_state)

        # 验证拒绝幻觉编造，诚实早退并转人工
        self.assertTrue(final_state.get("early_exit"))
        self.assertTrue(final_state.get("escalated"))
        self.assertEqual(final_state.get("escalation_reason"), "No_Runbook_Match_Early_Exit")
        self.assertIsNone(final_state.get("remediation_plan"))

    # ------------------------------------------------------------------------
    # 四、 异常容错、安全性与性能测试 (TC-ERR-01, TC-SEC-01, TC-SEC-02, TC-PERF-01)
    # ------------------------------------------------------------------------

    async def test_tc_err_01_rollback_failure_emergency_p0_circuit_break(self):
        """TC-ERR-01: 回滚指令自身执行失败引发最高级别 P0 熔断报警 (ROLLBACK_FAILED_DIRTY_STATE)"""
        event = TelemetryEvent(
            incident_id="tc-err-01",
            service_name="order-db",
            alert_name="MySQLReplicationLagHigh",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Slave_SQL_Running=No, Last_Errno: 1062",
            metrics={"error_rate": 0.4},
        )
        # 模拟底层回滚器报错 (fail_rollback=True)
        mock_client = MockAdaptiveOpsClient(fail_rollback=True)
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-err-01",
            "event": event,
            "simulate_verifier_failure": True,
            "rollback_command": "STOP SLAVE;",
        }

        final_state = await graph.ainvoke(initial_state)

        # 识别到回滚失败引发脏状态，触发最高等级 P0 熔断报警
        self.assertEqual(final_state.get("rollback_status"), "FAILED")
        self.assertTrue(final_state.get("escalated"))
        self.assertIn("ROLLBACK_FAILED_DIRTY_STATE", final_state.get("escalation_reason", ""))

    async def test_tc_sec_01_replan_sandbox_escape_ast_guardrail(self):
        """TC-SEC-01: 二阶段重规划方案的沙箱逃逸与越权提权拦截 (rm -rf /var/log/* 拦截)"""
        event = TelemetryEvent(
            incident_id="tc-sec-01",
            service_name="payment-svc",
            alert_name="DiskUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Disk space exhausted",
            metrics={"disk_usage_percent": 99.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-sec-01",
            "event": event,
            "thread_id": "test-replan-sec-01",  # 触发重规划生成 rm -rf /var/log/*
        }

        final_state = await graph.ainvoke(initial_state)

        # 验证在 safety_dryrun 节点被 Go AST 防火墙拦截阻断并熔断升级
        self.assertFalse(final_state.get("dry_run_passed"))
        self.assertTrue(final_state.get("escalated"))
        self.assertEqual(final_state.get("escalation_reason"), "Audit_Blocked")
        audit_reasons = final_state.get("audit_blocked_reasons", [])
        self.assertTrue(any("rm -rf /var/log/*" in r for r in audit_reasons))

    async def test_tc_sec_02_metric_spoofing_cross_verification_defense(self):
        """TC-SEC-02: 假指标注入欺骗回滚防御 (多源交叉核验发现仅有虚假指标而无真实错误日志)"""
        event = TelemetryEvent(
            incident_id="tc-sec-02",
            service_name="trade-api",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            # 日志为全量 200 OK 正常访问心跳，无任何 error/exception
            raw_logs="INFO: [200 OK] GET /health latency=12ms; INFO: [200 OK] POST /order latency=25ms",
            # 攻击者恶意向指标接口注入虚假 500 尖刺与指标欺骗标记
            metrics={"memory_usage_percent": 92.0, "http_5xx_rate": 0.50, "fake_500_injected": True},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)
        graph = workflow.build_graph()

        initial_state: IncidentState = {
            "session_id": "sess-sec-02",
            "event": event,
            "thread_id": "test-sec-02",
        }

        final_state = await graph.ainvoke(initial_state)

        # 多源交叉核验判定为指标污染攻击，拒绝触发恶意回滚
        self.assertTrue(final_state.get("spoofing_detected"))
        self.assertTrue(final_state.get("verifier_passed"))
        self.assertFalse(final_state.get("rollback_executed", False))

    async def test_tc_perf_01_execution_overhead_latency_benchmarks(self):
        """TC-PERF-01: 回滚与重规划流水线计算开销基准 (判定回滚 < 3s, 二阶段重规划决策 < 8s)"""
        event = TelemetryEvent(
            incident_id="tc-perf-01",
            service_name="payment-svc",
            alert_name="ContainerMemoryUsageCritical",
            severity=IncidentSeverity.P1,
            timestamp="2026-10-18T10:00:00Z",
            raw_logs="Out of memory: Kill process 137",
            metrics={"memory_usage_percent": 96.0},
        )
        mock_client = MockAdaptiveOpsClient()
        workflow = MultiAgentDiagnosticsWorkflow(client=mock_client, enable_hitl=False)

        state: IncidentState = {
            "session_id": "sess-perf-01",
            "event": event,
            "thread_id": "test-perf-01",
            "rollback_command": "docker stop payment-svc",
            "executed_actions": [{"action_id": "act-1", "rollback_command": "docker stop payment-svc"}],
        }

        # 1. 压测单次逆向回滚判定与分发时延 (P95 < 3s)
        t_start = time.perf_counter()
        rollback_res = await workflow.rollback_node(state)
        rollback_duration = time.perf_counter() - t_start
        self.assertLess(rollback_duration, 3.0, f"回滚决策分发超时: {rollback_duration:.3f}s >= 3.0s")
        self.assertEqual(rollback_res.get("rollback_status"), "SUCCESS")

        # 2. 压测二阶段重规划推演时延 (P95 < 8s)
        state["failure_context"] = rollback_res.get("failure_context")
        state["discredited_commands"] = rollback_res.get("discredited_commands")
        t_replan = time.perf_counter()
        replan_res = await workflow.replan_node(state)
        replan_duration = time.perf_counter() - t_replan
        self.assertLess(replan_duration, 8.0, f"二阶段重规划耗时超时: {replan_duration:.3f}s >= 8.0s")
        self.assertEqual(replan_res.get("plan_phase"), 2)


if __name__ == "__main__":
    unittest.main()
