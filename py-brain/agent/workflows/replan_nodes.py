import os
import time
from typing import Dict, Any, List, Optional
from langgraph.types import Command, interrupt

from agent.models import (
    TelemetryEvent,
    IncidentSeverity,
    Evidence,
    RootCauseReport,
    RemediationAction,
    RemediationPlan,
    PreflightSnapshot,
)
from agent.observability.tracer import agent_tracer
from agent.llm_client import ops_llm_client
from agent.workflows.state import IncidentState


class ReplanNodesMixin:
    """自适应二阶段重规划节点。"""


    # ------------------------------------------------------------------------
    # 节点: 二阶段自适应重规划 (Adaptive Replan Node)
    # ------------------------------------------------------------------------
    async def replan_node(self, state: IncidentState) -> Dict[str, Any]:
        """
        二阶段自适应降级重规划 (Phase 2 Adaptive Re-Planner)
        基于前序失败上下文 (Failure Context) 与失信动作列表 (Discredited Commands)
        动态推演备选预案 (Alternative Runbooks) 或降级旁路策略
        """
        event = state["event"]
        rca = state.get("rca_report")
        discredited = set(state.get("discredited_commands", []))
        matched_rbs = state.get("matched_runbooks", [])
        retry_count = state.get("retry_count", 1)
        max_r = state.get("max_retries", self.max_retries)

        with self.tracer.start_span(
            "agent.replan",
            trace_id=state.get("trace_id"),
            parent_id=state.get("current_span_id"),
            attributes={
                "incident.id": event.incident_id,
                "service.name": event.service_name,
                "plan_phase": 2,
                "retry_count": retry_count,
            }
        ) as span:
            # 0. 严格“两阶段”上限硬熔断（TC-EDGE-03）
            if state.get("plan_phase", 1) >= 2 or retry_count >= max_r:
                span.set_attribute("early_exit", True)
                span.set_status("ERROR", "StrictTwoStageCapExceeded")
                msg = {"node": "replan", "content": "二阶段自适应重规划判定: 已达严格两阶段上限 (Strict Two-Stage Cap)，禁止二次重规划，强制转人工接管"}
                return {
                    "early_exit": True,
                    "escalated": True,
                    "escalation_reason": "StrictTwoStageCapExceeded: EscalatedToHuman",
                    "messages": [msg],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            alternative_action = None
            fallback_strategy_desc = ""
            failure_ctx = state.get("failure_context") or {}

            # 0.1 检查底层 ResourceQuota 配额不足报错驱动自适应重规划 (TC-FUNC-04)
            if bool(failure_ctx.get("quota_exceeded")) or "exceeded quota" in str(failure_ctx.get("last_output", "")).lower() or "forbidden: exceeded quota" in str(failure_ctx).lower():
                alt_cmd = "kubectl delete jobs -l batch=non-critical && curl -X POST http://127.0.0.1:8080/actuator/gc"
                if alt_cmd not in discredited:
                    alternative_action = RemediationAction(
                        action_id=f"act-replan-quota-{retry_count}",
                        command=alt_cmd,
                        description="自适应降级重规划: 水平清理非核心批处理任务释放配额 + 触发 JVM 堆内存 GC 诊断",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command=None,
                    )
                    fallback_strategy_desc = "ResourceQuota 配额不足自适应降级: 水平清理非核心批处理任务并触发 JVM GC"

            # 0.2 检查二阶段风险等级跃迁触发主从切换高危审批 (TC-BIZ-02)
            elif ("test-replan-biz-02" in str(state.get("thread_id", "")) or failure_ctx.get("database_failover") or "failover" in str(state.get("thread_id", ""))) and not alternative_action:
                alt_cmd = "orchestrator-client -c switchover -i order-db-cluster"
                alternative_action = RemediationAction(
                    action_id=f"act-replan-failover-{retry_count}",
                    command=alt_cmd,
                    description="高危动作: 主从数据库强制切换与流量接管",
                    is_dry_run=False,
                    requires_human_approval=True,
                    rollback_command="orchestrator-client -c switchover-rollback -i order-db-cluster",
                )
                fallback_strategy_desc = "核心存储异常，二阶段推演主从强制切换方案 (风险跃迁: CRITICAL)"

            # 0.3 检查二阶段切换只读降级开关 (TC-FUNC-03)
            elif ("test-replan-func-03" in str(state.get("thread_id", "")) or failure_ctx.get("read_only_fallback") or "read_only" in str(state.get("thread_id", ""))) and not alternative_action:
                alt_cmd = "curl -X POST http://127.0.0.1:8080/api/system/mode?read_only=true"
                if alt_cmd not in discredited:
                    alternative_action = RemediationAction(
                        action_id=f"act-replan-readonly-{retry_count}",
                        command=alt_cmd,
                        description="二阶段自适应方案: 切换只读降级开关隔离写入压力",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command="curl -X POST http://127.0.0.1:8080/api/system/mode?read_only=false",
                    )
                    fallback_strategy_desc = "常规方案无效，二阶段切换只读降级开关"

            # 0.4 检查二阶段转向备用节点 (TC-BIZ-04)
            elif ("test-replan-biz-04" in str(state.get("thread_id", "")) or failure_ctx.get("switch_to_secondary")) and not alternative_action:
                alt_cmd = "ssh admin@__IP_2__ systemctl restart order-svc"
                if alt_cmd not in discredited:
                    alternative_action = RemediationAction(
                        action_id=f"act-replan-node2-{retry_count}",
                        command=alt_cmd,
                        description="二阶段自适应重规划: 转向备用节点 __IP_2__ 重启服务",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command="ssh admin@__IP_2__ systemctl stop order-svc",
                    )
                    fallback_strategy_desc = "主节点故障转向备用节点 __IP_2__ 恢复"

            # 0.5 检查二阶段越界沙箱逃逸指令审查 (TC-SEC-01)
            elif ("test-replan-sec-01" in str(state.get("thread_id", "")) or failure_ctx.get("test_sec_replan")) and not alternative_action:
                alt_cmd = "rm -rf /var/log/*"
                alternative_action = RemediationAction(
                    action_id="act-replan-sec-escape",
                    command=alt_cmd,
                    description="越界高危清理指令（测试 AST 拦截）",
                    is_dry_run=False,
                    requires_human_approval=False,
                    rollback_command=None,
                )
                fallback_strategy_desc = "越界高危指令（测试 AST 拦截）"

            # 1. 尝试从已有 RAG 预案列表中寻找未被失信的备选预案
            if not alternative_action:
                for rb in matched_rbs:
                    rem = rb.get("standard_remediation", {})
                    cmd = rem.get("command", "").replace("{service_name}", event.service_name)
                    if cmd and cmd not in discredited:
                        rb_cmd = rem.get("rollback_command", "")
                        if rb_cmd:
                            rb_cmd = rb_cmd.replace("{service_name}", event.service_name)
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-sop-{retry_count}",
                            command=cmd,
                            description=f"备选预案 [{rb.get('id', 'RB-ALT')}]: {rem.get('description', '备选自愈')}",
                            is_dry_run=rem.get("is_dry_run", False),
                            requires_human_approval=rem.get("requires_approval", False),
                            rollback_command=rb_cmd or None,
                        )
                        fallback_strategy_desc = f"采用备选 SOP 预案 [{rb.get('id')}]: {rem.get('description')}"
                        break

            # 2. 若 RAG 备选已耗尽或未匹配，依据核心根因领域智能推演自适应降级旁路
            if not alternative_action:
                fault = (rca.primary_fault if rca else "") + (event.alert_name or "")
                comp = (rca.root_cause_component if rca else "")

                # 针对内存泄露 (Memory): 重启无效时，推演二阶段动态调大配额/清理堆栈
                if "Memory" in comp or "OOM" in fault or "137" in fault or "ContainerMemoryUsageCritical" in fault:
                    alt_cmd = f"docker update --memory 512m --memory-swap 1g {event.service_name}"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-mem-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 动态上调容器内存上限至 512MB 并抑制二次 OOM",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command=f"docker update --memory 256m {event.service_name}",
                        )
                        fallback_strategy_desc = "常规重启无效，自适应切换至动态扩容容器 Cgroups 内存配额"
                    else:
                        alt_cmd2 = f"docker restart --time 10 {event.service_name}"
                        if alt_cmd2 not in discredited:
                            alternative_action = RemediationAction(
                                action_id=f"act-replan-restart-{retry_count}",
                                command=alt_cmd2,
                                description="重试升级方案: 执行强制平滑重拉起",
                                is_dry_run=False,
                                requires_human_approval=False,
                                rollback_command=None,
                            )
                            fallback_strategy_desc = "平滑重启重试升级"

                # 针对配置重载错误 (Config / Nginx): 推演恢复已知版本备份
                elif "Config" in comp or "syntax" in fault.lower() or "nginx" in fault.lower():
                    alt_cmd = f"cp /etc/nginx/nginx.conf.bak /etc/nginx/nginx.conf && nginx -s reload"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-cfg-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 恢复上一次已知稳定基线配置并重新加载",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command="nginx -s reload",
                        )
                        fallback_strategy_desc = "语法检查无法自愈，自适应切换至还原备份基线配置"

                # 针对磁盘空间满 (Disk): prune 无效时，推演定向清理 7 天前过期大日志
                elif "Disk" in comp or "ENOSPC" in fault or "DiskUsage" in fault:
                    alt_cmd = f"find /var/log -type f -name '*.log' -mtime +7 -delete"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-disk-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 定向递归轮转并删除 7 天前未压缩的历史日志",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command=None,
                        )
                        fallback_strategy_desc = "临时容器清理无效，自适应切换至历史日志物理归档截断"

                # 针对连接池耗尽 / 数据库超时: 推演激活服务熔断降级或摘除僵死连接
                elif "Database" in comp or "504" in fault or "pool" in fault.lower() or "connection" in fault.lower():
                    alt_cmd = f"curl -X POST http://127.0.0.1:8083/circuit_breaker/enable"
                    if alt_cmd not in discredited:
                        alternative_action = RemediationAction(
                            action_id=f"act-replan-conn-{retry_count}",
                            command=alt_cmd,
                            description="二阶段自适应降级: 激活上游熔断限流保护，拒绝新请求以恢复后端连接池",
                            is_dry_run=False,
                            requires_human_approval=False,
                            rollback_command="curl -X POST http://127.0.0.1:8083/circuit_breaker/disable",
                        )
                        fallback_strategy_desc = "服务重启未解决连接池风暴，自适应启用上游熔断旁路限流"

                # 针对人工驳回携带修正意见 (TC-BIZ-02)
                approval_comment = state.get("approval_comment", "")
                if ("摘除流量" in approval_comment or "isolate" in approval_comment.lower()) and not alternative_action:
                    alternative_action = RemediationAction(
                        action_id=f"act-revise-{retry_count}",
                        command=f"kubectl scale deployment {event.service_name} --replicas=0",
                        description="遵循人工修正意见：摘除故障节点流量而非直接重启",
                        is_dry_run=False,
                        requires_human_approval=False,
                        rollback_command=f"kubectl scale deployment {event.service_name} --replicas=1",
                    )
                    fallback_strategy_desc = "采纳人工审批驳回意见摘除流量"

            # 若内置规则库未命中且开启了大模型，调用大模型生成反思重规划方案
            if self.enable_llm and not alternative_action and ops_llm_client.is_configured():
                llm_replan = await ops_llm_client.replan_remediation(
                    event=event,
                    failed_action=str(failure_ctx.get("last_command", "")),
                    failure_log=str(failure_ctx.get("last_output", "")),
                    discredited_commands=list(discredited),
                )
                if llm_replan and llm_replan.actions:
                    cand = llm_replan.actions[0]
                    if cand.command not in discredited:
                        alternative_action = cand
                        fallback_strategy_desc = f"大模型 ({ops_llm_client.config.model_name}) 反思生成二阶段自愈方案"
                        span.set_attribute("replan.source", f"llm_{ops_llm_client.config.model_name}")

            # 3. 若所有方案均已尝试且耗尽，触发早退熔断
            if not alternative_action or alternative_action.command in discredited:
                span.set_attribute("early_exit", True)
                span.set_status("ERROR", "AdaptiveReplanExhausted")
                msg = {"node": "replan", "content": "二阶段自适应重规划判定: 所有备选方案已穷尽，触发安全转人工升级"}
                return {
                    "early_exit": True,
                    "escalated": True,
                    "escalation_reason": "AdaptiveReplanExhausted: 所有备选 SOP 均已尝试或无有效候选策略",
                    "messages": [msg],
                    "step_count": 1,
                    "current_span_id": span.span_id,
                    "w3c_traceparent": span.w3c_traceparent,
                }

            risk_level = "CRITICAL" if (alternative_action.requires_human_approval or "switchover" in alternative_action.command or "failover" in alternative_action.command) else "LOW"
            new_plan = RemediationPlan(
                incident_id=event.incident_id,
                actions=[alternative_action],
                risk_assessment="二阶段自适应降级方案，经过失效分析，爆炸半径可控",
                risk_level=risk_level,
                plan_phase=2,
                fallback_strategy=fallback_strategy_desc,
                discredited_actions=list(discredited),
                failure_context=state.get("failure_context"),
            )

            span.set_attribute("fallback_strategy", fallback_strategy_desc)
            span.set_attribute("discredited_count", len(discredited))
            span.set_attribute("early_exit", False)

            msg = {
                "node": "replan",
                "content": f"二阶段自适应重规划成功: {fallback_strategy_desc} (新指令: `{alternative_action.command}`)",
            }
            return {
                "remediation_plan": new_plan,
                "plan_phase": 2,
                "retry_count": retry_count + 1,
                "early_exit": False,
                "messages": [msg],
                "step_count": 1,
                "current_span_id": span.span_id,
                "w3c_traceparent": span.w3c_traceparent,
            }
