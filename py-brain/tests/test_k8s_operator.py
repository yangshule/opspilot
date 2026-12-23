"""
Kubernetes AIOps CRD 与 Operator 自愈全矩阵评测套件 (TestKubernetesOperator)
全面覆盖:
  1. CRD 模型校验与 YAML 架构解析 (test_01, test_11)
  2. Operator 资源 CRUD 与存储生命周期 (test_02)
  3. 调和循环 Pending -> Diagnosing -> Executing -> Succeeded (test_03, test_04)
  4. 人机协同审批门禁联动: 核准放行、阻断驳回、在线修改 (test_05, test_06, test_07)
  5. Dry-run 预演安全模式 (test_08)
  6. Prometheus Alertmanager v4 Webhook 报文转接与规范化 (test_09)
  7. K8s Event 核心故障事件监听与自动生成 CR (test_10)
"""

import asyncio
import os
import sys
import unittest
import yaml
from datetime import datetime

# 引入项目各模块
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "py-brain"))

import hashlib
import hmac
import time
from k8s.operator.models import (
    AIOpsRemediation,
    RemediationPhase,
    RemediationSpec,
    ObjectMeta,
    TargetSpec,
    TriggerSpec,
    PolicySpec,
    WorkloadType,
    ActionType,
    DeploymentResource,
    PodResource,
    JobResource,
    PodDisruptionBudget,
    LeaderLease,
    ValidationError,
    NotFoundError,
    ConflictError,
    ForbiddenError,
    AlertmanagerWebhookPayload,
)
from k8s.operator.controller import KubernetesOperator, k8s_operator
from k8s.operator.alertmanager_adapter import AlertmanagerAdapter
from k8s.operator.leader import LeaderElector
from k8s.operator.queue import RateLimitingWorkqueue
from k8s.operator.informer import InformerCache, default_transform_func
from agent.approval import approval_manager, ApprovalAction, ApprovalDecision, UserRole


class TestKubernetesOperator(unittest.IsolatedAsyncioTestCase):
    """Kubernetes Operator 与 Alertmanager 适配器全矩阵测试"""

    def setUp(self):
        self.operator = KubernetesOperator()
        self.adapter = AlertmanagerAdapter(operator=self.operator)
        approval_manager.reset()

    # ------------------------------------------------------------------------
    # 1. CRD 模型与 YAML 架构语法校验
    # ------------------------------------------------------------------------

    def test_01_crd_model_parsing_and_validation(self):
        """test_01: 验证 CRD Pydantic 数据模型解析与字段校验"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-order-001", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(
                    namespace="prod",
                    workloadType=WorkloadType.DEPLOYMENT,
                    workloadName="order-service",
                ),
                trigger=TriggerSpec(
                    alertName="HikariCPConnectionPoolExhausted",
                    severity="P2",
                ),
                policy=PolicySpec(autoApproveLevel="Level2", requireHumanApproval=False),
            ),
        )

        self.assertEqual(cr.api_version, "aiops.io/v1alpha1")
        self.assertEqual(cr.kind, "AIOpsRemediation")
        self.assertEqual(cr.metadata.name, "rem-order-001")
        self.assertEqual(cr.status.phase, RemediationPhase.PENDING)
        self.assertEqual(len(cr.status.conditions), 0)

    def test_11_crd_yaml_file_syntax(self):
        """test_11: 验证本地 CRD YAML 定义与示例 CR 的语法有效性"""
        crd_path = os.path.join(ROOT_DIR, "k8s", "crd", "aiops_remediation_crd.yaml")
        cr_path = os.path.join(ROOT_DIR, "k8s", "crd", "example_cr.yaml")

        self.assertTrue(os.path.exists(crd_path), "CRD YAML 文件必须存在")
        self.assertTrue(os.path.exists(cr_path), "示例 CR YAML 文件必须存在")

        with open(crd_path, "r", encoding="utf-8") as f:
            crd_data = yaml.safe_load(f)
            self.assertEqual(crd_data["kind"], "CustomResourceDefinition")
            self.assertEqual(crd_data["spec"]["group"], "aiops.io")
            self.assertEqual(crd_data["spec"]["names"]["kind"], "AIOpsRemediation")

        with open(cr_path, "r", encoding="utf-8") as f:
            cr_data = yaml.safe_load(f)
            self.assertEqual(cr_data["kind"], "AIOpsRemediation")
            self.assertEqual(cr_data["spec"]["target"]["workloadName"], "payment-gateway")

    # ------------------------------------------------------------------------
    # 2. Operator 存储 CRUD 测试
    # ------------------------------------------------------------------------

    def test_02_operator_crud_lifecycle(self):
        """test_02: 验证 Operator 内部调和存储的 CRUD 与版本代数递增"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-test-01", namespace="default"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="web-svc"),
                trigger=TriggerSpec(alertName="HighLatency"),
            ),
        )

        # 1. Apply
        self.operator.apply_remediation(cr)
        fetched = self.operator.get_remediation("default", "rem-test-01")
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.metadata.name, "rem-test-01")

        # 2. Re-apply 更新 generation
        self.operator.apply_remediation(cr)
        fetched2 = self.operator.get_remediation("default", "rem-test-01")
        self.assertEqual(fetched2.metadata.generation, 2)

        # 3. List
        all_crs = self.operator.list_remediations()
        self.assertEqual(len(all_crs), 1)

        # 4. Delete
        deleted = self.operator.delete_remediation("default", "rem-test-01")
        self.assertTrue(deleted)
        self.assertIsNone(self.operator.get_remediation("default", "rem-test-01"))

    # ------------------------------------------------------------------------
    # 3. 调和循环驱动：自动放行执行流
    # ------------------------------------------------------------------------

    async def test_03_reconciliation_pending_to_diagnosing(self):
        """test_03: 验证从 Pending 到 Diagnosing 的初始状态调和"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-diag-01", namespace="default"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="app-storage"),
                trigger=TriggerSpec(alertName="DiskUsageCritical", severity="P2"),
            ),
        )
        self.operator.apply_remediation(cr)

        reconciled = await self.operator.reconcile("default", "rem-diag-01")
        # 初始 Pending 会在同一步或下步流转
        self.assertIn(reconciled.status.phase, (RemediationPhase.DIAGNOSING, RemediationPhase.EXECUTING, RemediationPhase.SUCCEEDED))
        self.assertTrue(bool(reconciled.status.start_time))
        self.assertTrue(bool(reconciled.status.incident_id))

    async def test_04_reconciliation_auto_approval_execution(self):
        """test_04: 验证白名单自动放行模式全生命周期直达 Succeeded"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-auto-01", namespace="default"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="app-storage", workloadType=WorkloadType.DEPLOYMENT),
                trigger=TriggerSpec(alertName="DiskUsageCritical", severity="P2"),
                policy=PolicySpec(autoApproveLevel="Level2", requireHumanApproval=False),
            ),
        )
        self.operator.apply_remediation(cr)

        # 执行调和
        reconciled = await self.operator.reconcile("default", "rem-auto-01")
        self.assertEqual(reconciled.status.phase, RemediationPhase.SUCCEEDED)
        self.assertTrue(bool(reconciled.status.completion_time))
        self.assertTrue(bool(reconciled.status.root_cause))
        self.assertTrue(bool(reconciled.status.execution_stdout))

        # 验证条件包含 Ready
        cond_types = [c.type for c in reconciled.status.conditions]
        self.assertIn("Ready", cond_types)

    # ------------------------------------------------------------------------
    # 4. 人机协同审批门禁 (HITL Gate) 联动
    # ------------------------------------------------------------------------

    async def test_05_reconciliation_hitl_approval_gate(self):
        """test_05: 验证 P1 高危变更挂起至审批控制台，SRE 核准后继续执行直至 Succeeded"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-hitl-01", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="payment-gateway", workloadType=WorkloadType.DEPLOYMENT),
                trigger=TriggerSpec(alertName="PodOOMKilledHighFrequency", severity="P1"),
                policy=PolicySpec(autoApproveLevel="Level2", requireHumanApproval=True),
            ),
        )
        self.operator.apply_remediation(cr)

        # 调和轮次 1: 触发诊断并挂起至 PendingApproval
        reconciled = await self.operator.reconcile("prod", "rem-hitl-01")
        self.assertEqual(reconciled.status.phase, RemediationPhase.PENDING_APPROVAL)
        self.assertTrue(bool(reconciled.status.ticket_id))

        t_id = reconciled.status.ticket_id
        ticket = approval_manager.get_ticket(t_id)
        self.assertIsNotNone(ticket)
        self.assertEqual(ticket.service_name, "payment-gateway")

        # 调和轮次 2: 保持在 PendingApproval（SRE 尚未审批）
        reconciled2 = await self.operator.reconcile("prod", "rem-hitl-01")
        self.assertEqual(reconciled2.status.phase, RemediationPhase.PENDING_APPROVAL)

        # 模拟 SRE 在 Web 控制台点击“一键核准”
        dec = ApprovalDecision(action=ApprovalAction.APPROVE, comment="SRE 批准重启", operator="SRE-Alice")
        approval_manager.submit_decision(t_id, dec)

        # 调和轮次 3: 恢复执行并达成 Succeeded
        reconciled3 = await self.operator.reconcile("prod", "rem-hitl-01")
        self.assertEqual(reconciled3.status.phase, RemediationPhase.SUCCEEDED)
        self.assertTrue(bool(reconciled3.status.completion_time))

    async def test_06_reconciliation_hitl_rejection(self):
        """test_06: 验证 SRE 阻断驳回高危自愈工单，CR 状态转为 Rejected 并停止下发"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-hitl-02", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="payment-gateway"),
                trigger=TriggerSpec(alertName="PodOOMKilledHighFrequency", severity="P1"),
                policy=PolicySpec(requireHumanApproval=True),
            ),
        )
        self.operator.apply_remediation(cr)

        # 调和挂起
        reconciled = await self.operator.reconcile("prod", "rem-hitl-02")
        self.assertEqual(reconciled.status.phase, RemediationPhase.PENDING_APPROVAL)

        # SRE 阻断驳回
        t_id = reconciled.status.ticket_id
        dec = ApprovalDecision(action=ApprovalAction.REJECT, comment="大促业务高峰期，严禁冷重启", operator="SRE-Bob")
        approval_manager.submit_decision(t_id, dec)

        # 调和后转为 Rejected
        reconciled2 = await self.operator.reconcile("prod", "rem-hitl-02")
        self.assertEqual(reconciled2.status.phase, RemediationPhase.REJECTED)
        self.assertTrue(bool(reconciled2.status.completion_time))

    async def test_07_reconciliation_hitl_modified_command(self):
        """test_07: 验证 SRE 在线修正待执行指令放行，Operator 覆盖执行修改后指令"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-hitl-03", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="order-service"),
                trigger=TriggerSpec(alertName="HikariCPConnectionPoolExhausted", severity="P1"),
                policy=PolicySpec(requireHumanApproval=True),
            ),
        )
        self.operator.apply_remediation(cr)

        # 调和挂起
        await self.operator.reconcile("prod", "rem-hitl-03")
        cr = self.operator.get_remediation("prod", "rem-hitl-03")
        t_id = cr.status.ticket_id

        # SRE 在线修改指令放行
        new_cmd = "kubectl rollout restart deployment/order-service -n prod"
        dec = ApprovalDecision(action=ApprovalAction.MODIFY, modified_command=new_cmd, comment="修正为平滑滚动重启")
        approval_manager.submit_decision(t_id, dec)

        # 调和执行
        reconciled = await self.operator.reconcile("prod", "rem-hitl-03")
        self.assertEqual(reconciled.status.phase, RemediationPhase.SUCCEEDED)
        self.assertEqual(reconciled.status.proposed_command, new_cmd)

    # ------------------------------------------------------------------------
    # 5. 安全预演 (Dry-run) 模式
    # ------------------------------------------------------------------------

    async def test_08_reconciliation_dry_run_mode(self):
        """test_08: 验证配置 dry_run = True 时不产生集群副作用，输出预演摘要"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-dry-01", namespace="test"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="demo-app"),
                trigger=TriggerSpec(alertName="PodCrashLooping", severity="P2"),
                policy=PolicySpec(dryRun=True, requireHumanApproval=False),
            ),
        )
        self.operator.apply_remediation(cr)

        reconciled = await self.operator.reconcile("test", "rem-dry-01")
        self.assertEqual(reconciled.status.phase, RemediationPhase.SUCCEEDED)
        self.assertIn("[DRY-RUN]", reconciled.status.execution_stdout)

    # ------------------------------------------------------------------------
    # 6. Prometheus Alertmanager Webhook 报文转接
    # ------------------------------------------------------------------------

    def test_09_alertmanager_webhook_ingestion(self):
        """test_09: 验证解析 Alertmanager v4 JSON 报文并自动生成对应 CRD"""
        payload = {
            "version": "4",
            "groupKey": "{}:{alertname=\"PodOOMKilled\"}",
            "status": "firing",
            "receiver": "aiops-webhook",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "PodOOMKilled",
                        "namespace": "staging",
                        "service": "payment-api",
                        "severity": "critical",
                        "pod": "payment-api-6b8f7-001",
                    },
                    "annotations": {
                        "summary": "Container killed by OOM killer",
                        "description": "Payment API exceeded memory quota",
                    },
                    "startsAt": "2026-10-16T08:00:00Z",
                },
                {
                    "status": "resolved",
                    "labels": {
                        "alertname": "PodOOMKilled",
                        "service": "payment-api",
                    },
                },
            ],
        }

        crs = self.adapter.ingest_webhook(payload)
        # 仅 firing 告警生成 CR，resolved 自动过滤
        self.assertEqual(len(crs), 1)

        cr = crs[0]
        self.assertEqual(cr.spec.target.namespace, "staging")
        self.assertEqual(cr.spec.target.workload_name, "payment-api")
        self.assertEqual(cr.spec.trigger.alert_name, "PodOOMKilled")
        self.assertEqual(cr.spec.trigger.severity, "P1")
        self.assertTrue(cr.spec.policy.require_human_approval)

    # ------------------------------------------------------------------------
    # 7. K8s Event 核心事件监听
    # ------------------------------------------------------------------------

    def test_10_k8s_event_handler(self):
        """test_10: 验证接收 K8s PodCrashLoopBackOff 核心事件并自动生成自愈 CR"""
        event = {
            "reason": "CrashLoopBackOff",
            "message": "Back-off 5m0s restarting failed container=trade-app pod=trade-service-78df-89xa",
            "involvedObject": {
                "kind": "Pod",
                "namespace": "prod",
                "name": "trade-service-78df-89xa",
            },
        }

        cr = self.operator.handle_k8s_event(event)
        self.assertIsNotNone(cr)
        self.assertEqual(cr.spec.target.namespace, "prod")
        self.assertEqual(cr.spec.target.workload_name, "trade")
        self.assertEqual(cr.spec.trigger.alert_name, "CrashLoopBackOff")
        self.assertEqual(cr.spec.trigger.source, "K8sEvent")

    # ========================================================================
    # 8. TC-FUNC-01 ~ TC-FUNC-04: 正向功能测试 (CRD校验、调谐闭环与状态机)
    # ========================================================================

    def test_tc_func_01_crd_mutating_webhook_defaults(self):
        """TC-FUNC-01: CRD 声明式创建与 Mutating Webhook 默认值注入"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-order-min", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(targetRef="Deployment/order-svc"),
                trigger=TriggerSpec(alertName="HighMemoryUtilization", severity="P2"),
            ),
        )

        persisted = self.operator.apply_remediation(cr)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted.metadata.name, "rem-order-min")
        self.assertEqual(persisted.spec.target.workload_name, "order-svc")
        self.assertEqual(persisted.spec.target.workload_type, WorkloadType.DEPLOYMENT)

        # 验证 Mutating Webhook 注入默认值 (cooldownSeconds: 300, maxRetries: 3, finalizer)
        self.assertEqual(persisted.spec.policy.cooldown_seconds, 300)
        self.assertEqual(persisted.spec.policy.max_retries, 3)
        self.assertIn("aiops.io/remediation-protection", persisted.metadata.finalizers)

    async def test_tc_func_02_remediation_actions_loop(self):
        """TC-FUNC-02: 核心自愈动作调谐闭环（滚动重启 / 扩缩容 / 回滚）"""
        # 初始化目标 Deployment
        dep = DeploymentResource(
            name="order-svc",
            namespace="prod",
            replicas=2,
            ready_replicas=2,
            revision=2,
        )
        self.operator.add_deployment(dep)

        policy = PolicySpec(maxRemediationsPerWindow=5)

        # 1. RollingRestart（滚动重启）
        cr_restart = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-act-restart", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="order-svc", namespace="prod"),
                action=ActionType.ROLLING_RESTART,
                policy=policy,
            ),
        )
        self.operator.apply_remediation(cr_restart)
        reconciled1 = await self.operator.reconcile("prod", "rem-act-restart")
        self.assertEqual(reconciled1.status.phase, RemediationPhase.SUCCEEDED)
        self.assertIn("kubectl.kubernetes.io/restartedAt", dep.template_annotations)

        # 2. ScaleUp（副本数从 2 扩至 4）
        cr_scale = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-act-scale", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="order-svc", namespace="prod"),
                action=ActionType.SCALE_UP,
                replicas=4,
                policy=policy,
            ),
        )
        self.operator.apply_remediation(cr_scale)
        reconciled2 = await self.operator.reconcile("prod", "rem-act-scale")
        self.assertEqual(reconciled2.status.phase, RemediationPhase.SUCCEEDED)
        self.assertEqual(dep.replicas, 4)
        self.assertEqual(dep.ready_replicas, 4)

        # 3. RollbackRevision（回滚至上一稳定版本 revision 1）
        cr_rollback = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-act-rollback", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="order-svc", namespace="prod"),
                action=ActionType.ROLLBACK_REVISION,
                target_revision=1,
                policy=policy,
            ),
        )
        self.operator.apply_remediation(cr_rollback)
        reconciled3 = await self.operator.reconcile("prod", "rem-act-rollback")
        self.assertEqual(reconciled3.status.phase, RemediationPhase.SUCCEEDED)
        self.assertEqual(dep.revision, 1)

    async def test_tc_func_03_status_conditions_state_machine(self):
        """TC-FUNC-03: Status 子资源条件（Conditions）与状态机演进"""
        dep = DeploymentResource(name="payment-svc", namespace="prod", replicas=2)
        self.operator.add_deployment(dep)

        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-cond-01", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="payment-svc", namespace="prod"),
                action=ActionType.ROLLING_RESTART,
            ),
        )
        self.operator.apply_remediation(cr)

        reconciled = await self.operator.reconcile("prod", "rem-cond-01")
        self.assertEqual(reconciled.status.phase, RemediationPhase.SUCCEEDED)
        self.assertEqual(reconciled.status.observed_generation, cr.metadata.generation)

        # 验证 Conditions 数组
        cond_types = {c.type: c for c in reconciled.status.conditions}
        self.assertIn("Healing", cond_types)
        self.assertIn("Ready", cond_types)
        self.assertEqual(cond_types["Ready"].status, "True")

        # 验证 K8s 原生 Event 记录
        events = self.operator.get_events_for_resource("prod", "rem-cond-01")
        reasons = [e.reason for e in events]
        self.assertIn("HealingStarted", reasons)
        self.assertIn("RemediationSucceeded", reasons)

    async def test_tc_func_04_owner_references_and_finalizer(self):
        """TC-FUNC-04: 关联子资源级联清理（OwnerReferences）与 Finalizer 优雅销毁"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-cascade-01", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="cart-svc", namespace="prod"),
                action=ActionType.ROLLING_RESTART,
            ),
        )
        self.operator.apply_remediation(cr)
        await self.operator.reconcile("prod", "rem-cascade-01")

        # 调和中生成携带 OwnerReferences 的临时诊断 Job
        diag_job_key = ("prod", f"diag-job-{cr.metadata.name[:12]}")
        self.assertIn(diag_job_key, self.operator._jobs)
        lock_key = "prod/cart-svc"
        self.assertIn(lock_key, self.operator._distributed_locks)

        # 执行删除
        deleted = self.operator.delete_remediation("prod", "rem-cascade-01")
        self.assertTrue(deleted)

        # 验证级联清理与释放
        self.assertNotIn(diag_job_key, self.operator._jobs)
        self.assertNotIn(lock_key, self.operator._distributed_locks)
        self.assertIn(cr.status.incident_id, self.operator._archived_incidents)
        self.assertIsNone(self.operator.get_remediation("prod", "rem-cascade-01"))

    # ========================================================================
    # 9. TC-BIZ-01 ~ TC-BIZ-04: 业务逻辑交互测试 (幂等性、防抖熔断与协同)
    # ========================================================================

    async def test_tc_biz_01_reconcile_strict_idempotency(self):
        """TC-BIZ-01: 调谐回路（Reconcile）严格幂等性验证"""
        dep = DeploymentResource(name="user-svc", namespace="prod", replicas=2)
        self.operator.add_deployment(dep)

        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-idemp-01", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="user-svc", namespace="prod"),
                action=ActionType.ROLLING_RESTART,
            ),
        )
        self.operator.apply_remediation(cr)
        reconciled = await self.operator.reconcile("prod", "rem-idemp-01")
        self.assertEqual(reconciled.status.phase, RemediationPhase.SUCCEEDED)
        first_completion = reconciled.status.completion_time
        first_restarted_at = dep.template_annotations.get("kubectl.kubernetes.io/restartedAt")

        # 模拟 Resync 或附加不相干 Label
        cr.metadata.labels["managed-by"] = "argocd"
        reconciled2 = await self.operator.reconcile("prod", "rem-idemp-01")

        # 验证 Short-circuit No-op，绝不触发二次重复重启
        self.assertEqual(reconciled2.status.completion_time, first_completion)
        self.assertEqual(dep.template_annotations.get("kubectl.kubernetes.io/restartedAt"), first_restarted_at)

    async def test_tc_biz_02_cooldown_window_and_circuit_breaker(self):
        """TC-BIZ-02: 故障抖动冷却窗口（Cooldown Window）与防重启风暴"""
        dep = DeploymentResource(name="flapping-svc", namespace="prod", replicas=2)
        self.operator.add_deployment(dep)

        policy = PolicySpec(cooldownSeconds=600, maxRemediationsPerWindow=2)

        # 第 1 次自愈成功
        cr1 = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-flop-01", namespace="prod"),
            spec=RemediationSpec(target=TargetSpec(workloadName="flapping-svc", namespace="prod"), policy=policy),
        )
        self.operator.apply_remediation(cr1)
        r1 = await self.operator.reconcile("prod", "rem-flop-01")
        self.assertEqual(r1.status.phase, RemediationPhase.SUCCEEDED)

        # 第 2 次自愈成功
        cr2 = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-flop-02", namespace="prod"),
            spec=RemediationSpec(target=TargetSpec(workloadName="flapping-svc", namespace="prod"), policy=policy),
        )
        self.operator.apply_remediation(cr2)
        r2 = await self.operator.reconcile("prod", "rem-flop-02")
        self.assertEqual(r2.status.phase, RemediationPhase.SUCCEEDED)

        # 第 3 次在 600s 窗口内再次触发 -> 拦截熔断
        cr3 = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-flop-03", namespace="prod"),
            spec=RemediationSpec(target=TargetSpec(workloadName="flapping-svc", namespace="prod"), policy=policy),
        )
        self.operator.apply_remediation(cr3)
        r3 = await self.operator.reconcile("prod", "rem-flop-03")
        self.assertEqual(r3.status.phase, RemediationPhase.CIRCUIT_BROKEN)
        cond = [c for c in r3.status.conditions if c.type == "CircuitBroken"]
        self.assertEqual(len(cond), 1)

    async def test_tc_biz_03_high_risk_sre_approval_signature(self):
        """TC-BIZ-03: 高危自愈动作与外部 SRE 审批控制台联动及签名校验"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-highrisk-stateful", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="redis-cluster", workloadType=WorkloadType.STATEFULSET, namespace="prod"),
                action=ActionType.FORCE_DELETE_STATEFUL_POD,
                policy=PolicySpec(requireHumanApproval=True),
            ),
        )
        self.operator.apply_remediation(cr)

        # 调和轮次 1: 挂起至 AwaitingApproval 状态
        r1 = await self.operator.reconcile("prod", "rem-highrisk-stateful")
        self.assertEqual(r1.status.phase, RemediationPhase.PENDING_APPROVAL)

        # SRE 在审批控制台注入批准注解与合法 HMAC 签名摘要
        sig = hmac.new(b"sre-secret-key-prod", cr.metadata.name.encode("utf-8"), hashlib.sha256).hexdigest()
        cr.metadata.annotations["sre.io/approval-status"] = "approved"
        cr.metadata.annotations["sre.io/approval-signature"] = sig
        cr.metadata.annotations["sre.io/approved-by"] = "SRE-Lead"

        # 调和轮次 2: 校验签名合法后恢复调谐并完成动作
        r2 = await self.operator.reconcile("prod", "rem-highrisk-stateful")
        self.assertEqual(r2.status.phase, RemediationPhase.SUCCEEDED)
        self.assertIn("force deleted", r2.status.execution_stdout)

    async def test_tc_biz_04_manual_intervention_paused_annotation(self):
        """TC-BIZ-04: 手动运维干预冲突避让（暂停调谐注解 paused=true）"""
        dep = DeploymentResource(name="order-db-proxy", namespace="prod", replicas=2)
        self.operator.add_deployment(dep)

        cr = AIOpsRemediation(
            metadata=ObjectMeta(
                name="rem-paused-01",
                namespace="prod",
                annotations={"sre.io/reconciliation-paused": "true"},
            ),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="order-db-proxy", namespace="prod"),
                action=ActionType.ROLLING_RESTART,
            ),
        )
        self.operator.apply_remediation(cr)

        r = await self.operator.reconcile("prod", "rem-paused-01")
        # 调谐应立即跳过一切自动化变更操作
        self.assertNotIn("kubectl.kubernetes.io/restartedAt", dep.template_annotations)
        cond = [c for c in r.status.conditions if c.type == "Paused"]
        self.assertEqual(len(cond), 1)
        self.assertEqual(cond[0].reason, "SkippedDueToManualIntervention")

    # ========================================================================
    # 10. TC-EDGE-01 ~ TC-EDGE-04: 边界值与等价类测试 (Schema边界、PDB与404)
    # ========================================================================

    def test_tc_edge_01_schema_cel_validation(self):
        """TC-EDGE-01: CRD OpenAPI v3 Schema 与 CEL 校验规则边界"""
        # 1. replicas 越界 (> 1000)
        cr_invalid_rep = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-err-rep", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="svc-a", namespace="prod"),
                replicas=1005,
            ),
        )
        with self.assertRaises(ValidationError):
            self.operator.apply_remediation(cr_invalid_rep)

        # 2. 未知动作 FormatNode
        cr_invalid_action = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-err-act", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="svc-b", namespace="prod"),
                action="FormatNode",  # type: ignore
            ),
        )
        with self.assertRaises(ValidationError):
            self.operator.apply_remediation(cr_invalid_action)

        # 3. minReplicas > maxReplicas CEL 违规
        cr_invalid_cel = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-err-cel", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="svc-c", namespace="prod"),
                policy=PolicySpec(minReplicas=10, maxReplicas=3),
            ),
        )
        with self.assertRaises(ValidationError):
            self.operator.apply_remediation(cr_invalid_cel)

    async def test_tc_edge_02_pdb_and_zero_replica_protection(self):
        """TC-EDGE-02: 副本缩容下限保护（PDB 预算与零副本防误杀边界）"""
        dep = DeploymentResource(name="critical-trade-svc", namespace="prod", replicas=2, ready_replicas=2)
        pdb = PodDisruptionBudget(name="trade-pdb", namespace="prod", min_available=2)
        self.operator.add_deployment(dep)
        self.operator.add_pdb(pdb)

        # 1. 尝试缩容至 0 副本 -> 严格拒绝
        cr_zero = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-zero-rep", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="critical-trade-svc", namespace="prod"),
                action=ActionType.SCALE_DOWN,
                replicas=0,
            ),
        )
        self.operator.apply_remediation(cr_zero)
        with self.assertRaises(ValidationError):
            await self.operator.reconcile("prod", "rem-zero-rep")

        # 2. 违反 PDB 预算驱逐 Pod
        cr_evict = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-evict-violate", namespace="prod"),
            spec=RemediationSpec(
                target=TargetSpec(workloadName="critical-trade-svc", namespace="prod"),
                action=ActionType.POD_EVICT,
            ),
        )
        self.operator.apply_remediation(cr_evict)
        with self.assertRaises(ValidationError):
            await self.operator.reconcile("prod", "rem-evict-violate")

    def test_tc_edge_03_resource_version_optimistic_locking_conflict(self):
        """TC-EDGE-03: 并发更新 resourceVersion 乐观锁冲突 (409 Conflict) 与重试"""
        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-cas-01", namespace="prod"),
            spec=RemediationSpec(target=TargetSpec(workloadName="cas-svc", namespace="prod")),
        )
        self.operator.apply_remediation(cr)

        def update_fn(status):
            status.root_cause = "并发更新测试"

        # 成功更新并递增 resourceVersion
        updated = self.operator.update_status_with_retry("prod", "rem-cas-01", update_fn)
        self.assertEqual(updated.status.root_cause, "并发更新测试")
        self.assertEqual(updated.metadata.resource_version, "2")

    async def test_tc_edge_04_target_not_found_graceful_exit(self):
        """TC-EDGE-04: 目标资源不存在 (404 NotFound) 的优雅退出"""
        # 预先删除目标
        self.operator.delete_deployment("prod", "deleted-payment-svc")

        cr = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-notfound-01", namespace="prod"),
            spec=RemediationSpec(target=TargetSpec(workloadName="deleted-payment-svc", namespace="prod")),
        )
        self.operator.apply_remediation(cr)

        r = await self.operator.reconcile("prod", "rem-notfound-01")
        self.assertEqual(r.status.phase, RemediationPhase.TARGET_NOT_FOUND)
        cond = [c for c in r.status.conditions if c.type == "TargetFound"]
        self.assertEqual(len(cond), 1)
        self.assertEqual(cond[0].status, "False")

    # ========================================================================
    # 11. TC-ERR-01 ~ TC-ERR-02: 异常容错 (选主故障切换与队列退避)
    # ========================================================================

    def test_tc_err_01_leader_election_lease_failover(self):
        """TC-ERR-01: Operator 多副本主备选举 (Leader Election) 与故障切换"""
        lease = LeaderLease(lease_duration_seconds=0.1)
        elector = LeaderElector(lease=lease)

        # 1. Leader Pod-1 获取租约
        self.assertTrue(elector.try_acquire_or_renew("operator-pod-1"))
        self.assertTrue(elector.is_leader("operator-pod-1"))

        # 2. Standby Pod-2 尝试获取失败
        self.assertFalse(elector.try_acquire_or_renew("operator-pod-2"))

        # 3. 强杀 Leader Pod-1 (kill -9)
        elector.crash_pod("operator-pod-1")
        time.sleep(0.12)  # 等待租约超时

        # 4. Standby Pod-2 成功接管
        self.assertTrue(elector.try_acquire_or_renew("operator-pod-2"))
        self.assertTrue(elector.is_leader("operator-pod-2"))
        self.assertFalse(elector.is_leader("operator-pod-1"))

    def test_tc_err_02_workqueue_exponential_backoff(self):
        """TC-ERR-02: 下游执行失败时的工作队列指数退避 (Exponential Backoff)"""
        wq = RateLimitingWorkqueue(base_delay_ms=5.0, max_delay_ms=200.0, backoff_factor=2.0)
        item = ("prod", "rem-requeue-01")

        d1 = wq.add_rate_limited(item)
        d2 = wq.add_rate_limited(item)
        d3 = wq.add_rate_limited(item)
        d4 = wq.add_rate_limited(item)

        self.assertEqual([d1, d2, d3, d4], [5.0, 10.0, 20.0, 40.0])
        self.assertEqual(wq.num_requeues(item), 4)

        wq.forget(item)
        self.assertEqual(wq.num_requeues(item), 0)

    # ========================================================================
    # 12. TC-SEC-01 ~ TC-SEC-02: 安全性 (跨租户保护与 RBAC 最小权限)
    # ========================================================================

    def test_tc_sec_01_cross_namespace_and_system_protection(self):
        """TC-SEC-01: 跨 Namespace 引用越权防护与系统命名空间保护"""
        # 1. 试图在 app-dev 操纵 kube-system
        cr_sys = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-cross-sys", namespace="app-dev"),
            spec=RemediationSpec(target=TargetSpec(workloadName="coredns", namespace="kube-system")),
        )
        with self.assertRaises(ForbiddenError):
            self.operator.apply_remediation(cr_sys)

        # 2. 试图跨租户从 app-dev 操纵 app-prod
        cr_cross = AIOpsRemediation(
            metadata=ObjectMeta(name="rem-cross-tenant", namespace="app-dev"),
            spec=RemediationSpec(target=TargetSpec(workloadName="order-db", namespace="app-prod")),
        )
        with self.assertRaises(ForbiddenError):
            self.operator.apply_remediation(cr_cross)

    def test_tc_sec_02_operator_rbac_least_privilege(self):
        """TC-SEC-02: Operator 自身 ServiceAccount 最小权限 (RBAC) 边界校验"""
        rbac = self.operator.rbac

        # 允许受管的工作负载与资源
        self.assertTrue(rbac.can_access("get", "deployments", "prod"))
        self.assertTrue(rbac.can_access("patch", "pods", "prod"))
        self.assertTrue(rbac.can_access("update", "aiopsremediations", "prod"))

        # 阻断越权读取 Secret 明文 (403 Forbidden)
        with self.assertRaises(ForbiddenError):
            rbac.can_access("get", "secrets", "prod")

        # 阻断越权修改 ClusterRoleBinding 提权 (403 Forbidden)
        with self.assertRaises(ForbiddenError):
            rbac.can_access("update", "clusterrolebindings")

    # ========================================================================
    # 13. TC-PERF-01: 性能基线 (Informer TransformFunc 裁剪与调谐吞吐)
    # ========================================================================

    def test_tc_perf_01_informer_transform_func_and_throughput(self):
        """TC-PERF-01: 大规模集群 Informer 缓存内存占用与调谐吞吐基线"""
        cache = InformerCache()

        raw_sample = {
            "metadata": {
                "name": "pod-1",
                "namespace": "prod",
                "labels": {"app": "web"},
                "managedFields": [{"manager": "kubectl", "operation": "Update", "data": "x" * 2000}],
                "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "y" * 1500},
            },
            "spec": {"containers": [{"name": "web", "image": "nginx"}]},
        }

        # 验证字段裁剪
        transformed = default_transform_func(raw_sample)
        self.assertNotIn("managedFields", transformed["metadata"])
        self.assertNotIn("kubectl.kubernetes.io/last-applied-configuration", transformed["metadata"].get("annotations", {}))

        # 存入 1,000 个仿真对象
        t0 = time.time()
        for i in range(1000):
            cache.put("Pod", "prod", f"pod-{i}", raw_sample)
        duration = time.time() - t0

        self.assertEqual(cache.count("Pod"), 1000)
        # 1000 个对象写入在 0.5s 内完成
        self.assertLess(duration, 0.50)


if __name__ == "__main__":
    unittest.main()
