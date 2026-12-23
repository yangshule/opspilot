"""
多集群联邦协同与跨域容灾自愈编排器 (k8s/federation/coordinator.py)
编排容量预检联动扩容、跨集群租约锁互斥、防脑裂 Quorum 仲裁、SRE 审批门禁、切流与金丝雀回切
"""

import time
import logging
from typing import Dict, List, Optional, Tuple, Any

from k8s.federation.models import (
    FederatedRemediationTask,
    FederatedRemediationAction,
    FederatedTaskPhase,
    FencingToken,
    ClusterInfo,
    ClusterRole,
    ClusterHealthStatus,
)
from k8s.federation.cluster_registry import ClusterRegistry
from k8s.federation.distributed_lock import (
    FederatedDistributedLock,
    FencingTokenViolation,
    SplitBrainProtectionError,
    LockAcquisitionError,
)
from k8s.federation.traffic_manager import (
    CrossClusterTrafficManager,
    DNSUpdateError,
    MinReplicasBlackoutError,
)

# 尝试引入 OpenTelemetry 分布式链路追踪器 (Module 13)
try:
    from agent.observability.tracer import AgentTracer, SpanContext
except ImportError:
    AgentTracer = None
    SpanContext = None

logger = logging.getLogger("federation.coordinator")


class CapacityExceededError(Exception):
    """目标集群配额已满无法承接容灾流量异常"""
    pass


class MultiTenantBoundaryViolation(Exception):
    """跨租户/跨命名空间非法访问越权异常"""
    pass


class FederatedRemediationCoordinator:
    """
    跨多区域 / 多数据中心 Kubernetes 集群容灾自愈主协调器
    """

    def __init__(
        self,
        registry: ClusterRegistry,
        lock_manager: FederatedDistributedLock,
        traffic_manager: CrossClusterTrafficManager,
        tracer: Optional[Any] = None,
    ):
        self.registry = registry
        self.lock_manager = lock_manager
        self.traffic_manager = traffic_manager
        self.tracer = tracer or (AgentTracer(service_name="federation-coordinator") if AgentTracer else None)
        # 记录运行态任务: task_id -> FederatedRemediationTask
        self._tasks: Dict[str, FederatedRemediationTask] = {}

    def get_task(self, task_id: str) -> Optional[FederatedRemediationTask]:
        return self._tasks.get(task_id)

    async def execute_failover(
        self,
        task: FederatedRemediationTask,
        target_replicas_to_scale: int = 4,
        approval_callback: Optional[Any] = None,
        custom_verifier_passed: bool = True,
    ) -> FederatedRemediationTask:
        """
        执行跨集群故障倒换与流量迁移完整闭环流水线
        """
        self._tasks[task.task_id] = task
        task.log_event(f"Initiating federated failover for service '{task.service_name}'")

        # 1. 链路追踪 Span 初始化与 W3C traceparent 注入 (TC-BIZ-04)
        span = None
        if self.tracer:
            span = self.tracer.start_span("federation.failover")
            span.set_attribute("federation.task_id", task.task_id)
            span.set_attribute("federation.service", task.service_name)
            span.set_attribute("federation.source_cluster", task.source_cluster)
            task.w3c_traceparent = span.w3c_traceparent

        try:
            # 2. 多租户与跨命名空间隔离审查 (TC-EDGE-04)
            self._validate_tenant_boundaries(task)

            # 3. 申请跨集群分布式自愈租约锁 (TC-BIZ-01, TC-BIZ-02)
            task.phase = FederatedTaskPhase.PREFLIGHT_CHECKING
            token: FencingToken = self.lock_manager.acquire_lock(
                namespace=task.namespace,
                service_name=task.service_name,
                cluster_id=task.source_cluster,
            )
            task.fencing_token = token
            task.phase = FederatedTaskPhase.LOCK_ACQUIRED
            task.log_event(f"Acquired distributed lock with Fencing Token Epoch={token.epoch}")
            if span:
                span.set_attribute("fencing.epoch", token.epoch)

            # 4. 备用目标集群容量前置评估与联动扩容 (TC-FUNC-03, TC-EDGE-01)
            target_cluster = self._resolve_eligible_target(task, target_replicas_to_scale)
            task.target_cluster = target_cluster.cluster_id
            task.log_event(f"Resolved target failover cluster: {target_cluster.cluster_id}")

            task.phase = FederatedTaskPhase.SCALING_TARGET
            # 在目标集群扩充 Pod 副本 (防止切流后由于备集群算力不足产生雪崩)
            target_cluster.capacity.current_replicas += target_replicas_to_scale
            target_cluster.capacity.used_cpu_cores += (target_replicas_to_scale * 0.5)
            target_cluster.capacity.used_memory_gi += (target_replicas_to_scale * 1.0)
            task.replicas_to_scale = target_replicas_to_scale
            task.log_event(
                f"Pre-scaled target cluster '{target_cluster.cluster_id}' replicas +{target_replicas_to_scale} (now {target_cluster.capacity.current_replicas})"
            )

            # 5. 高危跨域流量倒换 SRE 审批门禁 (TC-BIZ-03)
            if task.require_sre_approval:
                task.phase = FederatedTaskPhase.AWAITING_APPROVAL
                task.log_event("Action requires SRE approval. Waiting for human approval signal...")
                if span:
                    span.add_event("approval_pending", {"task_id": task.task_id})

                approved = False
                if approval_callback:
                    approved = await approval_callback(task)
                
                if not approved and task.approval_status != "Approved":
                    task.phase = FederatedTaskPhase.FAILED
                    task.error_message = "SRE Rejected or approval timeout"
                    task.log_event("Failover rejected by SRE.")
                    self.lock_manager.release_lock(token, task.namespace, task.service_name)
                    return task

                task.approval_status = "Approved"
                task.log_event("SRE approved cross-region traffic failover.")
                if span:
                    span.add_event("approval_granted", {"status": "Approved"})

            # 6. 平滑排干源集群连接并下发 GSLB 流量切流 (TC-FUNC-02)
            task.phase = FederatedTaskPhase.DRAINING_SOURCE
            task.initial_weights = self.traffic_manager.get_service_weights(task.namespace, task.service_name)
            
            task.phase = FederatedTaskPhase.SHIFTING_TRAFFIC
            new_weights = self.traffic_manager.drain_cluster_traffic(
                namespace=task.namespace,
                service_name=task.service_name,
                source_cluster_id=task.source_cluster,
                target_cluster_id=task.target_cluster,
            )
            task.target_weights = new_weights
            task.log_event(f"Traffic drained from {task.source_cluster}. New weights: {new_weights}")

            # 7. 健康复测
            task.phase = FederatedTaskPhase.VERIFYING
            if not custom_verifier_passed:
                raise RuntimeError("Post-failover health verification failed")

            task.phase = FederatedTaskPhase.SUCCEEDED
            task.log_event("Federated failover successfully completed.")
            if span:
                span.set_attribute("federation.status", "SUCCEEDED")

        except (DNSUpdateError, Exception) as exc:
            # 异常触发原子回滚 (TC-ERR-01)
            logger.error(f"Error during federated failover: {exc}")
            task.phase = FederatedTaskPhase.FAILED
            task.error_message = str(exc)
            task.log_event(f"Failover failed: {exc}. Triggering atomic rollback...")

            # 尝试回滚流量权重
            try:
                rolled_back = self.traffic_manager.rollback_weights(task.namespace, task.service_name)
                task.target_weights = rolled_back
                task.phase = FederatedTaskPhase.ROLLBACK_SUCCESS
                task.log_event(f"Atomic rollback succeeded. Weights restored to: {rolled_back}")
            except Exception as rb_exc:
                task.log_event(f"Rollback failed: {rb_exc}")

            if span:
                span.record_exception(exc)
                span.set_status("ERROR", str(exc))

            # 释放锁
            if task.fencing_token:
                self.lock_manager.release_lock(task.fencing_token, task.namespace, task.service_name)

            raise exc

        finally:
            if span:
                span.finish()

        return task

    async def execute_canary_failback(
        self,
        task: FederatedRemediationTask,
        steps: List[int] = [5, 25, 50, 100],
        verifier_func: Optional[Any] = None,
    ) -> bool:
        """
        主集群故障恢复后的金丝雀逐步回切 (TC-FUNC-04)
        """
        task.phase = FederatedTaskPhase.CANARY_FAILBACK
        task.log_event(f"Starting canary failback for service {task.service_name}")

        recovered_cid = task.source_cluster
        donor_cid = task.target_cluster or ""

        for step in steps:
            task.log_event(f"Testing canary step {step}% traffic to {recovered_cid}...")
            
            # 先探测验证器
            step_passed = True
            if verifier_func:
                step_passed = await verifier_func(recovered_cid, step)

            weights, success = self.traffic_manager.step_canary_failback(
                namespace=task.namespace,
                service_name=task.service_name,
                recovered_cluster_id=recovered_cid,
                target_donor_cluster_id=donor_cid,
                canary_step_percent=step,
                verifier_passed=step_passed,
            )

            if not success:
                task.log_event(f"Canary step {step}% verification FAILED! Reverted failback.")
                return False

            task.log_event(f"Canary step {step}% verified! Active weights: {weights}")
            task.target_weights = weights

        task.phase = FederatedTaskPhase.SUCCEEDED
        task.log_event("Canary failback 100% achieved! Service fully restored.")
        # 释放自愈互斥锁
        if task.fencing_token:
            self.lock_manager.release_lock(task.fencing_token, task.namespace, task.service_name)
        return True

    def _resolve_eligible_target(
        self,
        task: FederatedRemediationTask,
        required_replicas: int,
    ) -> ClusterInfo:
        """
        多级容灾目标选举策略:
        1. 检查指定的 target_cluster 是否满足容量与健康；
        2. 若不满足，检查备用 fallback_cluster (TC-EDGE-01)；
        3. 若均无法满足，抛出 CapacityExceededError 触发系统降级。
        """
        # 1. 尝试首选目标
        if task.target_cluster:
            target = self.registry.get_cluster(task.target_cluster)
            if target and target.health_status == ClusterHealthStatus.HEALTHY:
                if target.capacity.has_capacity_for(required_replicas):
                    return target

        # 2. 尝试次级备用集群 (Fallback Tertiary Cluster)
        if task.fallback_cluster:
            fallback = self.registry.get_cluster(task.fallback_cluster)
            if fallback and fallback.health_status == ClusterHealthStatus.HEALTHY:
                if fallback.capacity.has_capacity_for(required_replicas):
                    task.log_event(f"Primary target overloaded. Downgrading to fallback cluster: {fallback.cluster_id}")
                    return fallback

        # 3. 智能发现
        best = self.registry.find_best_failover_target(
            source_cluster_id=task.source_cluster,
            required_replicas=required_replicas,
        )
        if best:
            return best

        # 全部集群容量超限
        raise CapacityExceededError(
            f"All available clusters in federation lack capacity for {required_replicas} additional replicas!"
        )

    def _validate_tenant_boundaries(self, task: FederatedRemediationTask) -> None:
        """多租户与命名空间跨域隔离审查 (TC-EDGE-04)"""
        if task.namespace.startswith("kube-") or task.namespace in ["default-system", "infra-admin"]:
            raise MultiTenantBoundaryViolation(
                f"Namespace '{task.namespace}' is protected system namespace. Cross-cluster failover forbidden."
            )
