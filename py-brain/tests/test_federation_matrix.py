"""
多集群联邦协同与跨域容灾编排全矩阵评测套件 (TestFederationMatrix)
涵盖 16 项高标准测试用例:
  一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04)
  二、 业务逻辑测试 (TC-BIZ-01 ~ TC-BIZ-04)
  三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
  四、 错误与异常恢复测试 (TC-ERR-01)
  五、 安全合规与防护测试 (TC-SEC-01 ~ TC-SEC-02)
  六、 性能基准测试 (TC-PERF-01)
"""

import os
import sys
import time
import asyncio
import unittest

# 配置导入路径
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "py-brain"))

from k8s.federation.models import (
    ClusterRegion,
    ClusterRole,
    ClusterHealthStatus,
    FederatedRemediationAction,
    FederatedTaskPhase,
    ClusterCapacity,
    ClusterInfo,
    TrafficWeight,
    FencingToken,
    QuorumState,
    FederatedRemediationTask,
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
from k8s.federation.coordinator import (
    FederatedRemediationCoordinator,
    CapacityExceededError,
    MultiTenantBoundaryViolation,
)
from agent.observability.tracer import AgentTracer, InMemorySpanExporter


class TestFederationMatrix(unittest.IsolatedAsyncioTestCase):
    """多集群联邦协同与跨域容灾编排 16 项评测矩阵"""

    def setUp(self):
        self.registry = ClusterRegistry(
            damping_window_seconds=10.0,
            consecutive_failure_threshold=3,
            consecutive_success_threshold=2,
        )
        self.lock_manager = FederatedDistributedLock(self.registry, default_ttl_seconds=10.0)
        self.traffic_manager = CrossClusterTrafficManager(global_min_replicas=2)
        self.exporter = InMemorySpanExporter()
        self.tracer = AgentTracer(service_name="fed-test", exporters=[self.exporter])
        self.coordinator = FederatedRemediationCoordinator(
            registry=self.registry,
            lock_manager=self.lock_manager,
            traffic_manager=self.traffic_manager,
            tracer=self.tracer,
        )

        # 预注册 3 个基础集群: East (Primary), West (Secondary), EU (StandbyDR)
        self.cluster_east = ClusterInfo(
            cluster_id="cluster-east",
            name="prod-east-k8s",
            region=ClusterRegion.EAST_US,
            role=ClusterRole.PRIMARY,
            capacity=ClusterCapacity(total_cpu_cores=64, used_cpu_cores=16, max_replicas=50, current_replicas=10),
        )
        self.cluster_west = ClusterInfo(
            cluster_id="cluster-west",
            name="prod-west-k8s",
            region=ClusterRegion.WEST_US,
            role=ClusterRole.SECONDARY,
            capacity=ClusterCapacity(total_cpu_cores=64, used_cpu_cores=20, max_replicas=50, current_replicas=10),
        )
        self.cluster_eu = ClusterInfo(
            cluster_id="cluster-eu",
            name="dr-eu-k8s",
            region=ClusterRegion.EU_CENTRAL,
            role=ClusterRole.STANDBY_DR,
            capacity=ClusterCapacity(total_cpu_cores=32, used_cpu_cores=4, max_replicas=30, current_replicas=4),
        )
        self.registry.register_cluster(self.cluster_east)
        self.registry.register_cluster(self.cluster_west)
        self.registry.register_cluster(self.cluster_eu)

        # 初始化服务流量权重
        self.traffic_manager.init_service_weights(
            namespace="production",
            service_name="order-svc",
            cluster_weights={"cluster-east": 100, "cluster-west": 0, "cluster-eu": 0},
        )

    # ========================================================================
    # 一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04)
    # ========================================================================

    def test_tc_func_01_cluster_registry_and_probe_signal_aggregation(self):
        """TC-FUNC-01: 多集群拓扑注册、心跳健康探测与状态联邦汇聚"""
        # 验证集群元数据注册
        clusters = self.registry.list_clusters()
        self.assertEqual(len(clusters), 3)

        # 触发多信号健康探测: API 正常, 节点 100% Ready, 错误率 0.01
        status = self.registry.record_probe_signal(
            cluster_id="cluster-east",
            api_server_ok=True,
            ready_nodes_percent=1.0,
            error_rate=0.01,
            latency_ms=8.5,
            active_pods=10,
        )
        self.assertEqual(status, ClusterHealthStatus.HEALTHY)

        # 验证 Quorum 仲裁全量健康
        quorum = self.registry.evaluate_quorum()
        self.assertTrue(quorum.has_quorum)
        self.assertEqual(quorum.online_clusters, 3)
        self.assertEqual(quorum.quorum_size, 2)

    async def test_tc_func_02_traffic_draining_and_gslb_weight_shifting(self):
        """TC-FUNC-02: 跨集群故障自愈调度与平滑流量摘除 (Connection Draining & GSLB)"""
        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
        )

        res = await self.coordinator.execute_failover(task, target_replicas_to_scale=4)
        self.assertEqual(res.phase, FederatedTaskPhase.SUCCEEDED)

        # 验证流量调度: East 降为 0 并标记 is_drained，West 升为 100
        weights = self.traffic_manager.get_service_weights("production", "order-svc")
        self.assertEqual(weights["cluster-east"], 0)
        self.assertEqual(weights["cluster-west"], 100)

        # 验证 GSLB 解析记录同步更新
        self.assertEqual(self.traffic_manager._gslb_records["order-svc"]["cluster-west"], 100)

    async def test_tc_func_03_target_cluster_capacity_preflight_and_autoscale(self):
        """TC-FUNC-03: 备用集群容量前置评估与自动联动扩容 (Capacity Pre-flight Check)"""
        initial_west_replicas = self.cluster_west.capacity.current_replicas  # 10
        scale_replicas = 6

        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.CROSS_CLUSTER_SCALE,
        )

        await self.coordinator.execute_failover(task, target_replicas_to_scale=scale_replicas)

        # 断言备用集群在切流前副本数已由 10 自动扩展至 16
        self.assertEqual(self.cluster_west.capacity.current_replicas, initial_west_replicas + scale_replicas)
        # 断言 CPU 水位同向累加 (6 * 0.5 = 3.0)
        self.assertAlmostEqual(self.cluster_west.capacity.used_cpu_cores, 23.0)

    async def test_tc_func_04_canary_failback_and_warmup_verification(self):
        """TC-FUNC-04: 主集群恢复后的金丝雀逐步回切 (Canary Failback: 5% -> 25% -> 50% -> 100%)"""
        # 先切流到 West (East=0, West=100)
        self.traffic_manager.shift_traffic("production", "order-svc", {"cluster-east": 0, "cluster-west": 100})

        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.FAILOVER_FAILBACK,
        )

        # 模拟健康探针函数 (每个金丝雀步长均验证通过)
        async def mock_verifier(cid, step):
            return True

        success = await self.coordinator.execute_canary_failback(
            task, steps=[5, 25, 50, 100], verifier_func=mock_verifier
        )
        self.assertTrue(success)

        # 验证最终权重彻底回切至 East 100%, West 0%
        final_weights = self.traffic_manager.get_service_weights("production", "order-svc")
        self.assertEqual(final_weights["cluster-east"], 100)
        self.assertEqual(final_weights["cluster-west"], 0)

        # 再次测试金丝雀失败自动归零熔断逻辑
        self.traffic_manager.shift_traffic("production", "order-svc", {"cluster-east": 0, "cluster-west": 100})

        async def mock_failing_verifier(cid, step):
            return step < 25  # 在 25% 时注入失败

        fail_success = await self.coordinator.execute_canary_failback(
            task, steps=[5, 25, 100], verifier_func=mock_failing_verifier
        )
        self.assertFalse(fail_success)
        # 验证金丝雀失败后立即将 East 权重降回 0%
        aborted_weights = self.traffic_manager.get_service_weights("production", "order-svc")
        self.assertEqual(aborted_weights["cluster-east"], 0)
        self.assertEqual(aborted_weights["cluster-west"], 100)

    # ========================================================================
    # 二、 业务逻辑测试 (TC-BIZ-01 ~ TC-BIZ-04)
    # ========================================================================

    def test_tc_biz_01_distributed_lock_and_fencing_token_monotony(self):
        """TC-BIZ-01: 跨集群分布式自愈租约锁与 Fencing Token 互斥及单调递增"""
        # Cluster-East 申请锁
        token1 = self.lock_manager.acquire_lock("production", "order-svc", "cluster-east", ttl_seconds=10.0)
        self.assertGreaterEqual(token1.epoch, 100)

        # Cluster-West 尝试并发抢锁 -> 必须抛出 LockAcquisitionError
        with self.assertRaises(LockAcquisitionError):
            self.lock_manager.acquire_lock("production", "order-svc", "cluster-west", ttl_seconds=10.0)

        # Token 校验通过
        self.assertTrue(self.lock_manager.validate_fencing_token(token1, "production", "order-svc"))

        # 模拟租约超时后 Cluster-West 夺锁
        future_time = time.time() + 20.0
        token2 = self.lock_manager.acquire_lock(
            "production", "order-svc", "cluster-west", ttl_seconds=10.0, current_time=future_time
        )
        self.assertGreater(token2.epoch, token1.epoch)

        # 陈旧 token1 再次尝试校验 -> 触发 FencingTokenViolation 阻断
        with self.assertRaises(FencingTokenViolation):
            self.lock_manager.validate_fencing_token(token1, "production", "order-svc", current_time=future_time)

    def test_tc_biz_02_split_brain_defense_and_quorum_enforcement(self):
        """TC-BIZ-02: 网络分区脑裂防御与法定人数 Quorum 强制阻断"""
        # 模拟网络分区: 3 个集群中有 2 个彻底失联 (East 和 EU 挂掉)
        self.cluster_east.health_status = ClusterHealthStatus.UNREACHABLE
        self.cluster_eu.health_status = ClusterHealthStatus.UNREACHABLE

        quorum = self.registry.evaluate_quorum()
        self.assertFalse(quorum.has_quorum)
        self.assertEqual(quorum.online_clusters, 1)  # 仅剩 1 个，不足 quorum 2

        # 尝试加锁 -> 触发 SplitBrainProtectionError 阻断，杜绝脑裂下发双向破坏变更
        with self.assertRaises(SplitBrainProtectionError):
            self.lock_manager.acquire_lock("production", "order-svc", "cluster-west")

    async def test_tc_biz_03_cross_region_failover_hitl_approval_gate(self):
        """TC-BIZ-03: 跨集群高危流量倒换与 SRE 人机协同审批联动"""
        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
            require_sre_approval=True,  # 声明需人工核准
        )

        approval_signal = asyncio.Event()

        async def mock_sre_approver(t: FederatedRemediationTask):
            # 模拟 SRE 审查后核准放行
            t.approval_status = "Approved"
            approval_signal.set()
            return True

        res = await self.coordinator.execute_failover(task, approval_callback=mock_sre_approver)
        self.assertTrue(approval_signal.is_set())
        self.assertEqual(res.phase, FederatedTaskPhase.SUCCEEDED)
        self.assertEqual(res.approval_status, "Approved")

        # 测试 SRE 驳回场景
        task_reject = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
            require_sre_approval=True,
        )

        async def mock_sre_rejecter(t):
            return False

        res_reject = await self.coordinator.execute_failover(task_reject, approval_callback=mock_sre_rejecter)
        self.assertEqual(res_reject.phase, FederatedTaskPhase.FAILED)
        self.assertIn("Rejected", res_reject.error_message)

    async def test_tc_biz_04_w3c_traceparent_propagation_across_clusters(self):
        """TC-BIZ-04: 多集群自愈全链路 W3C Traceparent 穿透 (Module 13 OTel 协同)"""
        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
        )

        await self.coordinator.execute_failover(task)

        # 验证注入了标准 W3C traceparent
        self.assertIsNotNone(task.w3c_traceparent)
        parts = task.w3c_traceparent.split("-")
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[0], "00")
        self.assertEqual(len(parts[1]), 32)  # 128-bit trace_id
        self.assertEqual(len(parts[2]), 16)  # 64-bit span_id

        # 验证 Span 记录了关键联邦属性
        spans = self.exporter.get_finished_spans()
        fed_span = [s for s in spans if s.operation_name == "federation.failover"][0]
        self.assertEqual(fed_span.attributes.get("federation.service"), "order-svc")
        self.assertEqual(fed_span.attributes.get("federation.source_cluster"), "cluster-east")
        self.assertEqual(fed_span.attributes.get("federation.status"), "SUCCEEDED")

    # ========================================================================
    # 三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
    # ========================================================================

    async def test_tc_edge_01_secondary_quota_exceeded_tertiary_fallback(self):
        """TC-EDGE-01: 目标备用集群资源配额满时的次级容灾降级 (Tertiary Fallback)"""
        # 将 West 集群 CPU 打满 (只剩 0 核可用，无法容纳 6 个 Pod)
        self.cluster_west.capacity.used_cpu_cores = 64.0
        self.assertFalse(self.cluster_west.capacity.has_capacity_for(6))

        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            fallback_cluster="cluster-eu",  # 指定次级备用集群
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
        )

        # 执行自愈，断言自动优雅降级切流至 cluster-eu
        res = await self.coordinator.execute_failover(task, target_replicas_to_scale=4)
        self.assertEqual(res.target_cluster, "cluster-eu")
        self.assertEqual(res.phase, FederatedTaskPhase.SUCCEEDED)

        # 若全部集群均无配额，抛出 CapacityExceededError
        self.cluster_eu.capacity.used_cpu_cores = 32.0
        task_all_full = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            fallback_cluster="cluster-eu",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
        )
        with self.assertRaises(CapacityExceededError):
            await self.coordinator.execute_failover(task_all_full, target_replicas_to_scale=10)

    def test_tc_edge_02_network_jitter_anti_flapping_damping_window(self):
        """TC-EDGE-02: 瞬时网络抖动的防震荡与平滑阻尼窗口 (Hysteresis Damping)"""
        # 单次偶发网络抖动 (1次失败)
        status1 = self.registry.record_probe_signal("cluster-east", api_server_ok=False, ready_nodes_percent=1.0, error_rate=0.0)
        self.assertEqual(status1, ClusterHealthStatus.DEGRADED)  # 阻尼窗口中，未达阈值 3

        # 第 2 次偶发失败
        status2 = self.registry.record_probe_signal("cluster-east", api_server_ok=False, ready_nodes_percent=1.0, error_rate=0.0)
        self.assertEqual(status2, ClusterHealthStatus.DEGRADED)

        # 偶发抖动消除，恢复正常
        status3 = self.registry.record_probe_signal("cluster-east", api_server_ok=True, ready_nodes_percent=1.0, error_rate=0.0)
        status4 = self.registry.record_probe_signal("cluster-east", api_server_ok=True, ready_nodes_percent=1.0, error_rate=0.0)
        self.assertEqual(status4, ClusterHealthStatus.HEALTHY)
        # 验证连续失败次数重置为 0
        self.assertEqual(self.cluster_east.consecutive_failures, 0)

    def test_tc_edge_03_cross_cluster_global_min_replicas_protection(self):
        """TC-EDGE-03: 流量零副本防误杀与跨集群最小可用度守恒 (Global MinReplicas)"""
        # 尝试将副本数全部降为 0 或 1 (低于 global_min_replicas=2)
        with self.assertRaises(MinReplicasBlackoutError):
            self.traffic_manager.validate_global_min_replicas({"cluster-east": 0, "cluster-west": 1, "cluster-eu": 0})

        # 满足 >= 2 守恒要求，正常放行
        self.traffic_manager.validate_global_min_replicas({"cluster-east": 1, "cluster-west": 1, "cluster-eu": 0})

    async def test_tc_edge_04_multitenant_and_system_namespace_boundary(self):
        """TC-EDGE-04: 跨集群命名空间与多租户隔离约束 (Forbidden System Namespaces)"""
        # 尝试对 kube-system 下发跨集群自愈切流 -> 坚决拦截
        task_system = FederatedRemediationTask(
            service_name="coredns",
            namespace="kube-system",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
        )
        with self.assertRaises(MultiTenantBoundaryViolation):
            await self.coordinator.execute_failover(task_system)

    # ========================================================================
    # 四、 错误与异常恢复测试 (TC-ERR-01)
    # ========================================================================

    async def test_tc_err_01_dns_update_failure_atomic_rollback(self):
        """TC-ERR-01: GSLB/DNS 切换接口超时/失败时的原子回滚与告警升级"""
        # 注入 DNS 接口故障
        self.traffic_manager.mock_dns_failure = True

        task = FederatedRemediationTask(
            service_name="order-svc",
            namespace="production",
            source_cluster="cluster-east",
            target_cluster="cluster-west",
            action=FederatedRemediationAction.DRAIN_CLUSTER_TRAFFIC,
        )

        with self.assertRaises(DNSUpdateError):
            await self.coordinator.execute_failover(task)

        # 验证状态记录为 ROLLBACK_SUCCESS，权重已原子还原
        self.assertEqual(task.phase, FederatedTaskPhase.ROLLBACK_SUCCESS)
        weights = self.traffic_manager.get_service_weights("production", "order-svc")
        self.assertEqual(weights["cluster-east"], 100)
        self.assertEqual(weights["cluster-west"], 0)

    # ========================================================================
    # 五、 安全合规与防护测试 (TC-SEC-01 ~ TC-SEC-02)
    # ========================================================================

    def test_tc_sec_01_cluster_token_sanitization_zero_leakage(self):
        """TC-SEC-01: 跨集群 API 凭据与 Kubeconfig 本地安全脱敏 (AGENTS.md 红线)"""
        raw_sensitive_token = "bearer-eyJh-sensitive-admin-token-secret"
        cluster_new = ClusterInfo(
            cluster_id="cluster-edge-sec",
            name="sec-cluster",
            api_token_sanitized=raw_sensitive_token,
        )
        self.registry.register_cluster(cluster_new)

        # 断言明文 token 已经被符号化占位符替换
        c = self.registry.get_cluster("cluster-edge-sec")
        self.assertNotIn("sensitive-admin-token", c.api_token_sanitized)
        self.assertTrue(c.api_token_sanitized.startswith("__TOKEN_"))

    def test_tc_sec_02_false_positive_heartbeat_multi_signal_defense(self):
        """TC-SEC-02: 假死集群虚假就绪心跳攻击防御 (Multi-signal Cross Validation)"""
        # 模拟攻击: API Server 假造 200 OK，但 0 个节点 Ready 且 5xx 错误率 80%
        status = self.registry.record_probe_signal(
            cluster_id="cluster-east",
            api_server_ok=True,
            ready_nodes_percent=0.0,
            error_rate=0.80,
            active_pods=0,
        )
        # 断言探针成功识别假死攻击，拒绝评为 HEALTHY，强标为 DEGRADED
        self.assertEqual(status, ClusterHealthStatus.DEGRADED)
        self.assertEqual(self.cluster_east.health_status, ClusterHealthStatus.DEGRADED)

    # ========================================================================
    # 六、 性能基准测试 (TC-PERF-01)
    # ========================================================================

    def test_tc_perf_01_federation_sync_and_failover_latency_benchmark(self):
        """TC-PERF-01: 多集群状态联邦同步与容灾切换调度延迟基线 (P95 < 50ms)"""
        iterations = 100
        latencies = []

        for i in range(iterations):
            start = time.perf_counter()
            # 1. 探针信号记录
            self.registry.record_probe_signal("cluster-east", True, 1.0, 0.0)
            # 2. Quorum 仲裁
            q = self.registry.evaluate_quorum()
            # 3. 租约锁申请与释放
            t = self.lock_manager.acquire_lock("perf-ns", f"svc-{i}", "cluster-east", ttl_seconds=5.0)
            self.lock_manager.release_lock(t, "perf-ns", f"svc-{i}")
            # 4. 权重计算
            self.traffic_manager.get_service_weights("production", "order-svc")
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies.append(elapsed_ms)

        latencies.sort()
        avg_latency = sum(latencies) / len(latencies)
        p95_latency = latencies[int(len(latencies) * 0.95)]

        # 验证单次决策延时平均 < 5ms，P95 < 20ms (远优于生产 200ms 基线)
        self.assertLess(avg_latency, 5.0)
        self.assertLess(p95_latency, 20.0)


if __name__ == "__main__":
    unittest.main()
