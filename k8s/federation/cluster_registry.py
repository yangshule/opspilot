"""
多集群注册中心与多信号健康探测联邦 (k8s/federation/cluster_registry.py)
实现多集群拓扑管理、多信号交叉校验探针、防假死心跳攻击、抖动阻尼 (Anti-flapping) 与 Quorum 仲裁
"""

import time
import logging
from typing import Dict, List, Optional, Any
from k8s.federation.models import (
    ClusterInfo,
    ClusterHealthStatus,
    ClusterRole,
    ClusterCapacity,
    QuorumState,
)

logger = logging.getLogger("federation.registry")


class ClusterRegistry:
    """
    多 Kubernetes 集群联邦注册中心与状态感知引擎
    """

    def __init__(
        self,
        damping_window_seconds: float = 30.0,
        consecutive_failure_threshold: int = 3,
        consecutive_success_threshold: int = 2,
    ):
        self._clusters: Dict[str, ClusterInfo] = {}
        self.damping_window_seconds = damping_window_seconds
        self.consecutive_failure_threshold = consecutive_failure_threshold
        self.consecutive_success_threshold = consecutive_success_threshold

    def register_cluster(self, cluster: ClusterInfo) -> None:
        """注册新的 Kubernetes 成员集群"""
        # 安全合规：确保敏感凭据经过掩码与脱敏
        if not cluster.api_token_sanitized.startswith("__TOKEN_") and not cluster.api_token_sanitized.startswith("kubeconfig-"):
            cluster.api_token_sanitized = f"__TOKEN_{cluster.cluster_id[:4].upper()}__"
        self._clusters[cluster.cluster_id] = cluster
        logger.info(f"Registered cluster: {cluster.cluster_id} ({cluster.name}) in region {cluster.region}")

    def get_cluster(self, cluster_id: str) -> Optional[ClusterInfo]:
        """获取指定集群元数据"""
        return self._clusters.get(cluster_id)

    def list_clusters(self, role: Optional[ClusterRole] = None) -> List[ClusterInfo]:
        """列出集群列表，支持按角色筛选"""
        clusters = list(self._clusters.values())
        if role:
            return [c for c in clusters if c.role == role]
        return clusters

    def unregister_cluster(self, cluster_id: str) -> bool:
        """注销集群"""
        if cluster_id in self._clusters:
            del self._clusters[cluster_id]
            return True
        return False

    def update_cluster_capacity(
        self,
        cluster_id: str,
        used_cpu: Optional[float] = None,
        used_mem: Optional[float] = None,
        current_replicas: Optional[int] = None,
    ) -> bool:
        """更新集群资源水位"""
        c = self.get_cluster(cluster_id)
        if not c:
            return False
        if used_cpu is not None:
            c.capacity.used_cpu_cores = used_cpu
        if used_mem is not None:
            c.capacity.used_memory_gi = used_mem
        if current_replicas is not None:
            c.capacity.current_replicas = current_replicas
        return True

    def record_probe_signal(
        self,
        cluster_id: str,
        api_server_ok: bool,
        ready_nodes_percent: float,
        error_rate: float,
        latency_ms: float = 10.0,
        active_pods: int = 10,
        current_timestamp: Optional[float] = None,
    ) -> ClusterHealthStatus:
        """
        多信号交叉校验探针 (Multi-Signal Cross Validation Probe)
        信号1: API Server 连通性
        信号2: K8s 节点健康度 (Ready 节点比例)
        信号3: 业务黄金指标 (错误率 / Pod 存活数)
        
        防御措施:
        - 假死心跳攻击 (False-positive Heartbeat): 若 API Server 自称正常，但可用节点为 0 或业务错误率 >= 50%，拒绝判定为 HEALTHY
        - 防抖动容忍带 (Hysteresis Damping): 瞬时偶发单次毛刺不立即切流，需连续失败达阈值才置为 UNREACHABLE/DEGRADED
        """
        c = self.get_cluster(cluster_id)
        if not c:
            raise ValueError(f"Cluster not found: {cluster_id}")

        now = current_timestamp if current_timestamp is not None else time.time()
        c.last_heartbeat_timestamp = now
        c.latency_ms = latency_ms
        c.error_rate = error_rate
        c.active_pods = active_pods

        # 1. 虚假心跳攻击防御 (TC-SEC-02)
        if api_server_ok and (ready_nodes_percent < 0.20 or error_rate >= 0.50 or active_pods == 0):
            c.consecutive_failures += 1
            c.consecutive_successes = 0
            c.health_status = ClusterHealthStatus.DEGRADED
            logger.warning(
                f"Cluster {cluster_id} flagged as DEGRADED via multi-signal cross-check! "
                f"API: {api_server_ok}, ReadyNodes: {ready_nodes_percent:.1%}, ErrRate: {error_rate:.1%}"
            )
            return c.health_status

        # 2. 彻底失联 / API Server 故障
        if not api_server_ok:
            c.consecutive_failures += 1
            c.consecutive_successes = 0
            if c.consecutive_failures >= self.consecutive_failure_threshold:
                c.health_status = ClusterHealthStatus.UNREACHABLE
            else:
                # 处于抖动容忍阻尼窗口中
                c.health_status = ClusterHealthStatus.DEGRADED
            return c.health_status

        # 3. 正常存活信号
        c.consecutive_successes += 1
        if c.consecutive_successes >= self.consecutive_success_threshold:
            c.consecutive_failures = 0
            if c.health_status in [ClusterHealthStatus.UNREACHABLE, ClusterHealthStatus.DEGRADED]:
                logger.info(f"Cluster {cluster_id} recovered to HEALTHY after {c.consecutive_successes} consecutive checks.")
            c.health_status = ClusterHealthStatus.HEALTHY

        return c.health_status

    def evaluate_quorum(self) -> QuorumState:
        """
        评估集群联邦 Quorum 法定人数状态
        见证节点与非只读集群均参与投票，可用集群数 > N / 2 时判定具备仲裁合法性
        """
        total = len(self._clusters)
        if total == 0:
            return QuorumState(total_clusters=0, online_clusters=0, quorum_size=1, has_quorum=False)

        # 在线活跃节点: 状态为 HEALTHY 或 DEGRADED (控制面仍能通信)
        online_clusters = [
            cid for cid, c in self._clusters.items()
            if c.health_status in [ClusterHealthStatus.HEALTHY, ClusterHealthStatus.DEGRADED]
        ]
        online_count = len(online_clusters)
        quorum_size = (total // 2) + 1
        has_quorum = online_count >= quorum_size

        details = {cid: c.health_status for cid, c in self._clusters.items()}
        return QuorumState(
            total_clusters=total,
            online_clusters=online_count,
            quorum_size=quorum_size,
            has_quorum=has_quorum,
            details=details,
        )

    def find_best_failover_target(
        self,
        source_cluster_id: str,
        required_replicas: int = 4,
        preferred_region: Optional[str] = None,
    ) -> Optional[ClusterInfo]:
        """
        在可用集群池中智能选取最优容灾接管集群:
        1. 必须排除源故障集群自身；
        2. 必须处于 HEALTHY 状态；
        3. 必须具备充足的容量配额 (has_capacity_for)；
        4. 角色优先为 SECONDARY > STANDBY_DR；
        5. 考虑同区域优先。
        """
        candidates = [
            c for c in self._clusters.values()
            if c.cluster_id != source_cluster_id
            and c.health_status == ClusterHealthStatus.HEALTHY
            and c.role != ClusterRole.WITNESS  # 仲裁见证节点不承载业务
        ]

        if not candidates:
            return None

        # 优先满足容量配额
        eligible = [c for c in candidates if c.capacity.has_capacity_for(required_replicas)]
        if not eligible:
            return None

        # 排序策略: 同区域优先 -> 角色优先级 -> 资源利用率最低优先
        def rank_score(c: ClusterInfo):
            region_match = 1 if (preferred_region and c.region == preferred_region) else 0
            role_prio = 2 if c.role == ClusterRole.SECONDARY else 1
            free_cpu = c.capacity.total_cpu_cores - c.capacity.used_cpu_cores
            return (region_match, role_prio, free_cpu)

        eligible.sort(key=rank_score, reverse=True)
        return eligible[0]
