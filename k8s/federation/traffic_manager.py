"""
跨集群流量调度、连接排干与 GSLB/DNS 容灾管理 (k8s/federation/traffic_manager.py)
实现多集群权重分配、平滑优雅排水、金丝雀回切、DNS 适配器与失败原子回滚
"""

import time
import copy
import logging
from typing import Dict, List, Optional, Tuple
from k8s.federation.models import TrafficWeight

logger = logging.getLogger("federation.traffic")


class DNSUpdateError(Exception):
    """GSLB / DNS 路由解析记录更新失败异常"""
    pass


class MinReplicasBlackoutError(Exception):
    """跨集群最小存活副本守恒异常 (防全集群归零误杀)"""
    pass


class CrossClusterTrafficManager:
    """
    跨 Kubernetes 集群 Ingress / GSLB / Anycast 流量编排管理器
    """

    def __init__(self, global_min_replicas: int = 2):
        self.global_min_replicas = global_min_replicas
        # service_key -> Dict[cluster_id, TrafficWeight]
        self._traffic_tables: Dict[str, Dict[str, TrafficWeight]] = {}
        # service_key -> 历史快照堆栈 (用于失败时原子回滚)
        self._snapshots: Dict[str, List[Dict[str, int]]] = {}
        # 模拟外部 GSLB/DNS 解析记录表: service_name -> Dict[cluster_id, int]
        self._gslb_records: Dict[str, Dict[str, int]] = {}
        # 故障注入标记 (用于单测模拟 DNS 更新超时)
        self.mock_dns_failure: bool = False

    def _get_key(self, namespace: str, service_name: str) -> str:
        return f"{namespace}/{service_name}"

    def init_service_weights(
        self,
        namespace: str,
        service_name: str,
        cluster_weights: Dict[str, int],
    ) -> None:
        """初始化服务的多集群流量权重配置"""
        key = self._get_key(namespace, service_name)
        self._traffic_tables[key] = {
            cid: TrafficWeight(cluster_id=cid, weight=weight, is_drained=(weight == 0))
            for cid, weight in cluster_weights.items()
        }
        self._gslb_records[service_name] = dict(cluster_weights)

    def get_service_weights(self, namespace: str, service_name: str) -> Dict[str, int]:
        """获取当前集群流量权重字典"""
        key = self._get_key(namespace, service_name)
        table = self._traffic_tables.get(key, {})
        return {cid: tw.weight for cid, tw in table.items()}

    def snapshot_weights(self, namespace: str, service_name: str) -> None:
        """记录当前流量权重快照以支持原子回滚 (TC-ERR-01)"""
        key = self._get_key(namespace, service_name)
        current = self.get_service_weights(namespace, service_name)
        if key not in self._snapshots:
            self._snapshots[key] = []
        self._snapshots[key].append(copy.deepcopy(current))

    def rollback_weights(self, namespace: str, service_name: str) -> Dict[str, int]:
        """原子回滚流量权重至上一快照"""
        key = self._get_key(namespace, service_name)
        history = self._snapshots.get(key, [])
        if not history:
            return self.get_service_weights(namespace, service_name)

        previous = history.pop()
        table = self._traffic_tables.get(key, {})
        for cid, weight in previous.items():
            if cid in table:
                table[cid].weight = weight
                table[cid].is_drained = (weight == 0)

        self._gslb_records[service_name] = dict(previous)
        logger.warning(f"Rolled back traffic weights for {key} to snapshot: {previous}")
        return previous

    def drain_cluster_traffic(
        self,
        namespace: str,
        service_name: str,
        source_cluster_id: str,
        target_cluster_id: str,
        draining_seconds: int = 15,
    ) -> Dict[str, int]:
        """
        平滑摘除源故障集群流量 (TC-FUNC-02)
        1. 将 source_cluster 权重置为 0，并将摘除的全部权重注入 target_cluster；
        2. 启动连接排干优雅期 (Connection Draining)，标记 is_drained = True；
        3. 同步下发更新 GSLB 路由记录。
        """
        key = self._get_key(namespace, service_name)
        table = self._traffic_tables.get(key)
        if not table or source_cluster_id not in table:
            raise ValueError(f"Service {key} or cluster {source_cluster_id} not initialized")

        # 保存变更前快照
        self.snapshot_weights(namespace, service_name)

        source_tw = table[source_cluster_id]
        transferred_weight = source_tw.weight
        source_tw.weight = 0
        source_tw.is_drained = True
        source_tw.connection_draining_seconds = draining_seconds

        if target_cluster_id in table:
            table[target_cluster_id].weight += transferred_weight
            table[target_cluster_id].is_drained = False

        new_weights = {cid: tw.weight for cid, tw in table.items()}

        # 模拟同步更新外部 DNS / GSLB
        self._apply_dns_update(service_name, new_weights)

        logger.info(
            f"Drained traffic from {source_cluster_id} to {target_cluster_id} for {key}. New weights: {new_weights}"
        )
        return new_weights

    def shift_traffic(
        self,
        namespace: str,
        service_name: str,
        target_weights: Dict[str, int],
    ) -> Dict[str, int]:
        """
        动态调整集群间流量权重 (Shift Cluster Traffic)
        """
        key = self._get_key(namespace, service_name)
        table = self._traffic_tables.get(key)
        if not table:
            raise ValueError(f"Service {key} not found")

        self.snapshot_weights(namespace, service_name)

        for cid, weight in target_weights.items():
            if cid in table:
                table[cid].weight = max(0, min(100, weight))
                table[cid].is_drained = (weight == 0)

        new_weights = {cid: tw.weight for cid, tw in table.items()}
        self._apply_dns_update(service_name, new_weights)
        return new_weights

    def step_canary_failback(
        self,
        namespace: str,
        service_name: str,
        recovered_cluster_id: str,
        target_donor_cluster_id: str,
        canary_step_percent: int,
        verifier_passed: bool = True,
    ) -> Tuple[Dict[str, int], bool]:
        """
        主集群恢复后的金丝雀逐步回切 (TC-FUNC-04)
        参数:
        - canary_step_percent: 本轮尝试注入给恢复集群的比例 (如 5, 25, 50, 100)
        - verifier_passed: 引入金丝雀流量后的健康复测结果 (错误率/延迟指标)
        
        返回值: (当前生效权重, 是否金丝雀推进成功)
        若 verifier_passed == False，立即中断回切并将金丝雀流量降回 0%！
        """
        key = self._get_key(namespace, service_name)
        table = self._traffic_tables.get(key)
        if not table or recovered_cluster_id not in table:
            raise ValueError(f"Cluster {recovered_cluster_id} not found in {key}")

        if not verifier_passed:
            # 金丝雀探针失败，紧急回滚金丝雀分流 (降回 0)
            logger.warning(
                f"Canary verification failed for {recovered_cluster_id}! Resetting recovered cluster weight to 0%."
            )
            table[recovered_cluster_id].weight = 0
            table[recovered_cluster_id].is_drained = True
            table[target_donor_cluster_id].weight = 100
            current_weights = {cid: tw.weight for cid, tw in table.items()}
            self._apply_dns_update(service_name, current_weights)
            return current_weights, False

        # 验证通过，平稳调整金丝雀权重
        recovered_weight = min(100, max(0, canary_step_percent))
        donor_weight = max(0, 100 - recovered_weight)

        table[recovered_cluster_id].weight = recovered_weight
        table[recovered_cluster_id].is_drained = (recovered_weight == 0)
        if target_donor_cluster_id in table:
            table[target_donor_cluster_id].weight = donor_weight
            table[target_donor_cluster_id].is_drained = (donor_weight == 0)

        current_weights = {cid: tw.weight for cid, tw in table.items()}
        self._apply_dns_update(service_name, current_weights)
        logger.info(f"Canary failback step {canary_step_percent}% applied successfully for {key}: {current_weights}")
        return current_weights, True

    def validate_global_min_replicas(
        self,
        cluster_replicas: Dict[str, int],
    ) -> None:
        """
        校验跨集群全局最小副本守恒 (TC-EDGE-03)
        严禁因切流或误操作导致全集群总副本数为 0
        """
        total = sum(cluster_replicas.values())
        if total < self.global_min_replicas:
            raise MinReplicasBlackoutError(
                f"Global replicas ({total}) would drop below minimum required threshold ({self.global_min_replicas})! Action denied."
            )

    def _apply_dns_update(self, service_name: str, new_weights: Dict[str, int]) -> None:
        """调用外部 GSLB/DNS 接口应用解析权重"""
        if self.mock_dns_failure:
            raise DNSUpdateError("GSLB provider timed out or returned HTTP 503 Service Unavailable")
        self._gslb_records[service_name] = dict(new_weights)
