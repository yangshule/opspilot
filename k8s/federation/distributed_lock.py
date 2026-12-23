"""
跨集群分布式自愈租约锁与脑裂防御协调器 (k8s/federation/distributed_lock.py)
实现多集群环境下的租约互斥锁、单调递增 Fencing Token 与法定人数 Quorum 脑裂防御
"""

import time
import logging
from typing import Dict, Optional, Tuple
from k8s.federation.models import FencingToken, QuorumState
from k8s.federation.cluster_registry import ClusterRegistry

logger = logging.getLogger("federation.lock")


class FencingTokenViolation(Exception):
    """Fencing Token 版本过期或不匹配异常 (防御陈旧节点写入)"""
    pass


class SplitBrainProtectionError(Exception):
    """网络分区脑裂阻断异常 (法定人数不足)"""
    pass


class LockAcquisitionError(Exception):
    """锁已被其他集群持有异常"""
    pass


class FederatedDistributedLock:
    """
    基于租约与 Quorum 仲裁的跨集群分布式自愈互斥锁
    """

    def __init__(self, registry: ClusterRegistry, default_ttl_seconds: float = 30.0):
        self.registry = registry
        self.default_ttl_seconds = default_ttl_seconds
        # 记录锁信息: service_key -> (FencingToken, holder_cluster_id, expires_at)
        self._active_leases: Dict[str, Tuple[FencingToken, str, float]] = {}
        # 全局单调递增 epoch 计数器
        self._epoch_counter: int = 100

    def _get_key(self, namespace: str, service_name: str) -> str:
        return f"{namespace}/{service_name}"

    def acquire_lock(
        self,
        namespace: str,
        service_name: str,
        cluster_id: str,
        ttl_seconds: Optional[float] = None,
        current_time: Optional[float] = None,
    ) -> FencingToken:
        """
        申请跨集群自愈互斥锁
        1. 必须校验法定人数 Quorum，脑裂孤岛禁止加锁
        2. 若锁未被持有或已超时过期，允许获取并下发递增 Fencing Token
        3. 若锁被其他集群持有且未过期，抛出 LockAcquisitionError
        """
        now = current_time if current_time is not None else time.time()
        ttl = ttl_seconds or self.default_ttl_seconds

        # 1. 脑裂防御验证 (TC-BIZ-02)
        quorum_state: QuorumState = self.registry.evaluate_quorum()
        if not quorum_state.has_quorum:
            logger.error(
                f"Split-brain protection triggered! Quorum not achieved: "
                f"{quorum_state.online_clusters}/{quorum_state.total_clusters} clusters online (need {quorum_state.quorum_size})"
            )
            raise SplitBrainProtectionError(
                f"Quorum not achieved ({quorum_state.online_clusters}/{quorum_state.total_clusters}). Action aborted to prevent split-brain."
            )

        key = self._get_key(namespace, service_name)
        existing = self._active_leases.get(key)

        if existing:
            token, holder, expires_at = existing
            # 检查现有锁是否有效且非本集群持有
            if now < expires_at and holder != cluster_id:
                raise LockAcquisitionError(
                    f"Lock for {key} is currently held by cluster '{holder}' until {expires_at:.1f} (remaining: {expires_at - now:.1f}s)"
                )

        # 分配并递增 Fencing Token Epoch
        self._epoch_counter += 1
        expires_at = now + ttl
        token = FencingToken(
            epoch=self._epoch_counter,
            cluster_id=cluster_id,
            service_name=service_name,
            granted_at=now,
            expires_at=expires_at,
        )

        self._active_leases[key] = (token, cluster_id, expires_at)
        logger.info(
            f"Cluster '{cluster_id}' acquired lock for '{key}' with Fencing Token Epoch={token.epoch}, expires in {ttl}s"
        )
        return token

    def renew_lease(
        self,
        token: FencingToken,
        namespace: str,
        service_name: str,
        cluster_id: str,
        additional_seconds: Optional[float] = None,
        current_time: Optional[float] = None,
    ) -> bool:
        """
        续租锁生命周期 (Heartbeat Lease Renewal)
        """
        now = current_time if current_time is not None else time.time()
        key = self._get_key(namespace, service_name)
        existing = self._active_leases.get(key)

        if not existing:
            return False

        current_token, holder, _ = existing
        if holder != cluster_id or current_token.epoch != token.epoch:
            return False

        ext = additional_seconds or self.default_ttl_seconds
        new_expires_at = now + ext
        token.expires_at = new_expires_at
        self._active_leases[key] = (token, holder, new_expires_at)
        return True

    def validate_fencing_token(
        self,
        token: FencingToken,
        namespace: str,
        service_name: str,
        current_time: Optional[float] = None,
    ) -> bool:
        """
        校验提交自愈变更时的 Fencing Token 合法性
        若传入的 epoch 小于已记录的当前活跃 epoch，判定为陈旧节点非法重入，坚决阻断
        """
        now = current_time if current_time is not None else time.time()
        key = self._get_key(namespace, service_name)
        existing = self._active_leases.get(key)

        if not existing:
            # 锁已丢失或已全量释放，只要 token 自身在有效期内且 epoch 足够新
            if token.is_valid(now) and token.epoch >= self._epoch_counter:
                return True
            raise FencingTokenViolation(f"No active lease found for {key} or token expired")

        current_token, holder, expires_at = existing

        # 检查是否过期
        if now >= expires_at:
            raise FencingTokenViolation(f"Lease for {key} has expired at {expires_at}")

        # 检查单调递增性 (TC-BIZ-01)
        if token.epoch < current_token.epoch:
            logger.error(
                f"Fencing token violation! Stale token epoch {token.epoch} < current active epoch {current_token.epoch}"
            )
            raise FencingTokenViolation(
                f"Stale fencing token: epoch {token.epoch} is superseded by epoch {current_token.epoch}"
            )

        if token.cluster_id != holder:
            raise FencingTokenViolation(
                f"Cluster mismatch: token belongs to '{token.cluster_id}', but lock is held by '{holder}'"
            )

        return True

    def release_lock(
        self,
        token: FencingToken,
        namespace: str,
        service_name: str,
    ) -> bool:
        """主动释放租约锁"""
        key = self._get_key(namespace, service_name)
        existing = self._active_leases.get(key)
        if not existing:
            return True

        current_token, holder, _ = existing
        if current_token.epoch == token.epoch and holder == token.cluster_id:
            del self._active_leases[key]
            logger.info(f"Released lock for '{key}' by cluster '{holder}' (Epoch={token.epoch})")
            return True
        return False
