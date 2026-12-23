"""
AIOps Kubernetes Operator 多副本主备选举 (Leader Election) 引擎 (TC-ERR-01)
基于 coordination.k8s.io/v1 Lease 机制，实现无脑裂 (Split-Brain) 故障自动切换
"""

import time
from typing import Optional
from k8s.operator.models import LeaderLease


class LeaderElector:
    """Kubernetes Operator 多副本 Lease 选主控制器"""

    def __init__(self, lease: Optional[LeaderLease] = None):
        self.lease = lease or LeaderLease()
        self._crashed_candidates: set = set()

    def is_leader(self, candidate_id: str) -> bool:
        """检查指定 Candidate 是否为主"""
        if candidate_id in self._crashed_candidates:
            return False
        now = time.time()
        if self.lease.holder_identity == candidate_id:
            # 租约在有效期内
            if now - self.lease.renew_time <= self.lease.lease_duration_seconds:
                return True
        return False

    def try_acquire_or_renew(self, candidate_id: str) -> bool:
        """
        尝试抢锁或续约 Lease (TC-ERR-01)
        """
        if candidate_id in self._crashed_candidates:
            return False

        now = time.time()
        # 1. 租约无人持有，直接获取
        if not self.lease.holder_identity:
            self.lease.holder_identity = candidate_id
            self.lease.acquire_time = now
            self.lease.renew_time = now
            return True

        # 2. 当前正是 Leader，直接续约 (Renew)
        if self.lease.holder_identity == candidate_id:
            self.lease.renew_time = now
            return True

        # 3. 租约由他人持有，检查是否已过期 (Lease Expired)
        if now - self.lease.renew_time > self.lease.lease_duration_seconds:
            # 租约已超时，Standby 接管成为新 Leader
            self.lease.holder_identity = candidate_id
            self.lease.acquire_time = now
            self.lease.renew_time = now
            return True

        # 租约仍被占用且未超时
        return False

    def crash_pod(self, candidate_id: str):
        """模拟 Leader Pod 被强杀 (kill -9) 停止续约"""
        self._crashed_candidates.add(candidate_id)
        # 不主动清除 holder_identity，让 Standby 靠租约自然超时接管

    def recover_pod(self, candidate_id: str):
        self._crashed_candidates.discard(candidate_id)

    def step_down(self, candidate_id: str):
        """优雅主动释放租约"""
        if self.lease.holder_identity == candidate_id:
            self.lease.holder_identity = None
            self.lease.renew_time = 0.0
