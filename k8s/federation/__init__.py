"""
Kubernetes 多集群联邦协同与跨域容灾包 (k8s.federation)
"""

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

__all__ = [
    "ClusterRegion",
    "ClusterRole",
    "ClusterHealthStatus",
    "FederatedRemediationAction",
    "FederatedTaskPhase",
    "ClusterCapacity",
    "ClusterInfo",
    "TrafficWeight",
    "FencingToken",
    "QuorumState",
    "FederatedRemediationTask",
    "ClusterRegistry",
    "FederatedDistributedLock",
    "FencingTokenViolation",
    "SplitBrainProtectionError",
    "LockAcquisitionError",
    "CrossClusterTrafficManager",
    "DNSUpdateError",
    "MinReplicasBlackoutError",
    "FederatedRemediationCoordinator",
    "CapacityExceededError",
    "MultiTenantBoundaryViolation",
]
