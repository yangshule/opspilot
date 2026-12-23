"""
Kubernetes 多集群联邦协同与跨域容灾数据模型 (k8s/federation/models.py)
定义多集群拓扑、心跳健康、流量调度、分布式锁、Fencing Token 与容灾自愈任务模型
"""

import time
import uuid
from enum import Enum
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


# ============================================================================
# 1. 基础集群拓扑与状态枚举
# ============================================================================

class ClusterRegion(str, Enum):
    """集群所在地理区域 / 可用区"""
    EAST_US = "us-east-1"
    WEST_US = "us-west-2"
    EU_CENTRAL = "eu-central-1"
    AP_EAST = "ap-east-1"
    LOCAL_DC = "dc-onprem"


class ClusterRole(str, Enum):
    """集群在联邦拓扑中的预置角色"""
    PRIMARY = "Primary"           # 主生产集群 (Active)
    SECONDARY = "Secondary"       # 同城/近邻备用集群 (Active-Active)
    STANDBY_DR = "StandbyDR"     # 异地冷/温备容灾集群 (Disaster Recovery)
    WITNESS = "Witness"           # 仲裁见证节点 (不承载生产业务，用于 Quorum 仲裁)


class ClusterHealthStatus(str, Enum):
    """集群健康状态"""
    HEALTHY = "Healthy"           # 全量健康 (API Server, Nodes, Workloads 均正常)
    DEGRADED = "Degraded"         # 局部降级 (部分 Pod 异常，但控制面存活)
    PARTITIONED = "Partitioned"   # 网络分区 (与联邦中枢失联，无法同步状态)
    DRAINING = "Draining"         # 流量摘除中 (主动维护或自愈切流中)
    UNREACHABLE = "Unreachable"   # API Server 彻底不可达 / 宿主断电
    OFFLINE = "Offline"           # 已离线归档


class FederatedRemediationAction(str, Enum):
    """联邦协同自愈动作类型"""
    DRAIN_CLUSTER_TRAFFIC = "DrainClusterTraffic"       # 摘除故障集群流量 (权重设为 0)
    SHIFT_CLUSTER_TRAFFIC = "ShiftClusterTraffic"       # 动态调整集群间流量权重
    CROSS_CLUSTER_SCALE = "CrossClusterScale"           # 跨集群联动扩容 (在目标集群扩充副本)
    FAILOVER_FAILBACK = "FailoverFailback"             # 故障消除后的金丝雀逐步回切
    DNS_FAILOVER = "DNSFailover"                       # GSLB / Anycast DNS 跨域切换


class FederatedTaskPhase(str, Enum):
    """联邦自愈任务生命周期阶段"""
    PENDING = "Pending"
    PREFLIGHT_CHECKING = "PreflightChecking"           # 备用集群容量与配额预检
    LOCK_ACQUIRED = "LockAcquired"                     # 已获取分布式自愈租约锁
    SCALING_TARGET = "ScalingTarget"                   # 正在扩容目标集群副本
    AWAITING_APPROVAL = "AwaitingApproval"             # 等待 SRE 高危跨域切流核准
    DRAINING_SOURCE = "DrainingSource"                 # 正在排干源集群连接
    SHIFTING_TRAFFIC = "ShiftingTraffic"               # 正在下发流量倒换
    VERIFYING = "Verifying"                            # 黄金指标交叉复测
    CANARY_FAILBACK = "CanaryFailback"                 # 金丝雀逐步回切
    SUCCEEDED = "Succeeded"                            # 联邦自愈圆满完成
    FAILED = "Failed"                                  # 失败
    ROLLBACK_SUCCESS = "RollbackSuccess"               # 切流失败已原子回滚
    ESCALATED = "Escalated"                            # 熔断转人工


# ============================================================================
# 2. 核心数据结构与模型
# ============================================================================

class ClusterCapacity(BaseModel):
    """集群资源水位与容量配额"""
    total_cpu_cores: float = 64.0
    used_cpu_cores: float = 16.0
    total_memory_gi: float = 256.0
    used_memory_gi: float = 64.0
    max_replicas: int = 100
    current_replicas: int = 20

    @property
    def cpu_utilization(self) -> float:
        return self.used_cpu_cores / max(self.total_cpu_cores, 0.001)

    @property
    def memory_utilization(self) -> float:
        return self.used_memory_gi / max(self.total_memory_gi, 0.001)

    def has_capacity_for(self, additional_replicas: int, cpu_per_pod: float = 0.5, mem_per_pod: float = 1.0) -> bool:
        """检查是否有充足配额容纳新增 Pod 副本"""
        if self.current_replicas + additional_replicas > self.max_replicas:
            return False
        if self.used_cpu_cores + (additional_replicas * cpu_per_pod) > self.total_cpu_cores:
            return False
        if self.used_memory_gi + (additional_replicas * mem_per_pod) > self.total_memory_gi:
            return False
        return True


class ClusterInfo(BaseModel):
    """单个 Kubernetes 集群的拓扑与元数据"""
    cluster_id: str
    name: str
    region: ClusterRegion = ClusterRegion.EAST_US
    role: ClusterRole = ClusterRole.PRIMARY
    api_endpoint: str = "https://127.0.0.1:6443"
    api_token_sanitized: str = "kubeconfig-token-sanitized"
    health_status: ClusterHealthStatus = ClusterHealthStatus.HEALTHY
    capacity: ClusterCapacity = Field(default_factory=ClusterCapacity)
    last_heartbeat_timestamp: float = Field(default_factory=time.time)
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    latency_ms: float = 5.0
    error_rate: float = 0.0
    active_pods: int = 10
    labels: Dict[str, str] = Field(default_factory=dict)
    annotations: Dict[str, str] = Field(default_factory=dict)


class TrafficWeight(BaseModel):
    """集群流量调度权重模型"""
    cluster_id: str
    weight: int = 100                     # 0 ~ 100 权重
    active_connections: int = 0
    is_drained: bool = False
    connection_draining_seconds: int = 30 # 平滑排水优雅期


class FencingToken(BaseModel):
    """防脑裂单调递增 Fencing Token 租约令牌"""
    token_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    epoch: int = 1                        # 单调递增版本号
    cluster_id: str
    service_name: str
    granted_at: float = Field(default_factory=time.time)
    expires_at: float = 0.0

    def is_valid(self, current_time: Optional[float] = None) -> bool:
        now = current_time if current_time is not None else time.time()
        return now < self.expires_at


class QuorumState(BaseModel):
    """分布式法定人数仲裁状态 (Quorum)"""
    total_clusters: int
    online_clusters: int
    quorum_size: int                      # (total // 2) + 1
    has_quorum: bool
    details: Dict[str, ClusterHealthStatus] = Field(default_factory=dict)


class FederatedRemediationTask(BaseModel):
    """跨集群联邦自愈任务规范"""
    task_id: str = Field(default_factory=lambda: f"fed-task-{uuid.uuid4().hex[:8]}")
    service_name: str
    namespace: str = "default"
    source_cluster: str
    target_cluster: Optional[str] = None
    fallback_cluster: Optional[str] = None
    action: FederatedRemediationAction
    phase: FederatedTaskPhase = FederatedTaskPhase.PENDING
    fencing_token: Optional[FencingToken] = None
    initial_weights: Dict[str, int] = Field(default_factory=dict)
    target_weights: Dict[str, int] = Field(default_factory=dict)
    replicas_to_scale: int = 0
    require_sre_approval: bool = False
    approval_status: Optional[str] = None
    w3c_traceparent: Optional[str] = None
    error_message: Optional[str] = None
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
    events: List[str] = Field(default_factory=list)

    def log_event(self, message: str):
        self.events.append(f"[{time.strftime('%H:%M:%S')}] {message}")
        self.updated_at = time.time()
