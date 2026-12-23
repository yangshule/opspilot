"""
微服务精细化生命周期状态与拓扑治理模型 (Module 21)
定义容器状态机、资源水位、依赖有向无环图 (DAG) 与影响范围模型
"""
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from enum import Enum

class ContainerLifecycleState(str, Enum):
    RUNNING = "RUNNING"
    CRASH_LOOP_BACKOFF = "CRASH_LOOP_BACKOFF"
    OOM_KILLED = "OOM_KILLED"
    IMAGE_PULL_BACKOFF = "IMAGE_PULL_BACKOFF"
    DEGRADED = "DEGRADED"
    STOPPED = "STOPPED"

class CallType(str, Enum):
    SYNC_HTTP = "SYNC_HTTP"
    GRPC = "GRPC"
    ASYNC_MQ = "ASYNC_MQ"
    DB_QUERY = "DB_QUERY"
    CACHE_ACCESS = "CACHE_ACCESS"

@dataclass
class MicroserviceInfo:
    """微服务容器粒度生命周期与资源画像"""
    name: str
    tier: str  # CORE_P0, STANDARD_P1, SUPPORT_P2
    status: ContainerLifecycleState
    desired_replicas: int = 1
    ready_replicas: int = 1
    restart_count: int = 0
    uptime_seconds: int = 3600
    cpu_usage_pct: float = 15.0
    memory_usage_mb: float = 256.0
    memory_limit_mb: float = 1024.0
    node_name: str = "node-worker-01"
    last_event: str = "Container started successfully"
    is_live: bool = False
    runtime_mode: str = "virtual"  # "docker", "live_process", "virtual"
    endpoint: str = ""
    pid: Optional[int] = None
    health_probe: Dict[str, Any] = field(default_factory=lambda: {
        "liveness": True,
        "readiness": True,
        "latency_ms": 15
    })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "tier": self.tier,
            "status": self.status.value,
            "desired_replicas": self.desired_replicas,
            "ready_replicas": self.ready_replicas,
            "replicas_str": f"{self.ready_replicas}/{self.desired_replicas}",
            "restart_count": self.restart_count,
            "uptime_seconds": self.uptime_seconds,
            "cpu_usage_pct": round(self.cpu_usage_pct, 1),
            "memory_usage_mb": round(self.memory_usage_mb, 1),
            "memory_limit_mb": round(self.memory_limit_mb, 1),
            "memory_pct": round((self.memory_usage_mb / max(1.0, self.memory_limit_mb)) * 100, 1),
            "node_name": self.node_name,
            "last_event": self.last_event,
            "is_live": self.is_live,
            "runtime_mode": self.runtime_mode,
            "endpoint": self.endpoint,
            "pid": self.pid,
            "latency_ms": round(float(self.health_probe.get("latency_ms", 15.0)), 1),
            "health_probe": self.health_probe,
        }

@dataclass
class TopologyEdge:
    """微服务调用链 DAG 边关系"""
    source: str
    target: str
    call_type: CallType
    criticality: str  # HIGH, MEDIUM, LOW
    qps: float = 120.0
    error_rate: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "call_type": self.call_type.value,
            "criticality": self.criticality,
            "qps": round(self.qps, 1),
            "error_rate": round(self.error_rate, 4),
        }

@dataclass
class TopologyGraph:
    """全景拓扑图数据结构"""
    nodes: List[MicroserviceInfo]
    edges: List[TopologyEdge]
    blast_radius_summary: Dict[str, Any] = field(default_factory=dict)
    runtime_status: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "blast_radius_summary": self.blast_radius_summary,
            "runtime_status": self.runtime_status,
        }
