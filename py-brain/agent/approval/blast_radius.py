"""
OpsPilot 爆炸半径智能评估引擎 (Blast Radius Assessment Engine)
Module 19 - 依据服务依赖拓扑度、流量占比、受影响副本及有状态性量化评估变更影响面
"""

import math
import re
from enum import Enum
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field


class BlastRadiusLevel(str, Enum):
    LEVEL_1_LOW = "Level-1 (Low)"          # 低影响: 单 Pod 边缘探测/微调，可自动放行
    LEVEL_2_MEDIUM = "Level-2 (Medium)"    # 中影响: 次级微服务，单资深 SRE 核准
    LEVEL_3_HIGH = "Level-3 (High)"        # 高影响: 核心微服务，强制双人复核 (Two-Person Rule)
    LEVEL_4_CRITICAL = "Level-4 (Critical)"# 极高影响: 骨干路由或数据库，总监终审与快照强绑


class BlastRadiusAssessment(BaseModel):
    """爆炸半径综合评估结果"""
    score: float = Field(ge=0.0, le=100.0, description="综合爆炸半径量化评分 (0-100)")
    level: BlastRadiusLevel = Field(description="分级评级")
    affected_service: str
    downstream_count: int = 0
    traffic_qps: float = 0.0
    peak_qps: float = 0.0
    traffic_ratio: float = 0.0
    affected_replicas: int = 1
    total_replicas: int = 1
    replicas_ratio: float = 1.0
    is_stateful: bool = False
    requires_two_person: bool = False
    requires_preflight_snapshot: bool = False
    summary: str = ""


# 服务拓扑与物理元数据基准注册表
SERVICE_TOPOLOGY_METADATA: Dict[str, Dict[str, Any]] = {
    "nginx-gateway": {
        "downstream_services": ["order-service", "payment-gateway", "user-service", "auth-service"],
        "normal_qps": 4600.0,
        "peak_qps": 5000.0,
        "total_replicas": 4,
        "is_stateful": False,
    },
    "order-service": {
        "downstream_services": ["mysql-master", "redis-cluster"],
        "normal_qps": 2400.0,
        "peak_qps": 3000.0,
        "total_replicas": 3,
        "is_stateful": False,
    },
    "payment-gateway": {
        "downstream_services": ["order-service", "redis-cluster"],
        "normal_qps": 3200.0,
        "peak_qps": 4000.0,
        "total_replicas": 3,
        "is_stateful": False,
    },
    "user-service": {
        "downstream_services": ["mysql-master"],
        "normal_qps": 1800.0,
        "peak_qps": 2500.0,
        "total_replicas": 2,
        "is_stateful": False,
    },
    "mysql-master": {
        "downstream_services": [],
        "normal_qps": 1800.0,
        "peak_qps": 2000.0,
        "total_replicas": 1,
        "is_stateful": True,  # 有状态数据库
    },
    "redis-cluster": {
        "downstream_services": [],
        "normal_qps": 4200.0,
        "peak_qps": 5000.0,
        "total_replicas": 3,
        "is_stateful": True,  # 有状态缓存
    },
}


class BlastRadiusCalculator:
    """爆炸半径数学评估器"""

    @classmethod
    def calculate(
        cls,
        service_name: str,
        proposed_command: str,
        custom_qps: Optional[float] = None,
        affected_replicas_count: int = 1,
    ) -> BlastRadiusAssessment:
        """
        计算爆炸半径量化评分:
        BlastScore = 35 * (Downstream / 4) + 25 * (QPS / PeakQPS) + 25 * (Affected / Total) + 15 * StatefulPenalty
        """
        svc = (service_name or "default-service").lower().strip()
        cmd = (proposed_command or "").strip().lower()

        # 查找或推断拓扑元数据
        meta = SERVICE_TOPOLOGY_METADATA.get(svc)
        if not meta:
            # 智能模糊匹配
            for key, val in SERVICE_TOPOLOGY_METADATA.items():
                if key in svc or svc in key:
                    meta = val
                    break

        if not meta:
            meta = {
                "downstream_services": ["upstream-app"],
                "normal_qps": 1200.0,
                "peak_qps": 2000.0,
                "total_replicas": max(1, affected_replicas_count),
                "is_stateful": any(k in svc for k in ["db", "mysql", "redis", "postgres", "storage"]),
            }

        downstream = len(meta.get("downstream_services", []))
        total_replicas = max(1, meta.get("total_replicas", 1))
        affected_replicas = max(1, min(affected_replicas_count, total_replicas))
        replicas_ratio = affected_replicas / total_replicas

        peak_qps = max(100.0, meta.get("peak_qps", 2000.0))
        traffic_qps = custom_qps if custom_qps is not None else meta.get("normal_qps", 1000.0)
        traffic_ratio = min(1.0, max(0.0, traffic_qps / peak_qps))

        is_stateful = meta.get("is_stateful", False)

        # 1. 四维权重加权算分
        score_topology = 35.0 * min(1.0, downstream / 4.0)
        score_traffic = 25.0 * traffic_ratio
        score_replicas = 25.0 * replicas_ratio
        score_stateful = 15.0 if is_stateful else 0.0

        raw_score = score_topology + score_traffic + score_replicas + score_stateful

        # 2. 变更动词危险增益 (如涉及全量停止、清空、数据库重构)
        if any(w in cmd for w in ["scale 0", "stop", "drop", "truncate", "flushall"]):
            raw_score += 15.0
        elif any(w in cmd for w in ["restart", "rollout undo", "reload"]):
            raw_score += 5.0

        score = round(min(100.0, max(5.0, raw_score)), 1)

        # 3. 分级映射与复核策略
        if score < 20.0:
            level = BlastRadiusLevel.LEVEL_1_LOW
            requires_two_person = False
            requires_preflight = False
            summary = f"受影响服务 '{svc}' 处于拓扑边缘 (得分: {score})，影响副本 {affected_replicas}/{total_replicas}，低风险自主/单人放行。"
        elif score < 50.0:
            level = BlastRadiusLevel.LEVEL_2_MEDIUM
            requires_two_person = False
            requires_preflight = False
            summary = f"受影响服务 '{svc}' 具备下游依赖 (得分: {score})，吞吐量占峰值 {traffic_ratio*100:.0f}%，需资深 SRE 单人签名核准。"
        elif score < 80.0:
            level = BlastRadiusLevel.LEVEL_3_HIGH
            requires_two_person = True  # 触发双人复核原则
            requires_preflight = True
            summary = f"受影响服务 '{svc}' 属于核心微服务链路 (得分: {score})，涉及 {downstream} 个下游，强制触发双人复核 (Two-Person Sign-Off)。"
        else:
            level = BlastRadiusLevel.LEVEL_4_CRITICAL
            requires_two_person = True  # 双人复核 + 总监终审
            requires_preflight = True   # 强制生成前置基线快照
            summary = f"受影响服务 '{svc}' 属于集群骨干/有状态存储 (得分: {score})，极高风险！必须双人签名与 Admin 终审，且绑定可逆回滚原语。"

        return BlastRadiusAssessment(
            score=score,
            level=level,
            affected_service=svc,
            downstream_count=downstream,
            traffic_qps=traffic_qps,
            peak_qps=peak_qps,
            traffic_ratio=round(traffic_ratio, 2),
            affected_replicas=affected_replicas,
            total_replicas=total_replicas,
            replicas_ratio=round(replicas_ratio, 2),
            is_stateful=is_stateful,
            requires_two_person=requires_two_person,
            requires_preflight_snapshot=requires_preflight,
            summary=summary,
        )
