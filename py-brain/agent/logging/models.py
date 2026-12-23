"""
统一日志系统与 Drain 日志挖掘数据模型 (Module 20)
定义日志条目、Drain 模板元数据与异常检测模型
"""
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
import time
import uuid

@dataclass
class LogEntry:
    """标准统一日志条目"""
    id: str = field(default_factory=lambda: f"log_{uuid.uuid4().hex[:12]}")
    timestamp: str = ""
    service: str = "default"
    level: str = "INFO"  # INFO, WARN, ERROR, CRITICAL
    message: str = ""
    source: str = "stdout"  # stdout, stderr, syslog, ast_audit
    template_id: Optional[str] = None
    parameters: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "service": self.service,
            "level": self.level,
            "message": self.message,
            "source": self.source,
            "template_id": self.template_id,
            "parameters": self.parameters,
            "metadata": self.metadata,
        }

@dataclass
class LogTemplate:
    """Drain 算法挖掘出的结构化日志模式模板"""
    template_id: str
    pattern: str
    sample_message: str
    count: int = 1
    services: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    anomaly_score: float = 0.0  # 0.0 ~ 1.0, 稀有度与突发度
    is_anomaly: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "pattern": self.pattern,
            "sample_message": self.sample_message,
            "count": self.count,
            "services": self.services,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "anomaly_score": round(self.anomaly_score, 3),
            "is_anomaly": self.is_anomaly,
        }

@dataclass
class LogQueryResult:
    """日志查询与聚合结果"""
    total: int
    logs: List[LogEntry]
    templates: List[LogTemplate]
    clustering_ratio: float  # 压缩率 = 1 - (len(templates) / total)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total": self.total,
            "logs": [l.to_dict() for l in self.logs],
            "templates": [t.to_dict() for t in self.templates],
            "clustering_ratio": round(self.clustering_ratio, 4),
        }
