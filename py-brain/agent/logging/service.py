"""
统一日志系统与全景审计存储服务 (Unified Logging Service)
提供流式日志接入、Drain 在线聚类挖掘、多维过滤检索与突发异常模式检测
"""
import time
import re
from typing import List, Optional, Dict, Any
from datetime import datetime

from agent.logging.models import LogEntry, LogTemplate, LogQueryResult
from agent.logging.drain import DrainParser

class UnifiedLogService:
    """生产级统一日志系统与审计分析中枢"""

    _instance: Optional['UnifiedLogService'] = None

    def __init__(self, max_buffer_size: int = 5000):
        self.max_buffer_size = max_buffer_size
        self.logs: List[LogEntry] = []
        self.parser = DrainParser(depth=3, similarity_threshold=0.5)
        self._seed_default_logs()

    @classmethod
    def get_instance(cls) -> 'UnifiedLogService':
        if cls._instance is None:
            cls._instance = UnifiedLogService()
        return cls._instance

    def _seed_default_logs(self):
        """预置典型微服务运维日志样本，覆盖正常、突发毛刺与高危报错场景"""
        sample_records = [
            ("payment-gateway", "INFO", "HTTP 200 GET /api/v1/health from 10.244.1.12 latency 2ms", "stdout"),
            ("payment-gateway", "INFO", "HTTP 200 POST /api/v1/charge order_id=ord_9182 status=SUCCESS", "stdout"),
            ("payment-gateway", "ERROR", "Upstream connection refused to trade-svc on 10.200.4.15:8080 timeout after 3000ms", "stderr"),
            ("payment-gateway", "ERROR", "Upstream connection refused to trade-svc on 10.200.4.18:8080 timeout after 3000ms", "stderr"),
            ("order-service", "WARN", "Slow database query detected: SELECT * FROM t_order WHERE status=PENDING duration=1250ms", "stdout"),
            ("order-service", "ERROR", "Failed to acquire distributed lock for resource order_lock_7819 after 5 retries", "stderr"),
            ("auth-service", "INFO", "User login success for admin from IP 192.168.1.100 role=ROLE_ADMIN", "stdout"),
            ("auth-service", "WARN", "Invalid JWT signature received from 10.244.2.99 token expired", "stdout"),
            ("nginx-gateway", "ERROR", "Configuration test failed: unexpected '}' in /etc/nginx/nginx.conf:45", "stderr"),
            ("mysql-primary", "WARN", "Aborted connection 4192 to db: 'opspilot' user: 'root' host: '10.200.0.12' (Got an error reading communication packets)", "stdout"),
            ("inventory-service", "INFO", "Inventory deduction completed for sku_1089 qty=2 warehouse_id=WH_EAST", "stdout"),
            ("system-sandbox", "CRITICAL", "Go AST Security Gate blocked destructive command: rm -rf / from operator junior_sre", "ast_audit"),
        ]

        now = time.time()
        for idx, (svc, lvl, msg, src) in enumerate(sample_records):
            t_str = datetime.fromtimestamp(now - (len(sample_records) - idx) * 15).strftime("%Y-%m-%d %H:%M:%S")
            self.ingest_log(
                service=svc,
                level=lvl,
                message=msg,
                source=src,
                timestamp=t_str
            )

    def ingest_log(
        self,
        service: str,
        level: str,
        message: str,
        source: str = "stdout",
        timestamp: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None
    ) -> LogEntry:
        """
        接入单条日志，并驱动 Drain 进行在线增量模式聚类
        """
        t_str = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        tid, params = self.parser.parse_message(message, service=service, timestamp=t_str)

        entry = LogEntry(
            timestamp=t_str,
            service=service,
            level=level.upper(),
            message=message,
            source=source,
            template_id=tid,
            parameters=params,
            metadata=metadata or {}
        )

        self.logs.append(entry)
        if len(self.logs) > self.max_buffer_size:
            self.logs = self.logs[-self.max_buffer_size:]

        # 动态更新模板的异常分数
        self._update_template_anomaly_scores()
        return entry

    def _update_template_anomaly_scores(self):
        """根据模板稀有度、报错比例评估模板异常等级"""
        total_logs = max(1, len(self.logs))
        for tpl in self.parser.template_registry.values():
            freq = tpl.count / total_logs
            # 稀有度
            rarity = max(0.0, 1.0 - (tpl.count / 10.0))
            is_err = "ERROR" in tpl.pattern or "CRITICAL" in tpl.pattern or "refused" in tpl.pattern or "blocked" in tpl.pattern
            score = 0.6 * (1.0 if is_err else 0.1) + 0.4 * rarity
            tpl.anomaly_score = min(1.0, score)
            tpl.is_anomaly = tpl.anomaly_score >= 0.6

    @staticmethod
    def _normalize_log_ts(ts: str, is_end: bool = False) -> str:
        s = re.sub(r"(Z|[+-]\d{2}:?\d{2})$", "", (ts or "").strip()).replace("T", " ")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
            return f"{s} {'23:59:59' if is_end else '00:00:00'}"
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}\s+\d{2}", s):
            return f"{s}:{'59:59' if is_end else '00:00'}"
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}", s):
            return f"{s}:{'59' if is_end else '00'}"
        return s

    def query_logs(
        self,
        service: Optional[str] = None,
        level: Optional[str] = None,
        keyword: Optional[str] = None,
        template_id: Optional[str] = None,
        limit: int = 100,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> LogQueryResult:
        """
        多字段高效过滤与 Drain 模式聚类检索 (支持精确到小时的时间范围与多等级组合过滤)
        """
        filtered = self.logs

        if service:
            svc_lower = service.lower()
            filtered = [l for l in filtered if svc_lower in l.service.lower()]

        if level:
            allowed_levels = {x.strip().upper() for x in level.split(",") if x.strip()}
            if allowed_levels:
                filtered = [l for l in filtered if l.level in allowed_levels]

        if template_id:
            filtered = [l for l in filtered if l.template_id == template_id]

        if keyword:
            kw_lower = keyword.lower()
            filtered = [l for l in filtered if kw_lower in l.message.lower() or kw_lower in l.service.lower()]

        if start_time:
            norm_start = self._normalize_log_ts(start_time, is_end=False)
            filtered = [l for l in filtered if self._normalize_log_ts(l.timestamp) >= norm_start]

        if end_time:
            norm_end = self._normalize_log_ts(end_time, is_end=True)
            filtered = [l for l in filtered if self._normalize_log_ts(l.timestamp) <= norm_end]

        # 结果按时间倒序排列
        filtered.sort(key=lambda l: l.timestamp, reverse=True)
        sliced = filtered[:limit]

        # 收集相关的模板
        matched_tids = {l.template_id for l in sliced if l.template_id}
        templates = [self.parser.template_registry[tid] for tid in matched_tids if tid in self.parser.template_registry]
        templates.sort(key=lambda t: t.count, reverse=True)

        ratio = 1.0 - (len(templates) / max(1, len(sliced))) if sliced else 0.0

        return LogQueryResult(
            total=len(filtered),
            logs=sliced,
            templates=templates,
            clustering_ratio=ratio
        )

    def get_templates_summary(self) -> List[Dict[str, Any]]:
        """获取全景 Drain 挖掘模板及其统计画像"""
        tpls = self.parser.get_all_templates()
        return [t.to_dict() for t in tpls]
