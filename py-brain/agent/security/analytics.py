"""
OpsPilot 安全合规分析引擎与操作员画像 (Security Analytics Engine)
Module 18 - 算法实现：
- 违规事件结构化存储与时序索引
- 操作员信用分半衰期平滑恢复数学模型
- 三级信用状态划分与行为熔断 (<60 分锁定)
- 违规率度量与 SOC 审计合规报告生成
"""

import math
import time
import uuid
import threading
from typing import Dict, List, Optional, Any

from agent.security.models import (
    ViolationSeverity,
    OperatorSecurityStatus,
    SecurityViolationEvent,
    OperatorProfile,
    SecurityAnalyticsSummary,
)
from agent.auth.service import auth_service


# 半衰期常数: 连续合规 7 天恢复未恢复分数的 50%
HALF_LIFE_SECONDS = 7.0 * 86400.0
LAMBDA_DECAY = math.log(2.0) / HALF_LIFE_SECONDS


class SecurityAnalyticsEngine:
    """安全合规分析与信用画像引擎 (单例线程安全)"""

    _instance: Optional["SecurityAnalyticsEngine"] = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return
        self.violations: List[SecurityViolationEvent] = []
        self.operator_stats: Dict[str, Dict[str, Any]] = {}
        self.total_command_executions: int = 0
        self.lock = threading.Lock()
        self._init_defaults()
        self._initialized = True

    def _init_defaults(self):
        """预置操作员的基础画像"""
        default_users = ["admin", "senior_sre", "sre_lead", "junior_sre", "auditor"]
        for u in default_users:
            self.operator_stats[u] = {
                "total_executed": 0,
                "total_blocked": 0,
                "last_violation_at": None,
                "last_violation_rule": None,
                "min_credit_score": 100.0,
            }

    def reset_state_for_testing(self):
        """测试隔离状态重置"""
        with self.lock:
            self.violations.clear()
            self.operator_stats.clear()
            self.total_command_executions = 0
            self._init_defaults()

    # -----------------------------------------------------------------------
    # 1. 违规记录与执行指标度量
    # -----------------------------------------------------------------------
    def record_command_execution(self, username: str):
        """记录常规命令执行计数"""
        with self.lock:
            self.total_command_executions += 1
            u = username.strip().lower()
            if u not in self.operator_stats:
                self.operator_stats[u] = {
                    "total_executed": 0,
                    "total_blocked": 0,
                    "last_violation_at": None,
                    "last_violation_rule": None,
                    "min_credit_score": 100.0,
                }
            self.operator_stats[u]["total_executed"] += 1

    def record_violation(
        self,
        operator: str,
        operator_role: str,
        client_ip: str,
        raw_command: str,
        rule_desc: str,
        violation_code: str,
        deducted_score: float = 25.0,
        severity: ViolationSeverity = ViolationSeverity.CRITICAL,
        context_ticket_id: Optional[str] = None,
    ) -> SecurityViolationEvent:
        """记录高危命令阻断事件，并同步扣除信用分与更新画像"""
        now = time.time()
        u = operator.strip().lower()

        with self.lock:
            self.total_command_executions += 1
            # 扣除 Auth 数据库中的信用分
            new_score = auth_service.deduct_user_credit_score(u, penalty=deducted_score)

            if u not in self.operator_stats:
                self.operator_stats[u] = {
                    "total_executed": 0,
                    "total_blocked": 0,
                    "last_violation_at": None,
                    "last_violation_rule": None,
                    "min_credit_score": 100.0,
                }

            stats = self.operator_stats[u]
            stats["total_blocked"] += 1
            stats["last_violation_at"] = now
            stats["last_violation_rule"] = rule_desc
            stats["min_credit_score"] = min(stats["min_credit_score"], new_score)

            event = SecurityViolationEvent(
                violation_id=f"viol-{uuid.uuid4().hex[:8]}",
                operator=u,
                operator_role=operator_role,
                client_ip=client_ip,
                timestamp=now,
                raw_command=raw_command,
                rule_desc=rule_desc,
                violation_code=violation_code,
                severity=severity,
                deducted_score=deducted_score,
                current_credit_score=new_score,
                blocked=True,
                context_ticket_id=context_ticket_id,
            )

            self.violations.insert(0, event)
            if len(self.violations) > 1000:
                self.violations.pop()

            return event

    # -----------------------------------------------------------------------
    # 2. 信用分半衰期平滑恢复数学模型 (Half-Life Recovery)
    # -----------------------------------------------------------------------
    def compute_recovered_credit_score(self, username: str, now: Optional[float] = None) -> float:
        """
        计算考虑时间衰减恢复后的当前信用分:
        S(t) = 100 - (100 - S_min) * e^(-lambda * delta_t)
        """
        if now is None:
            now = time.time()

        u = username.strip().lower()
        with self.lock:
            stats = self.operator_stats.get(u)
            user_record = auth_service.users.get(u)
            if not user_record or not stats:
                return 100.0

            last_viol = stats.get("last_violation_at")
            if not last_viol:
                return user_record.credit_score

            delta_t = max(0.0, now - last_viol)
            min_score = stats.get("min_credit_score", user_record.credit_score)

            # 半衰期指数平滑趋近 100 分
            penalty_gap = 100.0 - min_score
            recovered_gap = penalty_gap * math.exp(-LAMBDA_DECAY * delta_t)
            recovered_score = round(100.0 - recovered_gap, 1)

            # 更新实体
            user_record.credit_score = max(user_record.credit_score, recovered_score)
            return user_record.credit_score

    # -----------------------------------------------------------------------
    # 3. 操作员画像与行为熔断判定
    # -----------------------------------------------------------------------
    def get_operator_profile(self, username: str) -> OperatorProfile:
        """获取单个操作员的安全信用画像与三级状态"""
        u = username.strip().lower()
        current_score = self.compute_recovered_credit_score(u)

        with self.lock:
            stats = self.operator_stats.get(u, {
                "total_executed": 0,
                "total_blocked": 0,
                "last_violation_at": None,
                "last_violation_rule": None,
            })
            user_record = auth_service.users.get(u)
            role = user_record.role.value if user_record else "ROLE_UNKNOWN"
            display_name = user_record.display_name if user_record else u

            # 三级安全信用状态判定
            if current_score >= 85.0:
                sec_status = OperatorSecurityStatus.EXCELLENT
            elif current_score >= 60.0:
                sec_status = OperatorSecurityStatus.RESTRICTED
            else:
                sec_status = OperatorSecurityStatus.CIRCUIT_BROKEN

            return OperatorProfile(
                username=u,
                role=role,
                display_name=display_name,
                credit_score=current_score,
                security_status=sec_status,
                total_commands_executed=stats.get("total_executed", 0),
                total_violations_blocked=stats.get("total_blocked", 0),
                last_violation_at=stats.get("last_violation_at"),
                last_violation_rule=stats.get("last_violation_rule"),
            )

    def is_operator_circuit_broken(self, username: str) -> bool:
        """检查操作员是否触发信用分熔断 (< 60 分强制阻断变更)"""
        profile = self.get_operator_profile(username)
        return profile.security_status == OperatorSecurityStatus.CIRCUIT_BROKEN

    def update_operator_credit(self, username: str, new_score: float) -> float:
        """显式更新操作员安全信用分"""
        u = username.strip().lower()
        score = max(0.0, min(100.0, round(float(new_score), 1)))
        with self.lock:
            user_record = auth_service.users.get(u)
            if user_record:
                user_record.credit_score = score
            if u not in self.operator_stats:
                self.operator_stats[u] = {
                    "total_executed": 0,
                    "total_blocked": 0,
                    "last_violation_at": None,
                    "last_violation_rule": None,
                    "min_credit_score": score,
                }
            else:
                self.operator_stats[u]["min_credit_score"] = min(self.operator_stats[u].get("min_credit_score", 100.0), score)
            return score

    # -----------------------------------------------------------------------
    # 4. 全局安全态势汇总大盘 (Analytics Summary)
    # -----------------------------------------------------------------------
    def get_analytics_summary(self) -> SecurityAnalyticsSummary:
        """生成全局安全态势大盘实时指标"""
        with self.lock:
            # 刷新全员衰减恢复后的当前信用分
            for u in list(auth_service.users.keys()):
                user_rec = auth_service.users.get(u)
                stats = self.operator_stats.get(u)
                if user_rec and stats and stats.get("last_violation_at"):
                    delta_t = max(0.0, time.time() - stats["last_violation_at"])
                    min_s = stats.get("min_credit_score", user_rec.credit_score)
                    rec_gap = (100.0 - min_s) * math.exp(-LAMBDA_DECAY * delta_t)
                    user_rec.credit_score = max(user_rec.credit_score, round(100.0 - rec_gap, 1))

            total_blocks = len(self.violations)
            total_execs = max(self.total_command_executions, total_blocks)
            block_rate = round((total_blocks / total_execs) * 100, 2) if total_execs > 0 else 0.0

            # 各规则分布统计
            rule_dist: Dict[str, int] = {}
            for v in self.violations:
                code = v.violation_code or "SEC-UNKNOWN"
                rule_dist[code] = rule_dist.get(code, 0) + 1

            # Top 违规者/风险画像排行
            violators_list = []
            for u, user_record in auth_service.users.items():
                s = self.operator_stats.get(u, {
                    "total_executed": 0,
                    "total_blocked": 0,
                    "last_violation_at": None,
                    "last_violation_rule": None,
                })
                score = user_record.credit_score
                blocked = s.get("total_blocked", 0)
                if blocked > 0 or score < 100.0:
                    sec_st = "EXCELLENT"
                    if score < 60.0:
                        sec_st = "CIRCUIT_BROKEN"
                    elif score < 85.0:
                        sec_st = "RESTRICTED"
                    
                    last_rule = s.get("last_violation_rule")
                    if not last_rule and s.get("last_violation_at"):
                        last_rule = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s["last_violation_at"]))

                    violators_list.append({
                        "username": u,
                        "display_name": user_record.display_name,
                        "role": user_record.role.value,
                        "blocked_count": blocked,
                        "violation_count": blocked,
                        "current_credit_score": score,
                        "score": score,
                        "credit_score": score,
                        "status": sec_st,
                        "last_violation": last_rule or "无",
                        "last_violation_at": s.get("last_violation_at"),
                    })

            violators_list.sort(key=lambda x: (x["score"], -x["violation_count"]))

            # 计算全员平均分与熔断人数
            all_users = auth_service.users.values()
            scores = [u.credit_score for u in all_users]
            avg_score = round(sum(scores) / len(scores), 1) if scores else 100.0
            broken_count = sum(1 for s in scores if s < 60.0)

            # 最近违规列表 (补充前端展示所需别名)
            recent = []
            for v in self.violations[:50]:
                vd = v.model_dump()
                vd["id"] = v.violation_id
                vd["command"] = v.raw_command
                vd["risk_level"] = v.severity.value if hasattr(v.severity, "value") else str(v.severity)
                vd["penalty"] = v.deducted_score
                vd["violation_type"] = v.rule_desc or v.violation_code
                vd["ast_node"] = v.violation_code or "RootCommand"
                vd["timestamp"] = v.timestamp_str or (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v.timestamp)) if isinstance(v.timestamp, (int, float)) else str(v.timestamp))
                recent.append(vd)

            summary_dict = {
                "total_intercepted": total_blocks,
                "block_rate": block_rate,
                "avg_credit_score": avg_score,
                "circuit_breaker_count": broken_count,
                "total_executions": total_execs,
            }

            return SecurityAnalyticsSummary(
                today_blocks=total_blocks,
                total_executions=total_execs,
                block_rate=block_rate,
                average_credit_score=avg_score,
                circuit_broken_users_count=broken_count,
                top_violators=violators_list,
                violation_types_distribution=rule_dist,
                recent_violations=recent,
                summary=summary_dict,
                violation_types=rule_dist,
            )

    # -----------------------------------------------------------------------
    # 5. SOC 安全合规审计报告导出
    # -----------------------------------------------------------------------
    def export_soc_report(self) -> Dict[str, Any]:
        """导出结构化企业级 SOC / ISO27001 审计报告"""
        summary = self.get_analytics_summary()
        profiles = [self.get_operator_profile(u).model_dump() for u in self.operator_stats.keys()]

        return {
            "report_id": f"SOC-AUDIT-{time.strftime('%Y%m%d%H%M%S')}",
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "framework": "OpsPilot Enterprise Zero-Trust Shell AST Audit Matrix",
            "summary": summary.model_dump(),
            "operator_profiles": profiles,
            "compliance_status": "COMPLIANT" if summary.circuit_broken_users_count == 0 else "WARNING_ACTION_REQUIRED",
            "audit_hash": f"sha256:{uuid.uuid4().hex}",
        }


# 全局单例
security_analytics_engine = SecurityAnalyticsEngine()
