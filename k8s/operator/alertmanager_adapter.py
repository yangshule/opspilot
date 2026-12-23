"""
Prometheus Alertmanager 生产级 Webhook 转接适配器 (Alertmanager Adapter)
负责解析 Alertmanager v4 标准告警载荷，自动映射转换为 Kubernetes AIOpsRemediation CRD 并驱动 Operator 自愈。
"""

import json
import logging
import uuid
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from k8s.operator.models import (
    AIOpsRemediation,
    ObjectMeta,
    RemediationSpec,
    TargetSpec,
    TriggerSpec,
    PolicySpec,
    WorkloadType,
    AlertmanagerWebhookPayload,
    AlertmanagerAlert,
)
from k8s.operator.controller import k8s_operator, KubernetesOperator

logger = logging.getLogger("alertmanager_adapter")


class AlertmanagerAdapter:
    """Alertmanager 生产级 Webhook 告警转接器"""

    def __init__(self, operator: Optional[KubernetesOperator] = None):
        self.operator = operator or k8s_operator

    def ingest_webhook(self, payload: Dict[str, Any]) -> List[AIOpsRemediation]:
        """
        接收并解析 Alertmanager v4 JSON 报文
        """
        alerts_data = payload.get("alerts", [])
        if not alerts_data and payload.get("status"):
            # 容错单条告警格式
            alerts_data = [payload]

        generated_crs: List[AIOpsRemediation] = []

        for alert in alerts_data:
            status = alert.get("status", "firing").lower()
            if status != "firing":
                # 忽略已恢复告警
                continue

            labels = alert.get("labels", {})
            annotations = alert.get("annotations", {})

            # 1. 提取目标元数据
            alert_name = labels.get("alertname", labels.get("alert_name", "ClusterWorkloadAlert"))
            namespace = labels.get("namespace", "default")
            workload_name = labels.get("service") or labels.get("app") or labels.get("workload") or labels.get("job") or "unknown-service"
            raw_severity = labels.get("severity", "critical").lower()

            # 严重级别映射
            if raw_severity in ("critical", "fatal", "page", "p1"):
                severity = "P1"
            elif raw_severity in ("warning", "warn", "p2"):
                severity = "P2"
            else:
                severity = "P3"

            # 2. 构造唯一 CR 名称
            uid = uuid.uuid4().hex[:6]
            cr_name = f"rem-{workload_name}-{uid}"

            # 3. 构造自愈 CR
            cr = AIOpsRemediation(
                metadata=ObjectMeta(
                    name=cr_name,
                    namespace=namespace,
                    labels={
                        "aiops.io/managed-by": "alertmanager-adapter",
                        "app": workload_name,
                        "alert": alert_name,
                    },
                    annotations={
                        "summary": annotations.get("summary", ""),
                        "description": annotations.get("description", ""),
                    },
                ),
                spec=RemediationSpec(
                    target=TargetSpec(
                        namespace=namespace,
                        workloadType=WorkloadType.DEPLOYMENT,
                        workloadName=workload_name,
                        container=labels.get("pod") or labels.get("container"),
                    ),
                    trigger=TriggerSpec(
                        alertName=alert_name,
                        severity=severity,
                        source="Alertmanager",
                        rawTelemetry=alert,
                        incidentId=f"inc-am-{uid}",
                    ),
                    policy=PolicySpec(
                        autoApproveLevel="Level2",
                        requireHumanApproval=(severity == "P1"),
                        dryRun=False,
                    ),
                ),
            )

            applied_cr = self.operator.apply_remediation(cr)
            generated_crs.append(applied_cr)

        return generated_crs


# 全局单例
alertmanager_adapter = AlertmanagerAdapter()
