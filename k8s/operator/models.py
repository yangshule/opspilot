"""
AIOps Kubernetes CRD 与 Operator 数据模型与云原生资源定义
"""

import uuid
from enum import Enum
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field, model_validator


# ============================================================================
# 1. K8s API 异常定义
# ============================================================================

class K8sAPIError(Exception):
    """Kubernetes API 基础异常"""
    status_code: int = 500
    reason: str = "InternalError"

    def __init__(self, message: str, status_code: int = 500, reason: str = "InternalError"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.reason = reason


class ValidationError(K8sAPIError):
    """422 Unprocessable Entity - Schema 或 CEL 规则校验失败"""
    def __init__(self, message: str):
        super().__init__(message, status_code=422, reason="Invalid")


class NotFoundError(K8sAPIError):
    """404 Not Found - 目标资源不存在"""
    def __init__(self, message: str):
        super().__init__(message, status_code=404, reason="NotFound")


class ConflictError(K8sAPIError):
    """409 Conflict - 乐观锁 resourceVersion 并发冲突"""
    def __init__(self, message: str):
        super().__init__(message, status_code=409, reason="Conflict")


class ForbiddenError(K8sAPIError):
    """403 Forbidden - 跨命名空间越权或系统命名空间保护"""
    def __init__(self, message: str):
        super().__init__(message, status_code=403, reason="Forbidden")


# ============================================================================
# 2. 状态枚举定义
# ============================================================================

class RemediationPhase(str, Enum):
    PENDING = "Pending"
    DIAGNOSING = "Diagnosing"
    HEALING = "Healing"
    PENDING_APPROVAL = "PendingApproval"
    AWAITING_APPROVAL = "AwaitingApproval"
    EXECUTING = "Executing"
    VERIFYING = "Verifying"
    SUCCEEDED = "Succeeded"
    FAILED = "Failed"
    REJECTED = "Rejected"
    CIRCUIT_BROKEN = "CircuitBroken"
    TARGET_NOT_FOUND = "TargetNotFound"
    SKIPPED = "Skipped"


class WorkloadType(str, Enum):
    DEPLOYMENT = "Deployment"
    STATEFULSET = "StatefulSet"
    DAEMONSET = "DaemonSet"
    POD = "Pod"


class ActionType(str, Enum):
    ROLLING_RESTART = "RollingRestart"
    SCALE_UP = "ScaleUp"
    SCALE_DOWN = "ScaleDown"
    ROLLBACK_REVISION = "RollbackRevision"
    POD_EVICT = "PodEvict"
    FORCE_DELETE_STATEFUL_POD = "ForceDeleteStatefulPod"
    CUSTOM = "Custom"


# ============================================================================
# 3. CRD Spec 与 Target / Trigger / Policy 模型
# ============================================================================

class TargetSpec(BaseModel):
    namespace: str = "default"
    workload_type: WorkloadType = Field(default=WorkloadType.DEPLOYMENT, alias="workloadType")
    workload_name: str = Field(default="", alias="workloadName")
    container: Optional[str] = None
    target_ref: Optional[str] = Field(default=None, alias="targetRef")  # 如 "Deployment/order-svc"

    class Config:
        populate_by_name = True

    @model_validator(mode="before")
    @classmethod
    def parse_target_ref(cls, data: Any) -> Any:
        if isinstance(data, dict):
            ref = data.get("targetRef") or data.get("target_ref")
            if ref and isinstance(ref, str) and "/" in ref:
                parts = ref.split("/", 1)
                t_str, n_str = parts[0], parts[1]
                if not data.get("workloadName") and not data.get("workload_name"):
                    data["workloadName"] = n_str
                if not data.get("workloadType") and not data.get("workload_type"):
                    for wt in WorkloadType:
                        if wt.value.lower() == t_str.lower():
                            data["workloadType"] = wt
                            break
        return data


class TriggerSpec(BaseModel):
    alert_name: str = Field(default="GenericAlert", alias="alertName")
    severity: str = "P1"
    source: str = "Alertmanager"
    raw_telemetry: Dict[str, Any] = Field(default_factory=dict, alias="rawTelemetry")
    incident_id: Optional[str] = Field(default=None, alias="incidentId")

    class Config:
        populate_by_name = True


class PolicySpec(BaseModel):
    auto_approve_level: str = Field(default="Level2", alias="autoApproveLevel")
    require_human_approval: bool = Field(default=False, alias="requireHumanApproval")
    dry_run: bool = Field(default=False, alias="dryRun")
    timeout_seconds: int = Field(default=300, alias="timeoutSeconds")
    
    # 冷却窗口与防抖熔断 (TC-FUNC-01 & TC-BIZ-02)
    cooldown_seconds: Optional[int] = Field(default=None, alias="cooldownSeconds")
    max_retries: Optional[int] = Field(default=None, alias="maxRetries")
    max_remediations_per_window: int = Field(default=2, alias="maxRemediationsPerWindow")

    # 副本容量范围与边界约束 (TC-EDGE-01)
    min_replicas: Optional[int] = Field(default=None, alias="minReplicas")
    max_replicas: Optional[int] = Field(default=None, alias="maxReplicas")

    class Config:
        populate_by_name = True


class Condition(BaseModel):
    type: str
    status: str = "True"  # True, False, Unknown
    last_transition_time: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        alias="lastTransitionTime"
    )
    reason: str = ""
    message: str = ""

    class Config:
        populate_by_name = True


class RemediationStatus(BaseModel):
    phase: RemediationPhase = RemediationPhase.PENDING
    observed_generation: int = Field(default=1, alias="observedGeneration")
    incident_id: str = Field(default="", alias="incidentId")
    ticket_id: str = Field(default="", alias="ticketId")
    start_time: str = Field(default="", alias="startTime")
    completion_time: str = Field(default="", alias="completionTime")
    root_cause: str = Field(default="", alias="rootCause")
    proposed_command: str = Field(default="", alias="proposedCommand")
    execution_stdout: str = Field(default="", alias="executionStdout")
    conditions: List[Condition] = Field(default_factory=list)

    class Config:
        populate_by_name = True

    def set_condition(self, cond_type: str, status: str, reason: str = "", message: str = ""):
        now_str = datetime.now(timezone.utc).isoformat()
        for cond in self.conditions:
            if cond.type == cond_type:
                cond.status = status
                cond.last_transition_time = now_str
                cond.reason = reason
                cond.message = message
                return
        self.conditions.append(Condition(
            type=cond_type,
            status=status,
            lastTransitionTime=now_str,
            reason=reason,
            message=message
        ))


class ObjectMeta(BaseModel):
    name: str
    namespace: str = "default"
    generation: int = 1
    resource_version: str = "1"
    creation_timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        alias="creationTimestamp"
    )
    deletion_timestamp: Optional[str] = Field(default=None, alias="deletionTimestamp")
    labels: Dict[str, str] = Field(default_factory=dict)
    annotations: Dict[str, str] = Field(default_factory=dict)
    finalizers: List[str] = Field(default_factory=list)
    owner_references: List[Dict[str, Any]] = Field(default_factory=list, alias="ownerReferences")
    managed_fields: Optional[List[Dict[str, Any]]] = Field(default=None, alias="managedFields")

    class Config:
        populate_by_name = True


class RemediationSpec(BaseModel):
    target: TargetSpec
    trigger: TriggerSpec = Field(default_factory=lambda: TriggerSpec(alertName="ManualTrigger"))
    policy: PolicySpec = Field(default_factory=PolicySpec)
    action: Optional[Any] = None
    replicas: Optional[int] = None
    target_revision: Optional[int] = Field(default=None, alias="targetRevision")


class AIOpsRemediation(BaseModel):
    api_version: str = Field(default="aiops.io/v1alpha1", alias="apiVersion")
    kind: str = "AIOpsRemediation"
    metadata: ObjectMeta
    spec: RemediationSpec
    status: RemediationStatus = Field(default_factory=RemediationStatus)

    class Config:
        populate_by_name = True


# ============================================================================
# 4. K8s 集群原生模拟资源对象 (Native Resources & PDB & Lease)
# ============================================================================

class K8sEvent(BaseModel):
    """Kubernetes 原生 Event 事件"""
    name: str = Field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:6]}")
    namespace: str = "default"
    type: str = "Normal"  # Normal | Warning
    reason: str
    message: str
    involved_object: Dict[str, str]
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class PodDisruptionBudget(BaseModel):
    """K8s PodDisruptionBudget (PDB) 预算约束"""
    name: str
    namespace: str = "default"
    min_available: int = 1
    selector: Dict[str, str] = Field(default_factory=dict)


class DeploymentResource(BaseModel):
    """K8s Deployment 原生资源"""
    name: str
    namespace: str = "default"
    replicas: int = 2
    ready_replicas: int = 2
    revision: int = 1
    labels: Dict[str, str] = Field(default_factory=dict)
    template_annotations: Dict[str, str] = Field(default_factory=dict)
    history_revisions: List[int] = Field(default_factory=lambda: [1])


class PodResource(BaseModel):
    """K8s Pod 资源"""
    name: str
    namespace: str = "default"
    status_phase: str = "Running"
    labels: Dict[str, str] = Field(default_factory=dict)
    owner_references: List[Dict[str, Any]] = Field(default_factory=list)


class JobResource(BaseModel):
    """K8s 临时诊断 Job 资源 (携带 OwnerReferences)"""
    name: str
    namespace: str = "default"
    status_phase: str = "Running"
    owner_references: List[Dict[str, Any]] = Field(default_factory=list)


class LeaderLease(BaseModel):
    """Kubernetes coordination.k8s.io/v1 Lease 选主租约"""
    name: str = "aiops-operator-lease"
    namespace: str = "kube-system"
    holder_identity: Optional[str] = None
    lease_duration_seconds: float = 2.0
    acquire_time: float = 0.0
    renew_time: float = 0.0


# ============================================================================
# 5. Alertmanager Webhook 数据模型
# ============================================================================

class AlertmanagerAlert(BaseModel):
    status: str = "firing"  # firing | resolved
    labels: Dict[str, str] = Field(default_factory=dict)
    annotations: Dict[str, str] = Field(default_factory=dict)
    starts_at: str = Field(default="", alias="startsAt")
    ends_at: str = Field(default="", alias="endsAt")
    generator_url: str = Field(default="", alias="generatorURL")

    class Config:
        populate_by_name = True


class AlertmanagerWebhookPayload(BaseModel):
    version: str = "4"
    group_key: str = Field(default="", alias="groupKey")
    status: str = "firing"
    receiver: str = "aiops-webhook"
    alerts: List[AlertmanagerAlert] = Field(default_factory=list)

    class Config:
        populate_by_name = True
