"""
AIOps Kubernetes Admission Webhook 控制器 (Mutating & Validating Webhooks)
遵循标准 Kubernetes 准入链 (Admission Chain) 规范
"""

from typing import Set
from k8s.operator.models import (
    AIOpsRemediation,
    ActionType,
    ValidationError,
    ForbiddenError,
)

PROTECTED_SYSTEM_NAMESPACES: Set[str] = {
    "kube-system",
    "kube-public",
    "kube-node-lease",
}

DEFAULT_FINALIZER = "aiops.io/remediation-protection"


class AdmissionWebhook:
    """Kubernetes 准入控制器：支持 Mutating 默认值注入与 Validating 规则拦截"""

    @classmethod
    def mutate(cls, cr: AIOpsRemediation) -> AIOpsRemediation:
        """
        Mutating Webhook (TC-FUNC-01)
        自动注入企业级 SRE 默认值：
          1. cooldownSeconds: 300
          2. maxRetries: 3
          3. 默认安全守护 Finalizer: aiops.io/remediation-protection
          4. 命名空间对齐：未显式指定目标命名空间时继承元数据命名空间
        """
        # 0. 命名空间智能继承对齐
        if cr.metadata.namespace and cr.metadata.namespace != "default":
            # 如果目标命名空间为缺省 default，自动对齐至 CR 所在命名空间
            if cr.spec.target.namespace == "default":
                cr.spec.target.namespace = cr.metadata.namespace

        # 1. 冷却时间与重试上限默认值注入 (TC-FUNC-01)
        if cr.spec.policy.cooldown_seconds is None:
            cr.spec.policy.cooldown_seconds = 300
        if cr.spec.policy.max_retries is None:
            cr.spec.policy.max_retries = 3

        # 2. 默认 Finalizer 注入 (保障优雅终止与子资源级联清理)
        if DEFAULT_FINALIZER not in cr.metadata.finalizers:
            cr.metadata.finalizers.append(DEFAULT_FINALIZER)

        # 3. TargetRef 语法糖解析
        if cr.spec.target.target_ref and not cr.spec.target.workload_name:
            parts = cr.spec.target.target_ref.split("/", 1)
            if len(parts) == 2:
                cr.spec.target.workload_name = parts[1]

        return cr

    @classmethod
    def validate(cls, cr: AIOpsRemediation) -> None:
        """
        Validating Webhook (TC-EDGE-01 & TC-SEC-01)
        执行 OpenAPI v3 Schema、CEL 约束与跨命名空间安全校验
        """
        # -------------------------------------------------------------
        # 1. 跨命名空间与核心系统命名空间保护 (TC-SEC-01)
        # -------------------------------------------------------------
        cr_ns = cr.metadata.namespace
        target_ns = cr.spec.target.namespace

        # (A) 禁止普通业务命名空间触碰 kube-system / kube-public 核心设施
        if cr_ns not in PROTECTED_SYSTEM_NAMESPACES and target_ns in PROTECTED_SYSTEM_NAMESPACES:
            raise ForbiddenError(
                f"Security Violation: Namespace '{cr_ns}' is forbidden from targeting protected system namespace '{target_ns}'"
            )

        # (B) 禁止未授权的跨租户命名空间引用 (如 app-dev -> app-prod)
        if cr_ns not in PROTECTED_SYSTEM_NAMESPACES and target_ns != cr_ns:
            raise ForbiddenError(
                f"Cross-Namespace Violation: Unauthorized cross-namespace reference from '{cr_ns}' to target '{target_ns}'"
            )

        # -------------------------------------------------------------
        # 2. 动作枚举校验 (TC-EDGE-01)
        # -------------------------------------------------------------
        if cr.spec.action is not None:
            val = cr.spec.action.value if hasattr(cr.spec.action, "value") else str(cr.spec.action)
            valid_actions = {a.value for a in ActionType}
            if val not in valid_actions:
                raise ValidationError(
                    f"Invalid remediation action: '{val}'. Allowed enum values: {sorted(list(valid_actions))}"
                )

        # -------------------------------------------------------------
        # 3. 副本数与容量边界校验 (TC-EDGE-01)
        # -------------------------------------------------------------
        if cr.spec.replicas is not None:
            if cr.spec.replicas < 0 or cr.spec.replicas > 1000:
                raise ValidationError(
                    f"Replicas boundary violation: {cr.spec.replicas} out of allowed range [0, 1000]"
                )

        # -------------------------------------------------------------
        # 4. CEL 跨字段约束: minReplicas <= maxReplicas (TC-EDGE-01)
        # -------------------------------------------------------------
        min_rep = cr.spec.policy.min_replicas
        max_rep = cr.spec.policy.max_replicas
        if min_rep is not None and max_rep is not None:
            if min_rep > max_rep:
                raise ValidationError(
                    f"CEL Constraint Violation: minReplicas ({min_rep}) must be less than or equal to maxReplicas ({max_rep})"
                )
