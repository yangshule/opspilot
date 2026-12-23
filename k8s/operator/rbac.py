"""
AIOps Kubernetes RBAC 最小权限边界审查与鉴权器 (TC-SEC-02)
遵循 Kubernetes 最小权限原则 (Least Privilege)，防止提权与机密泄露
"""

from typing import Set
from k8s.operator.models import ForbiddenError


class RBACAuthorizer:
    """Kubernetes RBAC 权限审查引擎"""

    def __init__(self, service_account: str = "aiops-operator-sa"):
        self.service_account = service_account
        
        # 允许受管的工作负载与资源类型
        self.allowed_resources: Set[str] = {
            "deployments",
            "statefulsets",
            "daemonsets",
            "pods",
            "jobs",
            "aiopsremediations",
            "leases",
            "events",
            "poddisruptionbudgets",
        }
        
        # 严禁触碰的敏感资源（防凭据窃取与集群提权）
        self.forbidden_resources: Set[str] = {
            "secrets",
            "clusterrolebindings",
            "clusterroles",
            "serviceaccounts/token",
        }

    def can_access(self, verb: str, resource: str, namespace: str = "default") -> bool:
        """检查 ServiceAccount 是否拥有目标资源的特定操作权限"""
        res_lower = resource.lower()

        # 1. 尝试读取 Secret 明文 -> 403 Forbidden 拦截
        if "secret" in res_lower:
            raise ForbiddenError(
                f"RBAC Denied: ServiceAccount '{self.service_account}' has no permission to '{verb}' resource 'secrets' in '{namespace}'"
            )

        # 2. 尝试修改 ClusterRoleBinding 提权 -> 403 Forbidden 拦截
        if "clusterrole" in res_lower or "rolebinding" in res_lower:
            raise ForbiddenError(
                f"RBAC Denied: Privilege escalation blocked; cannot '{verb}' cluster role bindings"
            )

        # 3. 核心受管资源白名单校验
        if res_lower in self.allowed_resources or any(res_lower.startswith(r) for r in self.allowed_resources):
            return True

        raise ForbiddenError(
            f"RBAC Denied: Access to unmanaged resource '{resource}' is not granted by Operator ClusterRole"
        )
