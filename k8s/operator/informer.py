"""
AIOps Kubernetes Informer 缓存与字段裁剪 (TransformFunc) 优化器 (TC-PERF-01)
针对大规模集群 (5000 Pod / 1000 ConfigMap / 500 CR) 实施内存优化与吞吐基线控制
"""

import copy
import sys
from typing import Dict, Any, List, Optional, Tuple, Callable


def default_transform_func(raw_obj: Dict[str, Any]) -> Dict[str, Any]:
    """
    Informer 字段裁剪函数 (TC-PERF-01: TransformFunc)
    剔除大体积无用的 managedFields 与内部元数据，减少常驻内存消耗
    """
    obj = copy.copy(raw_obj)
    if "metadata" in obj and isinstance(obj["metadata"], dict):
        meta = copy.copy(obj["metadata"])
        # 裁剪 Kubernetes managedFields (单对象可能膨胀数倍)
        meta.pop("managedFields", None)
        meta.pop("managed_fields", None)
        # 剔除无用大体积 kubectl apply 上次配置缓存
        if "annotations" in meta and isinstance(meta["annotations"], dict):
            meta["annotations"].pop("kubectl.kubernetes.io/last-applied-configuration", None)
        obj["metadata"] = meta
    return obj


class InformerCache:
    """Kubernetes SharedInformer 本地只读内存缓存"""

    def __init__(self, transform_func: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None):
        self.transform_func = transform_func or default_transform_func
        # 存储索引: (kind, namespace, name) -> object
        self._cache: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def put(self, kind: str, namespace: str, name: str, obj: Dict[str, Any]):
        """裁剪后存入缓存"""
        optimized = self.transform_func(obj)
        self._cache[(kind, namespace, name)] = optimized

    def get(self, kind: str, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        return self._cache.get((kind, namespace, name))

    def delete(self, kind: str, namespace: str, name: str) -> bool:
        k = (kind, namespace, name)
        if k in self._cache:
            del self._cache[k]
            return True
        return False

    def list(self, kind: str, namespace: Optional[str] = None, label_selector: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        results = []
        for (k, ns, _), obj in self._cache.items():
            if k != kind:
                continue
            if namespace and ns != namespace:
                continue
            if label_selector:
                meta = obj.get("metadata", {})
                labels = meta.get("labels", {})
                if not all(labels.get(lk) == lv for lk, lv in label_selector.items()):
                    continue
            results.append(obj)
        return results

    def count(self, kind: Optional[str] = None) -> int:
        if kind:
            return sum(1 for (k, _, _) in self._cache if k == kind)
        return len(self._cache)

    def total_memory_bytes(self) -> int:
        """估计缓存总内存占用"""
        import json
        total = 0
        for obj in self._cache.values():
            total += len(json.dumps(obj).encode("utf-8"))
        return total
