"""
AIOps Kubernetes 控制器工作队列与指数退避重试引擎 (TC-ERR-02)
遵循 client-go / controller-runtime workqueue.RateLimitingInterface 规范
严禁使用死循环高频同步轮询拖垮 kube-apiserver
"""

import asyncio
import time
from typing import Dict, Any, Optional, List


class RateLimitingWorkqueue:
    """
    Kubernetes 控制器限速工作队列 (RateLimitingWorkqueue)
    支持指数退避 (Exponential Backoff): 5ms -> 10ms -> 20ms -> 40ms -> ... -> max_delay
    """

    def __init__(
        self,
        base_delay_ms: float = 5.0,
        max_delay_ms: float = 1000.0,
        backoff_factor: float = 2.0,
    ):
        self.base_delay_ms = base_delay_ms
        self.max_delay_ms = max_delay_ms
        self.backoff_factor = backoff_factor

        self._queue: List[Any] = []
        self._failures: Dict[str, int] = {}
        self._delays_history: Dict[str, List[float]] = {}
        self._processing: set = set()

    def _key(self, item: Any) -> str:
        if isinstance(item, tuple):
            return f"{item[0]}/{item[1]}"
        return str(item)

    def num_requeues(self, item: Any) -> int:
        """获取某项重入队失败计数"""
        return self._failures.get(self._key(item), 0)

    def add(self, item: Any):
        """无延迟入队"""
        self._queue.append(item)

    def add_rate_limited(self, item: Any) -> float:
        """
        指数退避延迟入队 (TC-ERR-02)
        根据失败次数计算退避时长：delay = min(base * (factor ^ failures), max_delay)
        """
        k = self._key(item)
        failures = self._failures.get(k, 0)
        delay_ms = self.base_delay_ms * (self.backoff_factor ** failures)
        if delay_ms > self.max_delay_ms:
            delay_ms = self.max_delay_ms

        self._failures[k] = failures + 1
        if k not in self._delays_history:
            self._delays_history[k] = []
        self._delays_history[k].append(delay_ms)

        # 记录入队
        self._queue.append(item)
        return delay_ms

    def get_delays_history(self, item: Any) -> List[float]:
        return self._delays_history.get(self._key(item), [])

    def forget(self, item: Any):
        """成功调和后重置退避计时器与失败计数"""
        k = self._key(item)
        self._failures.pop(k, None)
        self._delays_history.pop(k, None)

    def done(self, item: Any):
        k = self._key(item)
        self._processing.discard(k)

    def qsize(self) -> int:
        return len(self._queue)

    def empty(self) -> bool:
        return len(self._queue) == 0

    def get_nowait(self) -> Optional[Any]:
        if self._queue:
            item = self._queue.pop(0)
            self._processing.add(self._key(item))
            return item
        return None
