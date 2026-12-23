"""
微服务实时运行时适配与拓扑治理单元/集成测试
验证 Docker 探针、本地受控微服务进程拉起、真实 HTTP/TCP 状态探针与自愈重启
"""
import unittest
import time
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from agent.services.models import ContainerLifecycleState
from agent.services.governance import ServiceGovernanceEngine
from agent.services.runtime import ServiceRuntimeManager, SERVICE_RUNTIME_TARGETS

class TestServiceGovernanceRuntime(unittest.TestCase):

    def setUp(self):
        self.engine = ServiceGovernanceEngine()
        self.runtime_mgr = ServiceRuntimeManager.get_instance()

    def tearDown(self):
        self.runtime_mgr.stop_cluster()

    def test_probe_tcp_port(self):
        # 探测未监听端口应快速返回 False 且不阻塞
        is_open, lat = self.runtime_mgr.probe_tcp_port("127.0.0.1", 59999, timeout=0.1)
        self.assertFalse(is_open)

    def test_live_service_lifecycle_and_probing(self):
        # 1. 启动 payment-gateway 真实服务 (端口 8081)
        launch_res = self.runtime_mgr.start_service("payment-gateway")
        self.assertTrue(launch_res.get("success"), f"启动失败: {launch_res}")
        time.sleep(0.6)

        # 2. 探测真实探针
        probe = self.runtime_mgr.probe_service_runtime("payment-gateway")
        self.assertTrue(probe.get("is_live"))
        self.assertEqual(probe.get("status"), "RUNNING")
        self.assertGreater(probe.get("latency_ms", 0), 0)

        # 3. 验证治理引擎同步拓扑数据
        topo = self.engine.get_topology()
        self.assertGreaterEqual(topo.runtime_status.get("live_count", 0), 1)
        pm_node = next((n for n in topo.nodes if n.name == "payment-gateway"), None)
        self.assertIsNotNone(pm_node)
        self.assertTrue(pm_node.is_live)
        self.assertEqual(pm_node.status, ContainerLifecycleState.RUNNING)

        # 4. 执行受控重启并在底层重启进程
        res_restart = self.engine.restart_service("payment-gateway", mode="graceful")
        self.assertTrue(res_restart.get("success"))
        self.assertGreaterEqual(self.engine.services["payment-gateway"].restart_count, 1)

        # 5. 停止服务并验证探针转为离线
        self.runtime_mgr.stop_service("payment-gateway")
        time.sleep(0.3)
        probe_after = self.runtime_mgr.probe_service_runtime("payment-gateway")
        self.assertFalse(probe_after.get("is_live"))

    def test_cluster_batch_start_and_stop(self):
        # 批量启动微服务并验证集群调度
        res = self.runtime_mgr.start_cluster(service_names=["payment-gateway", "order-service"])
        self.assertTrue(res.get("success"))
        time.sleep(0.8)

        status_list = self.engine.get_service_status_list()
        live_names = [s["name"] for s in status_list if s.get("is_live")]
        self.assertIn("payment-gateway", live_names)
        self.assertIn("order-service", live_names)

        # 关闭全量微服务
        stop_res = self.runtime_mgr.stop_cluster()
        self.assertTrue(stop_res.get("success"))
        time.sleep(0.3)

    def test_isolate_and_scale(self):
        # 验证治理动作及状态机流转
        iso_res = self.engine.isolate_service("order-service", enable=True)
        self.assertTrue(iso_res["success"])
        self.assertEqual(self.engine.services["order-service"].status, ContainerLifecycleState.DEGRADED)

        scale_res = self.engine.scale_service("order-service", target_replicas=3)
        self.assertTrue(scale_res["success"])
        self.assertEqual(self.engine.services["order-service"].desired_replicas, 3)

if __name__ == "__main__":
    unittest.main()
