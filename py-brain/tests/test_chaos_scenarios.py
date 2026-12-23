"""
AIOps 混沌故障靶场端到端闭环测试 (Chaos Scenarios Lifecycle & Verification Test)
验证 4 大标准生产场景:
  1. scenario-01-bad-config: Nginx 配置语法错误注入与健康探针复测
  2. scenario-02-oom: 应用内存突增 OOM-Killer 崩溃与平滑重启复测
  3. scenario-03-disk-full: 磁盘分区空间打满 ENOSPC 拒绝写入与清理释放复测
  4. scenario-04-connection-pool: 数据库连接池耗尽 504 级联超时与重置复测
"""

import unittest
import sys
import os
import time

# 将项目根目录与 py-brain 目录加入系统路径
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "docker", "chaos-scenarios"))

from chaos_controller import ChaosRangeController, SCENARIOS_META

class TestChaosScenarios(unittest.TestCase):
    """测试混沌故障靶场生命周期、故障注入与健康探针自愈复测"""

    @classmethod
    def setUpClass(cls):
        cls.controller = ChaosRangeController()

    @classmethod
    def tearDownClass(cls):
        cls.controller.stop_all()

    def tearDown(self):
        # 确保每个用例后清理
        self.controller.stop_all()
        time.sleep(0.2)

    def test_01_scenario_metadata_registry(self):
        """验证所有 5 大生产故障场景均已规范化注册"""
        scenarios = self.controller.list_scenarios()
        self.assertEqual(len(scenarios), 5)
        self.assertIn("scenario-01-bad-config", scenarios)
        self.assertIn("scenario-02-oom", scenarios)
        self.assertIn("scenario-03-disk-full", scenarios)
        self.assertIn("scenario-04-connection-pool", scenarios)
        self.assertIn("scenario-05-network-partition", scenarios)

        for sc_id, meta in scenarios.items():
            self.assertTrue(bool(meta.get("name")))
            self.assertTrue(bool(meta.get("service")))
            self.assertTrue(bool(meta.get("sop_id")))
            self.assertTrue(bool(meta.get("remediation_cmd")))

    def test_02_scenario_01_bad_config_lifecycle(self):
        """验证场景 1 (Nginx Bad Config): 靶场拉起 -> 注入语法错误 -> 探针捕获 -> 自愈修复 -> 探针恢复"""
        sc_id = "scenario-01-bad-config"
        
        # 1. 拉起靶场
        started = self.controller.start_scenario(sc_id)
        self.assertTrue(started)

        # 2. 初始状态健康
        initial_ok = self.controller.verify_health(sc_id)
        self.assertTrue(initial_ok, "初始基线配置应通过探针检查")

        # 3. 注入混沌故障
        injected = self.controller.inject_fault(sc_id)
        self.assertTrue(injected)

        # 4. 探针复测: 必须准确捕获语法错误
        post_inject_ok = self.controller.verify_health(sc_id)
        self.assertFalse(post_inject_ok, "故障注入后探针应报告失败")

        # 5. 执行自愈修复
        remediated = self.controller.apply_remediation(sc_id)
        self.assertTrue(remediated)

        # 6. 自愈后探针复测通过
        final_ok = self.controller.verify_health(sc_id)
        self.assertTrue(final_ok, "自愈后 Nginx 探针必须恢复健康")

    def test_03_scenario_02_oom_lifecycle(self):
        """验证场景 2 (OOM 崩溃): 靶场拉起 -> 内存泄漏注入 -> 进程崩溃 -> 重启自愈 -> 探针恢复"""
        sc_id = "scenario-02-oom"

        # 1. 拉起靶场
        started = self.controller.start_scenario(sc_id)
        self.assertTrue(started)

        # 2. 初始健康检查
        initial_ok = self.controller.verify_health(sc_id)
        self.assertTrue(initial_ok)

        # 3. 注入 OOM 故障
        injected = self.controller.inject_fault(sc_id)
        self.assertTrue(injected)

        # 4. 执行平滑重启自愈
        remediated = self.controller.apply_remediation(sc_id)
        self.assertTrue(remediated)

        # 5. 探针复测通过
        final_ok = self.controller.verify_health(sc_id)
        self.assertTrue(final_ok, "平滑重启后 Payment 容器内存必须恢复基线")

    def test_04_scenario_03_disk_full_lifecycle(self):
        """验证场景 3 (磁盘打满 ENOSPC): 靶场拉起 -> 注入大文件打满 -> 写入拒绝 -> 清理自愈 -> 写入恢复"""
        sc_id = "scenario-03-disk-full"

        # 1. 拉起靶场
        started = self.controller.start_scenario(sc_id)
        self.assertTrue(started)

        # 2. 注入磁盘写满故障
        injected = self.controller.inject_fault(sc_id)
        self.assertTrue(injected)

        # 3. 探针捕获 ENOSPC
        post_inject_ok = self.controller.verify_health(sc_id)
        self.assertFalse(post_inject_ok, "磁盘填满后探针应拒绝写入")

        # 4. 执行空间清理自愈
        remediated = self.controller.apply_remediation(sc_id)
        self.assertTrue(remediated)

        # 5. 探针复测恢复
        final_ok = self.controller.verify_health(sc_id)
        self.assertTrue(final_ok, "垃圾文件清理后磁盘探针必须恢复正常")

    def test_05_scenario_04_connection_pool_lifecycle(self):
        """验证场景 4 (连接池死锁): 靶场拉起 -> 连接泄露注入 -> 504超时 -> 重启自愈 -> 恢复200"""
        sc_id = "scenario-04-connection-pool"

        # 1. 拉起靶场
        started = self.controller.start_scenario(sc_id)
        self.assertTrue(started)

        # 2. 初始健康检查
        initial_ok = self.controller.verify_health(sc_id)
        self.assertTrue(initial_ok)

        # 3. 注入连接池泄露打满
        injected = self.controller.inject_fault(sc_id)
        self.assertTrue(injected)

        # 4. 执行重启重置连接池自愈
        remediated = self.controller.apply_remediation(sc_id)
        self.assertTrue(remediated)

        # 5. 探针复测通过
        final_ok = self.controller.verify_health(sc_id)
        self.assertTrue(final_ok, "微服务重启后连接池必须重置并恢复健康")

    def test_06_scenario_05_network_partition_lifecycle(self):
        """验证场景 5 (网络分区与级联雪崩): 靶场拉起 -> 注入100%丢包网络分区 -> 探针捕获503 -> 熔断降级自愈 -> 恢复200"""
        sc_id = "scenario-05-network-partition"

        # 1. 拉起靶场
        started = self.controller.start_scenario(sc_id)
        self.assertTrue(started)

        # 2. 初始健康检查
        initial_ok = self.controller.verify_health(sc_id)
        self.assertTrue(initial_ok, "初始基线网关探针应健康 200 OK")

        # 3. 注入网络分区故障
        injected = self.controller.inject_fault(sc_id)
        self.assertTrue(injected)

        # 4. 探针复测: 必须捕获 503 异常
        post_inject_ok = self.controller.verify_health(sc_id)
        self.assertFalse(post_inject_ok, "网络分区注入后探针应报告失败 (503/504)")

        # 5. 执行熔断降级自愈
        remediated = self.controller.apply_remediation(sc_id)
        self.assertTrue(remediated)

        # 6. 自愈后探针复测通过
        final_ok = self.controller.verify_health(sc_id)
        self.assertTrue(final_ok, "激活熔断降级策略后网关探针必须恢复健康 200 OK")

if __name__ == "__main__":
    unittest.main()
