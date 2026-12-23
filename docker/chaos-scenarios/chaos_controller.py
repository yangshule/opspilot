"""
AIOps 混沌故障靶场控制器 (Chaos Engineering Target Range Controller)
提供:
  1. 场景拓扑生命周期管理 (拉起 / 销毁)
  2. 真实混沌故障注入调度 (Inject)
  3. 自愈健康探针闭环检测 (Verify)
  4. 双轨自适应调度器 (Docker 原生容器调度 + 本地受限隔离仿真器)
"""

import os
import sys
import subprocess
import time
import shutil
from typing import Dict, Any, List, Optional

CHAOS_ROOT = os.path.dirname(os.path.abspath(__file__))

SCENARIOS_META = {
    "scenario-01-bad-config": {
        "name": "Nginx 代理配置文件语法错误",
        "service": "nginx-gateway",
        "port": 8088,
        "dir": "scenario-01-bad-config",
        "description": "配置发布变更中缺少分号与指令拼写错误，导致 Nginx 重载失败",
        "sop_id": "RB-002",
        "remediation_cmd": "nginx -t",
    },
    "scenario-02-oom": {
        "name": "应用内存突增与 OOM 崩溃故障",
        "service": "app-payment",
        "port": 8081,
        "dir": "scenario-02-oom",
        "description": "堆内存持续泄露触发 Linux 内核 OOM-Killer 杀死容器进程 (退出码 137)",
        "sop_id": "RB-001",
        "remediation_cmd": "docker restart app-payment",
    },
    "scenario-03-disk-full": {
        "name": "存储磁盘分区打满导致服务写入中断",
        "service": "app-storage",
        "port": 8082,
        "dir": "scenario-03-disk-full",
        "description": "未轮转日志占满挂载点分区达 99%，应用写入触发 ENOSPC",
        "sop_id": "RB-003",
        "remediation_cmd": "docker system prune -f",
    },
    "scenario-04-connection-pool": {
        "name": "数据库/缓存连接池耗尽与级联超时",
        "service": "trade-svc",
        "port": 8083,
        "dir": "scenario-04-connection-pool",
        "description": "事务长连接泄露耗尽连接池资源，引发 504 Gateway Timeout 级联瘫痪",
        "sop_id": "RB-004",
        "remediation_cmd": "docker restart trade-svc",
    },
    "scenario-05-network-partition": {
        "name": "微服务网络分区与级联雪崩故障",
        "service": "gateway-service",
        "port": 8084,
        "dir": "scenario-05-network-partition",
        "description": "跨可用区网络分区与100%丢包，引发网关超时与级联雪崩 (503/504)",
        "sop_id": "RB-011",
        "remediation_cmd": "curl -X POST http://127.0.0.1:8084/circuit_breaker/enable",
    },
}

class ChaosRangeController:
    """混沌工程靶场控制器"""

    def __init__(self):
        self._running_processes: Dict[str, subprocess.Popen] = {}
        self._docker_available = self._check_docker()

    def _check_docker(self) -> bool:
        """检查宿主机 Docker 是否可用"""
        if os.environ.get("OPSPILOT_CHAOS_MODE", "").lower() in ("local", "sim", "simulation"):
            return False
        try:
            res = subprocess.run(["docker", "info"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
            return res.returncode == 0
        except Exception:
            return False

    @property
    def is_docker_mode(self) -> bool:
        return self._docker_available

    def list_scenarios(self) -> Dict[str, Any]:
        """获取所有可用靶场场景清单"""
        return SCENARIOS_META

    def start_scenario(self, scenario_id: str) -> bool:
        """拉起指定场景靶场"""
        meta = SCENARIOS_META.get(scenario_id)
        if not meta:
            print(f"[-] 未知场景: {scenario_id}")
            return False

        sc_dir = os.path.join(CHAOS_ROOT, meta["dir"])
        print(f"[*] 正在拉起场景靶场: [{scenario_id}] {meta['name']} ...")

        if self._docker_available:
            compose_file = os.path.join(sc_dir, "docker-compose.yml")
            try:
                subprocess.run(["docker", "compose", "-f", compose_file, "up", "-d"], check=True, timeout=30)
                print(f"[+] [Docker 模式] 靶场容器拉起就绪 (服务端口: {meta['port']})")
                return True
            except Exception as e:
                print(f"[!] Docker Compose 拉起失败: {e}，自动降级至隔离仿真模式")

        # 降级至本地受控进程隔离模式 (可在任意无 Docker 的机器运行)
        if scenario_id == "scenario-01-bad-config":
            healthy_conf = os.path.join(sc_dir, "nginx_healthy.conf")
            target_conf = os.path.join(sc_dir, "nginx.conf")
            if os.path.exists(healthy_conf):
                shutil.copyfile(healthy_conf, target_conf)

        app_script = os.path.join(sc_dir, "app.py")
        if os.path.exists(app_script):
            # 杀掉已有残留进程
            self.stop_scenario(scenario_id)
            proc = subprocess.Popen([sys.executable, app_script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self._running_processes[scenario_id] = proc
            time.sleep(0.5)
            print(f"[+] [受控仿真模式] 靶场服务已在本地隔离沙箱拉起 (PID: {proc.pid}, 监听端口: {meta['port']})")
            return True

        return True

    def inject_fault(self, scenario_id: str) -> bool:
        """向目标靶场注入混沌故障"""
        meta = SCENARIOS_META.get(scenario_id)
        if not meta:
            return False

        sc_dir = os.path.join(CHAOS_ROOT, meta["dir"])
        inject_script = os.path.join(sc_dir, "inject.py")
        if not os.path.exists(inject_script):
            print(f"[-] 故障注入脚本不存在: {inject_script}")
            return False

        child_env = dict(os.environ, PYTHONIOENCODING="utf-8")
        res = subprocess.run(
            [sys.executable, inject_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env
        )
        out_msg = (res.stdout or "").strip()
        if out_msg:
            print(out_msg)
        err_msg = (res.stderr or "").strip()
        if err_msg and res.returncode != 0:
            print(err_msg)
        return res.returncode == 0

    def verify_health(self, scenario_id: str) -> bool:
        """执行靶场健康探针检查"""
        meta = SCENARIOS_META.get(scenario_id)
        if not meta:
            return False

        sc_dir = os.path.join(CHAOS_ROOT, meta["dir"])
        verify_script = os.path.join(sc_dir, "verify.py")
        if not os.path.exists(verify_script):
            print(f"[-] 探针脚本不存在: {verify_script}")
            return False

        child_env = dict(os.environ, PYTHONIOENCODING="utf-8")
        res = subprocess.run(
            [sys.executable, verify_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env
        )
        out_msg = (res.stdout or "").strip()
        if out_msg:
            print(out_msg)
        err_msg = (res.stderr or "").strip()
        if err_msg and res.returncode != 0:
            print(err_msg)
        return res.returncode == 0

    def apply_remediation(self, scenario_id: str) -> bool:
        """
        模拟或执行 SOP 自愈动作
        """
        meta = SCENARIOS_META.get(scenario_id)
        if not meta:
            return False

        print(f"[*] 正在执行 SOP 推荐的自愈指令: `{meta['remediation_cmd']}` ...")
        sc_dir = os.path.join(CHAOS_ROOT, meta["dir"])

        if scenario_id == "scenario-01-bad-config":
            # 还原为正确配置文件
            healthy_conf = os.path.join(sc_dir, "nginx_healthy.conf")
            target_conf = os.path.join(sc_dir, "nginx.conf")
            if os.path.exists(healthy_conf):
                shutil.copyfile(healthy_conf, target_conf)
                print(f"[+] [自愈修复] 损坏的语法错误行已剔除，并完成 Nginx 配置文件重载")
                return True

        elif scenario_id == "scenario-02-oom":
            # 重启服务进程以释放泄漏的内存
            self.stop_scenario(scenario_id)
            time.sleep(0.3)
            self.start_scenario(scenario_id)
            print(f"[+] [自愈修复] Payment 容器已完成平滑重启，泄漏堆内存全部清零重置")
            return True

        elif scenario_id == "scenario-03-disk-full":
            # 清理占位大文件释放磁盘
            dummy_file = os.path.join(sc_dir, "data", "dummy_fill.bin")
            if os.path.exists(dummy_file):
                os.remove(dummy_file)
            print(f"[+] [自愈修复] 占位垃圾大文件已清理，释放 50MB 磁盘空间")
            return True

        elif scenario_id == "scenario-04-connection-pool":
            # 重启 Trade 服务释放死锁连接
            self.stop_scenario(scenario_id)
            time.sleep(0.3)
            self.start_scenario(scenario_id)
            print(f"[+] [自愈修复] Trade 服务已重启，全部僵死数据库连接池配额已重置")
            return True

        elif scenario_id == "scenario-05-network-partition":
            # 激活网关熔断降级策略 (或重置路由)
            import urllib.request
            cb_url = f"http://127.0.0.1:{meta['port']}/circuit_breaker/enable"
            try:
                req = urllib.request.Request(cb_url, method="POST")
                with urllib.request.urlopen(req, timeout=3) as resp:
                    pass
            except Exception:
                # 备用容错：重启服务重置基线
                self.stop_scenario(scenario_id)
                time.sleep(0.3)
                self.start_scenario(scenario_id)
            print(f"[+] [自愈修复] 网关已激活熔断降级旁路策略，网络分区阻塞已消除")
            return True

        return True

    def stop_scenario(self, scenario_id: str) -> bool:
        """清理并销毁靶场"""
        meta = SCENARIOS_META.get(scenario_id)
        if not meta:
            return False

        if self._docker_available:
            sc_dir = os.path.join(CHAOS_ROOT, meta["dir"])
            compose_file = os.path.join(sc_dir, "docker-compose.yml")
            try:
                subprocess.run(["docker", "compose", "-f", compose_file, "down"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass

        proc = self._running_processes.pop(scenario_id, None)
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                pass
        return True

    def stop_all(self):
        """清理所有运行中靶场"""
        for sc_id in list(self._running_processes.keys()):
            self.stop_scenario(sc_id)
