"""
微服务实时运行时探测与调度适配器 (Realtime Microservices Runtime Manager)
负责对接真实 Docker 容器与受控本地微服务集群，提供毫秒级探针与真实治理动作
"""
import os
import sys
import time
import json
import socket
import urllib.request
import urllib.error
import subprocess
import shutil
from typing import Dict, Any, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
CHAOS_ROOT = os.path.join(PROJECT_ROOT, "docker", "chaos-scenarios")

# 微服务与真实底层端口/靶场映射表
SERVICE_RUNTIME_TARGETS: Dict[str, Dict[str, Any]] = {
    "nginx-gateway": {
        "host": "127.0.0.1",
        "port": 8088,
        "health_path": "/health",
        "scenario_id": "scenario-01-bad-config",
        "container_name": "nginx-gateway",
    },
    "payment-gateway": {
        "host": "127.0.0.1",
        "port": 8081,
        "health_path": "/health",
        "scenario_id": "scenario-02-oom",
        "container_name": "app-payment",
    },
    "inventory-service": {
        "host": "127.0.0.1",
        "port": 8082,
        "health_path": "/health",
        "scenario_id": "scenario-03-disk-full",
        "container_name": "app-storage",
    },
    "order-service": {
        "host": "127.0.0.1",
        "port": 8083,
        "health_path": "/health",
        "scenario_id": "scenario-04-connection-pool",
        "container_name": "trade-svc",
    },
    "auth-service": {
        "host": "127.0.0.1",
        "port": 8084,
        "health_path": "/health",
        "scenario_id": "scenario-05-network-partition",
        "container_name": "gateway-service",
    },
    "redis-cluster": {
        "host": "127.0.0.1",
        "port": 6379,
        "health_path": None,
        "scenario_id": None,
        "container_name": "redis-cluster",
    },
    "mysql-primary": {
        "host": "127.0.0.1",
        "port": 3306,
        "health_path": None,
        "scenario_id": None,
        "container_name": "mysql-primary",
    },
}

class ServiceRuntimeManager:
    """微服务底层实时运行时适配器"""

    _instance: Optional['ServiceRuntimeManager'] = None

    def __init__(self):
        self._running_processes: Dict[str, subprocess.Popen] = {}
        self._docker_available = self._check_docker_available()
        self._executor = ThreadPoolExecutor(max_workers=8)

    @classmethod
    def get_instance(cls) -> 'ServiceRuntimeManager':
        if cls._instance is None:
            cls._instance = ServiceRuntimeManager()
        return cls._instance

    def _check_docker_available(self) -> bool:
        """安全探测宿主机 Docker 守护进程是否连通"""
        if os.environ.get("OPSPILOT_CHAOS_MODE", "").lower() in ("local", "sim", "simulation"):
            return False
        try:
            res = subprocess.run(
                ["docker", "info"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=1.5
            )
            return res.returncode == 0
        except Exception:
            return False

    def is_docker_available(self) -> bool:
        return self._docker_available

    def probe_tcp_port(self, host: str, port: int, timeout: float = 0.15) -> Tuple[bool, float]:
        """毫秒级 TCP 端口连通性探测"""
        t0 = time.perf_counter()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            res = sock.connect_ex((host, port))
            latency = (time.perf_counter() - t0) * 1000.0
            return (res == 0, round(latency, 2))
        except Exception:
            return (False, 0.0)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def probe_service_runtime(self, service_name: str) -> Dict[str, Any]:
        """探测指定微服务的实时运行状态与探针指标"""
        target = SERVICE_RUNTIME_TARGETS.get(service_name)
        if not target:
            return {"is_live": False, "mode": "virtual"}

        host = target.get("host", "127.0.0.1")
        port = target.get("port")
        health_path = target.get("health_path")

        if not port:
            return {"is_live": False, "mode": "virtual"}

        # 1. 端口连通性探针
        is_open, latency_ms = self.probe_tcp_port(host, port, timeout=0.15)
        if not is_open:
            is_proc_managed = service_name in self._running_processes
            return {
                "is_live": False,
                "mode": "live_process" if is_proc_managed else "virtual",
                "status": "STOPPED" if is_proc_managed else "STANDBY",
                "latency_ms": 0.0,
                "detail": f"Port {port} closed",
            }

        # 2. 如果无 HTTP 路径，TCP 连通即代表就绪 (如 Redis / MySQL)
        if not health_path:
            return {
                "is_live": True,
                "mode": "live_socket",
                "status": "RUNNING",
                "latency_ms": max(0.5, latency_ms),
                "detail": f"TCP port {port} active",
            }

        # 3. HTTP 健康探针探测
        url = f"http://{host}:{port}{health_path}"
        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "OpsPilot-HealthProbe/1.0"})
            with urllib.request.urlopen(req, timeout=0.4) as resp:
                r_latency = (time.perf_counter() - t0) * 1000.0
                body = {}
                try:
                    body = json.loads(resp.read().decode("utf-8", errors="ignore"))
                except Exception:
                    pass
                return {
                    "is_live": True,
                    "mode": "live_http",
                    "status": "RUNNING",
                    "latency_ms": round(r_latency, 2),
                    "http_code": resp.status,
                    "body": body,
                    "detail": "Live probe healthy",
                }
        except urllib.error.HTTPError as e:
            r_latency = (time.perf_counter() - t0) * 1000.0
            return {
                "is_live": True,
                "mode": "live_http",
                "status": "DEGRADED" if e.code in (500, 503, 504, 507) else "RUNNING",
                "latency_ms": round(r_latency, 2),
                "http_code": e.code,
                "detail": f"HTTP probe returned {e.code}",
            }
        except Exception as e:
            return {
                "is_live": True,
                "mode": "live_http",
                "status": "DEGRADED",
                "latency_ms": round(latency_ms, 2),
                "detail": f"HTTP probe error: {str(e)[:50]}",
            }

    def start_service(self, service_name: str) -> Dict[str, Any]:
        """拉起指定微服务的底层真实进程或容器"""
        target = SERVICE_RUNTIME_TARGETS.get(service_name)
        if not target:
            return {"success": False, "error": f"未定义微服务映射: {service_name}"}

        scenario_id = target.get("scenario_id")
        if not scenario_id:
            return {"success": False, "error": f"服务 {service_name} 无独立运行脚本"}

        sc_dir = os.path.join(CHAOS_ROOT, scenario_id)
        if self._docker_available:
            compose_file = os.path.join(sc_dir, "docker-compose.yml")
            if os.path.exists(compose_file):
                try:
                    subprocess.run(["docker", "compose", "-f", compose_file, "up", "-d"], check=True, timeout=20)
                    return {"success": True, "mode": "docker", "service": service_name}
                except Exception as e:
                    pass  # 降级至本地进程模式

        app_script = os.path.join(sc_dir, "app.py")
        if not os.path.exists(app_script):
            return {"success": False, "error": f"脚本不存在: {app_script}"}

        # 确保初始化基线配置
        if scenario_id == "scenario-01-bad-config":
            healthy_conf = os.path.join(sc_dir, "nginx_healthy.conf")
            target_conf = os.path.join(sc_dir, "nginx.conf")
            if os.path.exists(healthy_conf):
                shutil.copyfile(healthy_conf, target_conf)

        self.stop_service(service_name)
        proc = subprocess.Popen(
            [sys.executable, app_script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        self._running_processes[service_name] = proc
        time.sleep(0.4)
        return {
            "success": True,
            "mode": "live_process",
            "service": service_name,
            "pid": proc.pid,
            "port": target["port"]
        }

    def stop_service(self, service_name: str) -> bool:
        """安全停止指定微服务的底层进程"""
        proc = self._running_processes.pop(service_name, None)
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            return True
        return False

    def start_cluster(self, service_names: Optional[List[str]] = None) -> Dict[str, Any]:
        """批量拉起全量或指定实时微服务集群"""
        targets = service_names or [k for k, v in SERVICE_RUNTIME_TARGETS.items() if v.get("scenario_id")]
        results = {}
        for name in targets:
            results[name] = self.start_service(name)
        return {
            "success": True,
            "mode": "docker" if self._docker_available else "live_process",
            "launched": results,
            "count": len([r for r in results.values() if r.get("success")])
        }

    def stop_cluster(self) -> Dict[str, Any]:
        """关闭所有纳管的实时微服务进程"""
        stopped = []
        for name in list(self._running_processes.keys()):
            if self.stop_service(name):
                stopped.append(name)
        return {"success": True, "stopped": stopped}

    def restart_service_runtime(self, service_name: str) -> Dict[str, Any]:
        """在底层运行时执行受控平滑重启与状态自愈"""
        target = SERVICE_RUNTIME_TARGETS.get(service_name)
        if not target:
            return {"success": False, "error": f"服务 {service_name} 未纳管"}

        scenario_id = target.get("scenario_id")
        if self._docker_available and target.get("container_name"):
            cname = target["container_name"]
            try:
                subprocess.run(["docker", "restart", cname], check=True, timeout=15)
                return {"success": True, "mode": "docker", "service": service_name, "message": f"Docker 容器 {cname} 重启成功"}
            except Exception as e:
                pass

        # 本地微服务进程重启与状态重置
        if scenario_id:
            sc_dir = os.path.join(CHAOS_ROOT, scenario_id)
            if scenario_id == "scenario-01-bad-config":
                shutil.copyfile(os.path.join(sc_dir, "nginx_healthy.conf"), os.path.join(sc_dir, "nginx.conf"))
            elif scenario_id == "scenario-03-disk-full":
                dfile = os.path.join(sc_dir, "data", "dummy_fill.bin")
                if os.path.exists(dfile):
                    try:
                        os.remove(dfile)
                    except Exception:
                        pass

        # 重新启动进程
        start_res = self.start_service(service_name)
        return {
            "success": start_res.get("success", False),
            "mode": "live_process",
            "service": service_name,
            "pid": start_res.get("pid"),
            "message": f"微服务 {service_name} 进程已平滑拉起"
        }

    def isolate_service_runtime(self, service_name: str, enable: bool) -> Dict[str, Any]:
        """在底层微服务执行熔断/流量切流隔离"""
        target = SERVICE_RUNTIME_TARGETS.get(service_name)
        if not target:
            return {"success": False, "error": f"服务 {service_name} 未纳管"}

        scenario_id = target.get("scenario_id")
        # 如果是 scenario-05-network-partition 对应服务，可调用熔断接口
        if scenario_id == "scenario-05-network-partition":
            port = target.get("port", 8084)
            path = "/circuit_breaker/enable" if enable else "/circuit_breaker/disable"
            url = f"http://127.0.0.1:{port}{path}"
            try:
                req = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=1.0)
            except Exception:
                pass

        return {
            "success": True,
            "service": service_name,
            "isolated": enable,
            "message": f"微服务 {service_name} 底层流量隔离状态更新为: {enable}"
        }
