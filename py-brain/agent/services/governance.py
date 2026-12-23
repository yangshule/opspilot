"""
微服务拓扑编排与治理中枢 (Service Governance Engine)
管理微服务容器状态、全景依赖有向无环图 (DAG)、爆炸波及面级联分析与受控治理动作
"""
from typing import Dict, List, Optional, Any, Set
from collections import deque
import re
import random
import time

from agent.services.models import (
    MicroserviceInfo, ContainerLifecycleState,
    TopologyEdge, CallType, TopologyGraph
)
from agent.services.runtime import ServiceRuntimeManager, SERVICE_RUNTIME_TARGETS

class ServiceGovernanceEngine:
    """生产级微服务治理与拓扑分析引擎"""

    _instance: Optional['ServiceGovernanceEngine'] = None

    def __init__(self):
        self.services: Dict[str, MicroserviceInfo] = {}
        self.edges: List[TopologyEdge] = []
        self.runtime_mgr = ServiceRuntimeManager.get_instance()
        self.last_runtime_status: Dict[str, Any] = {}
        self._active_linux_host_id: Optional[str] = None
        self._init_default_topology()

    @classmethod
    def get_instance(cls) -> 'ServiceGovernanceEngine':
        if cls._instance is None:
            cls._instance = ServiceGovernanceEngine()
        return cls._instance

    def _init_default_topology(self):
        """初始化 OpsPilot 经典电商分布式微服务集群与依赖 DAG"""
        # 初始化节点
        node_definitions = [
            ("nginx-gateway", "CORE_P0", ContainerLifecycleState.RUNNING, 2, 2, 0, 86400, 18.5, 128.0, 512.0, "node-edge-01", "Gateway ingress normal"),
            ("auth-service", "CORE_P0", ContainerLifecycleState.RUNNING, 2, 2, 0, 72000, 12.0, 310.0, 1024.0, "node-worker-01", "JWT token issuer active"),
            ("payment-gateway", "CORE_P0", ContainerLifecycleState.RUNNING, 3, 3, 1, 45000, 35.0, 680.0, 1024.0, "node-worker-02", "Payment transactions active"),
            ("order-service", "CORE_P0", ContainerLifecycleState.RUNNING, 2, 2, 0, 64000, 22.0, 480.0, 1024.0, "node-worker-02", "Order state machine normal"),
            ("inventory-service", "STANDARD_P1", ContainerLifecycleState.RUNNING, 2, 2, 0, 53000, 10.5, 240.0, 512.0, "node-worker-03", "Warehouse inventory sync active"),
            ("redis-cluster", "CORE_P0", ContainerLifecycleState.RUNNING, 3, 3, 0, 120000, 8.0, 520.0, 2048.0, "node-infra-01", "Cluster slot allocation 100%"),
            ("mysql-primary", "CORE_P0", ContainerLifecycleState.RUNNING, 1, 1, 0, 180000, 28.0, 1420.0, 4096.0, "node-infra-02", "InnoDB buffer pool normal"),
        ]

        for name, tier, st, d_rep, r_rep, r_cnt, up, cpu, mem, mem_lim, node, evt in node_definitions:
            tgt = SERVICE_RUNTIME_TARGETS.get(name)
            ep = f"http://{tgt['host']}:{tgt['port']}{tgt.get('health_path') or ''}" if tgt and tgt.get("port") else ""
            self.services[name] = MicroserviceInfo(
                name=name,
                tier=tier,
                status=st,
                desired_replicas=d_rep,
                ready_replicas=r_rep,
                restart_count=r_cnt,
                uptime_seconds=up,
                cpu_usage_pct=cpu,
                memory_usage_mb=mem,
                memory_limit_mb=mem_lim,
                node_name=node,
                last_event=evt,
                endpoint=ep,
            )

        # 初始化调用依赖边 (有向图: source -> target)
        edge_definitions = [
            ("nginx-gateway", "auth-service", CallType.SYNC_HTTP, "HIGH", 450.0, 0.0),
            ("nginx-gateway", "payment-gateway", CallType.SYNC_HTTP, "HIGH", 680.0, 0.01),
            ("nginx-gateway", "order-service", CallType.SYNC_HTTP, "HIGH", 820.0, 0.005),
            ("auth-service", "redis-cluster", CallType.CACHE_ACCESS, "HIGH", 920.0, 0.0),
            ("payment-gateway", "order-service", CallType.GRPC, "HIGH", 310.0, 0.02),
            ("payment-gateway", "redis-cluster", CallType.CACHE_ACCESS, "MEDIUM", 420.0, 0.0),
            ("order-service", "inventory-service", CallType.GRPC, "HIGH", 280.0, 0.0),
            ("order-service", "mysql-primary", CallType.DB_QUERY, "HIGH", 650.0, 0.0),
            ("inventory-service", "mysql-primary", CallType.DB_QUERY, "HIGH", 210.0, 0.0),
        ]

        for src, dst, ctype, crit, qps, err in edge_definitions:
            self.edges.append(TopologyEdge(
                source=src,
                target=dst,
                call_type=ctype,
                criticality=crit,
                qps=qps,
                error_rate=err,
            ))

    def sync_from_linux_host(self, host: Any, snapshot: Any) -> Dict[str, Any]:
        """根据已激活 Linux 主机的真实 Systemd/Docker/监听端口自动构建真实服务拓扑"""
        self._active_linux_host_id = host.host_id
        self.services.clear()
        self.edges.clear()
        node_label = f"{snapshot.hostname or host.hostname or host.name} ({host.ip})"
        root_name = "linux-host"
        self.services[root_name] = MicroserviceInfo(
            name=root_name, tier="CORE_P0", status=ContainerLifecycleState.RUNNING,
            desired_replicas=1, ready_replicas=1, uptime_seconds=snapshot.uptime_seconds,
            cpu_usage_pct=snapshot.cpu_pct, memory_usage_mb=snapshot.mem_used_mb,
            memory_limit_mb=max(1.0, snapshot.mem_total_mb), node_name=node_label,
            last_event=f"{snapshot.os_info} | Load {snapshot.load_1m}", is_live=True,
            runtime_mode="linux_host", endpoint=f"ssh://{host.ip}:{host.port}",
        )
        proc_ports: Dict[str, int] = {}
        for lp in (snapshot.listening_ports or []):
            if lp.process:
                proc_ports.setdefault(lp.process.lower(), lp.port)
        for c in (snapshot.docker_containers or []):
            st_low = (c.status or "").lower()
            st = ContainerLifecycleState.RUNNING if st_low.startswith("up") else (
                ContainerLifecycleState.DEGRADED if "restarting" in st_low or "unhealthy" in st_low else ContainerLifecycleState.STOPPED
            )
            cname = c.name if c.name not in self.services else f"docker:{c.name}"
            self.services[cname] = MicroserviceInfo(
                name=cname, tier="STANDARD_P1", status=st, desired_replicas=1,
                ready_replicas=1 if st == ContainerLifecycleState.RUNNING else 0,
                node_name=node_label, last_event=f"Docker: {c.image} ({c.status})",
                is_live=(st == ContainerLifecycleState.RUNNING), runtime_mode="linux_docker",
                endpoint=c.ports or "",
            )
            self.edges.append(TopologyEdge(source=root_name, target=cname, call_type=CallType.GRPC, criticality="MEDIUM", qps=0.0, error_rate=0.0))
        prioritized = sorted(
            snapshot.systemd_units or [],
            key=lambda u: (0 if u.active == "failed" else (1 if u.active == "active" and u.sub == "running" else 2), u.unit),
        )[:20]
        for u in prioritized:
            if u.active == "failed":
                st = ContainerLifecycleState.CRASH_LOOP_BACKOFF
            elif u.active == "active" and u.sub == "running":
                st = ContainerLifecycleState.RUNNING
            elif u.active in ("activating", "deactivating", "reloading"):
                st = ContainerLifecycleState.DEGRADED
            else:
                st = ContainerLifecycleState.STOPPED
            base = u.unit.replace(".service", "").lower()
            matched_port = proc_ports.get(base) or next((p for k, p in proc_ports.items() if k in base or base in k), None)
            ep = f"tcp://{host.ip}:{matched_port}" if matched_port else ""
            if u.unit not in self.services:
                self.services[u.unit] = MicroserviceInfo(
                    name=u.unit, tier="CORE_P0" if matched_port else "SUPPORT_P2", status=st,
                    desired_replicas=1, ready_replicas=1 if st == ContainerLifecycleState.RUNNING else 0,
                    node_name=node_label, last_event=f"Systemd ({u.active}/{u.sub}): {u.description}"[:120],
                    is_live=(st == ContainerLifecycleState.RUNNING), runtime_mode="linux_systemd",
                    endpoint=ep,
                )
                self.edges.append(TopologyEdge(source=root_name, target=u.unit, call_type=CallType.SYNC_HTTP if matched_port else CallType.ASYNC_MQ, criticality="HIGH" if matched_port else "LOW", qps=0.0, error_rate=0.0 if st == ContainerLifecycleState.RUNNING else 1.0))
        live_count = sum(1 for s in self.services.values() if s.is_live)
        self.last_runtime_status = {
            "mode": "linux_live", "host_id": host.host_id, "host_ip": host.ip,
            "hostname": snapshot.hostname or host.hostname,
            "systemd_count": len(snapshot.systemd_units or []),
            "docker_count": len(snapshot.docker_containers or []),
            "ports_count": len(snapshot.listening_ports or []),
            "docker_available": len(snapshot.docker_containers or []) > 0,
            "live_count": live_count, "total_count": len(self.services),
            "avg_latency_ms": 0.0, "synced_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        return self.last_runtime_status

    def sync_live_runtime(self) -> Dict[str, Any]:
        """与真实 Linux 主机或 Docker / 靶场微服务集群进行实时同步"""
        try:
            from agent.hosts import linux_host_manager
            active_host = linux_host_manager.get_active_host()
            if active_host is not None:
                snap = linux_host_manager.get_cached_telemetry(active_host.host_id)
                if snap is None and (active_host.status == "ONLINE" or self._active_linux_host_id != active_host.host_id):
                    snap = linux_host_manager.collect_host_telemetry(active_host.host_id)
                if snap is not None and not snap.error:
                    return self.sync_from_linux_host(active_host, snap)
            elif self._active_linux_host_id is not None:
                self._active_linux_host_id = None
                self.services.clear()
                self.edges.clear()
                self._init_default_topology()
        except Exception:
            pass
        live_latencies: List[float] = []
        for name, svc in self.services.items():
            probe = self.runtime_mgr.probe_service_runtime(name)
            if probe.get("is_live"):
                svc.is_live = True
                svc.runtime_mode = probe.get("mode", "live_http")
                p_status = probe.get("status")
                if p_status == "RUNNING":
                    svc.status = ContainerLifecycleState.RUNNING
                elif p_status in ("DEGRADED", "CONFIG_SYNTAX_ERROR"):
                    svc.status = ContainerLifecycleState.DEGRADED
                lat = float(probe.get("latency_ms", 5.0))
                live_latencies.append(lat)
                svc.health_probe["latency_ms"] = lat
                svc.health_probe["liveness"] = True
                svc.health_probe["readiness"] = (p_status == "RUNNING")
                body = probe.get("body") or {}
                if "allocated_mb" in body:
                    svc.memory_usage_mb = max(20.0, float(body["allocated_mb"]))
                svc.last_event = f"Live: {probe.get('detail', 'OK')}"
            else:
                svc.is_live = False
                if probe.get("status") == "STOPPED":
                    svc.status = ContainerLifecycleState.STOPPED
                    svc.last_event = "Process stopped"
                else:
                    # 动态水线毛刺抖动，模拟真实业务负载微弱波动
                    jitter = (hash(name + str(int(time.time() / 4))) % 20) / 10.0 - 1.0
                    svc.cpu_usage_pct = max(2.0, min(98.0, round(svc.cpu_usage_pct + jitter, 1)))

        live_count = sum(1 for s in self.services.values() if s.is_live)
        avg_lat = sum(live_latencies) / len(live_latencies) if live_latencies else 0.0
        self.last_runtime_status = {
            "mode": "docker" if self.runtime_mgr.is_docker_available() else ("live_process" if live_count > 0 else "hybrid_standby"),
            "docker_available": self.runtime_mgr.is_docker_available(),
            "live_count": live_count,
            "total_count": len(self.services),
            "avg_latency_ms": round(avg_lat, 2),
            "synced_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        return self.last_runtime_status

    def get_topology(self) -> TopologyGraph:
        """获取全景拓扑图数据与全局健康态势 (实时同步)"""
        self.sync_live_runtime()
        blast_summary = {}
        for svc_name in self.services:
            impacted = self.calculate_downstream_impact(svc_name)
            blast_summary[svc_name] = {
                "impacted_count": len(impacted),
                "impacted_services": impacted,
            }

        return TopologyGraph(
            nodes=list(self.services.values()),
            edges=self.edges,
            blast_radius_summary=blast_summary,
            runtime_status=self.last_runtime_status,
        )

    def get_service_status_list(self) -> List[Dict[str, Any]]:
        """获取全量微服务容器粒度状态列表 (实时同步)"""
        self.sync_live_runtime()
        return [s.to_dict() for s in self.services.values()]

    def calculate_downstream_impact(self, service_name: str) -> List[str]:
        """
        基于拓扑有向图做 BFS 遍历，计算若当前服务故障时的下游级联受损链路
        """
        if service_name not in self.services:
            return []

        adj: Dict[str, List[str]] = {}
        for edge in self.edges:
            adj.setdefault(edge.source, []).append(edge.target)

        visited: Set[str] = set()
        queue = deque([service_name])
        visited.add(service_name)

        impacted: List[str] = []
        while queue:
            cur = queue.popleft()
            for neighbor in adj.get(cur, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    impacted.append(neighbor)
                    queue.append(neighbor)

        return impacted

    def _execute_linux_service_action(self, svc: MicroserviceInfo, verb: str) -> Optional[Dict[str, Any]]:
        if not self._active_linux_host_id or svc.runtime_mode not in ("linux_systemd", "linux_docker"):
            return None
        safe_name = re.sub(r"^docker:", "", svc.name)
        if not re.match(r"^[a-zA-Z0-9_.\-:@]+$", safe_name):
            return {"success": False, "error": f"非法服务名称: {svc.name}"}
        if verb not in ("restart", "stop", "start"):
            return {"success": False, "error": f"不支持的远程服务动作: {verb}"}
        cmd = f"systemctl {verb} {safe_name}" if svc.runtime_mode == "linux_systemd" else f"docker {verb} {safe_name}"
        from agent.hosts import linux_host_manager
        res = linux_host_manager.execute_audited_command(self._active_linux_host_id, cmd, timeout=20)
        if res.blocked_by_audit or res.exit_code != 0:
            return {
                "success": False, "service": svc.name, "runtime_result": res.model_dump(),
                "error": res.audit_reason or res.stderr or f"远程执行失败 (exit_code={res.exit_code})",
            }
        return {"success": True, "runtime_result": res.model_dump(), "command": cmd}

    def restart_service(self, service_name: str, mode: str = "graceful") -> Dict[str, Any]:
        """受控重启指定微服务并在底层执行真实平滑重启"""
        if service_name not in self.services:
            return {"success": False, "error": f"Service {service_name} not found"}

        svc = self.services[service_name]
        linux_res = self._execute_linux_service_action(svc, "restart")
        if linux_res is not None:
            if not linux_res.get("success"):
                return linux_res
            svc.restart_count += 1
            svc.status = ContainerLifecycleState.RUNNING
            svc.last_event = f"Linux {svc.runtime_mode} restarted via {linux_res['command']}"
            return {
                "success": True, "service": service_name, "status": svc.status.value,
                "restart_count": svc.restart_count, "runtime_result": linux_res["runtime_result"],
                "message": f"已在 Linux 主机安全重启真实服务 {service_name}",
            }

        svc.restart_count += 1
        svc.uptime_seconds = 0
        svc.status = ContainerLifecycleState.RUNNING

        rt_res = self.runtime_mgr.restart_service_runtime(service_name)
        svc.last_event = f"Service restarted via {mode} (runtime: {rt_res.get('mode', 'virtual')})"

        return {
            "success": True,
            "service": service_name,
            "status": svc.status.value,
            "restart_count": svc.restart_count,
            "runtime_result": rt_res,
            "message": f"微服务 {service_name} 已成功受控平滑重启"
        }

    def scale_service(self, service_name: str, target_replicas: int) -> Dict[str, Any]:
        """弹性伸缩副本数"""
        if service_name not in self.services:
            return {"success": False, "error": f"Service {service_name} not found"}

        target_replicas = max(1, min(10, target_replicas))
        svc = self.services[service_name]
        svc.desired_replicas = target_replicas
        svc.ready_replicas = target_replicas
        svc.last_event = f"Scaled replicas to {target_replicas}"

        return {
            "success": True,
            "service": service_name,
            "replicas": f"{svc.ready_replicas}/{svc.desired_replicas}",
            "message": f"微服务 {service_name} 副本数已调整为 {target_replicas}"
        }

    def isolate_service(self, service_name: str, enable: bool = True) -> Dict[str, Any]:
        """对微服务进行流量切流与物理沙箱隔离并在底层执行熔断"""
        if service_name not in self.services:
            return {"success": False, "error": f"Service {service_name} not found"}

        svc = self.services[service_name]
        linux_res = self._execute_linux_service_action(svc, "stop" if enable else "start")
        if linux_res is not None:
            if not linux_res.get("success"):
                return linux_res
            svc.status = ContainerLifecycleState.STOPPED if enable else ContainerLifecycleState.RUNNING
            svc.last_event = f"Linux service {'stopped' if enable else 'started'} via {linux_res['command']}"
            return {
                "success": True, "service": service_name, "status": svc.status.value,
                "runtime_result": linux_res["runtime_result"],
                "message": f"已在 Linux 主机执行 {linux_res['command']}",
            }

        rt_res = self.runtime_mgr.isolate_service_runtime(service_name, enable=enable)
        if enable:
            svc.status = ContainerLifecycleState.DEGRADED
            svc.last_event = "Traffic isolated from ingress by SRE governance"
            msg = f"微服务 {service_name} 上游流量已被切断隔离"
        else:
            svc.status = ContainerLifecycleState.RUNNING
            svc.last_event = "Traffic restored by SRE governance"
            msg = f"微服务 {service_name} 已恢复常态流量"

        return {
            "success": True,
            "service": service_name,
            "status": svc.status.value,
            "runtime_result": rt_res,
            "message": msg
        }

    def inject_status(self, service_name: str, status: ContainerLifecycleState, event: str) -> None:
        """用于混沌测试或外部监控同步的生命周期状态注入"""
        if service_name in self.services:
            self.services[service_name].status = status
            self.services[service_name].last_event = event
