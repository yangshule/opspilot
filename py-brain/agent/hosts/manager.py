"""
Linux 主机注册与生命周期管理中枢 (Linux Host Manager)
负责主机元数据持久化、.env 自动加载、短缓存遥测拉取以及强制 AST 审计前置执行。
"""
import os
import json
import time
import uuid
import threading
import logging
from typing import Dict, Any, List, Optional, Callable

import httpx

from agent.hosts.models import (
    LinuxHostConfig,
    LinuxTelemetrySnapshot,
    LinuxCommandResult,
)
from agent.hosts.connector import LinuxSSHConnector

logger = logging.getLogger("ops_linux_manager")
HOSTS_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
HOSTS_DATA_FILE = os.path.join(HOSTS_DATA_DIR, "hosts.json")


class LinuxHostManager:
    """线程安全的 Linux 主机管理单例"""

    _instance: Optional["LinuxHostManager"] = None
    _init_lock = threading.Lock()

    def __init__(self, storage_path: str = HOSTS_DATA_FILE):
        self._lock = threading.RLock()
        self._storage_path = storage_path
        self._connector = LinuxSSHConnector()
        self._hosts: Dict[str, LinuxHostConfig] = {}
        self._active_host_id: Optional[str] = None
        self._telemetry_cache: Dict[str, LinuxTelemetrySnapshot] = {}
        self._telemetry_ttl: float = 4.0
        self._load_from_disk()
        self._load_from_env()

    @classmethod
    def get_instance(cls) -> "LinuxHostManager":
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def _load_from_disk(self) -> None:
        if not os.path.exists(self._storage_path):
            return
        try:
            with open(self._storage_path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            for item in payload.get("hosts", []):
                item.pop("password", None)
                item.pop("has_password", None)
                item.pop("has_key", None)
                cfg = LinuxHostConfig(**item)
                self._hosts[cfg.host_id] = cfg
            active_id = payload.get("active_host_id")
            if active_id and active_id in self._hosts:
                self._active_host_id = active_id
        except Exception as e:
            logger.warning(f"Failed to load hosts from disk: {e}")

    def _save_to_disk(self) -> None:
        try:
            os.makedirs(os.path.dirname(self._storage_path), exist_ok=True)
            data = {
                "active_host_id": self._active_host_id,
                "hosts": [h.to_safe_dict() for h in self._hosts.values()],
            }
            with open(self._storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"Failed to save hosts to disk: {e}")

    def _load_from_env(self) -> None:
        env_ip = os.getenv("LINUX_HOST_IP", "").strip()
        if not env_ip:
            return
        env_id = "linux-env-default"
        existing = self._hosts.get(env_id)
        cfg = LinuxHostConfig(
            host_id=env_id,
            name=os.getenv("LINUX_HOST_NAME", "VM-Default").strip() or "VM-Default",
            ip=env_ip,
            port=int(os.getenv("LINUX_HOST_PORT", "22") or 22),
            username=os.getenv("LINUX_HOST_USER", "root").strip() or "root",
            password=os.getenv("LINUX_HOST_PASSWORD", ""),
            key_path=os.getenv("LINUX_HOST_KEY_PATH", "").strip(),
            connection_mode=os.getenv("LINUX_HOST_MODE", "ssh").strip() or "ssh",
            daemon_port=int(os.getenv("LINUX_DAEMON_PORT", "50051") or 50051),
            status=existing.status if existing else "UNKNOWN",
        )
        self._hosts[env_id] = cfg
        if not self._active_host_id:
            self._active_host_id = env_id

    def list_hosts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [h.to_safe_dict() for h in self._hosts.values()]

    def get_host(self, host_id: str) -> Optional[LinuxHostConfig]:
        with self._lock:
            return self._hosts.get(host_id)

    def get_active_host(self) -> Optional[LinuxHostConfig]:
        with self._lock:
            if self._active_host_id and self._active_host_id in self._hosts:
                return self._hosts[self._active_host_id]
            return None

    def get_active_host_id(self) -> Optional[str]:
        with self._lock:
            return self._active_host_id

    def upsert_host(self, data: Dict[str, Any]) -> LinuxHostConfig:
        with self._lock:
            hid = str(data.get("host_id") or "").strip() or f"linux-{uuid.uuid4().hex[:8]}"
            existing = self._hosts.get(hid)
            password = data.get("password", "")
            if not password and existing is not None:
                password = existing.password
            cfg = LinuxHostConfig(
                host_id=hid,
                name=str(data.get("name") or (existing.name if existing else "Linux-VM")).strip(),
                ip=str(data.get("ip") or (existing.ip if existing else "")).strip(),
                port=int(data.get("port") or (existing.port if existing else 22)),
                username=str(data.get("username") or (existing.username if existing else "root")).strip(),
                password=password,
                key_path=str(data.get("key_path") or (existing.key_path if existing else "")).strip(),
                connection_mode=str(data.get("connection_mode") or (existing.connection_mode if existing else "ssh")).strip(),
                daemon_port=int(data.get("daemon_port") or (existing.daemon_port if existing else 50051)),
                tags=list(data.get("tags") or (existing.tags if existing else [])),
                status=existing.status if existing else "UNKNOWN",
                hostname=existing.hostname if existing else "",
                os_info=existing.os_info if existing else "",
                kernel=existing.kernel if existing else "",
                cpu_cores=existing.cpu_cores if existing else 0,
                mem_total_mb=existing.mem_total_mb if existing else 0.0,
            )
            self._hosts[hid] = cfg
            self._save_to_disk()
            return cfg

    def delete_host(self, host_id: str) -> bool:
        with self._lock:
            if host_id not in self._hosts:
                return False
            del self._hosts[host_id]
            self._telemetry_cache.pop(host_id, None)
            if self._active_host_id == host_id:
                self._active_host_id = None
            self._save_to_disk()
            return True

    def set_active_host(self, host_id: Optional[str]) -> Optional[LinuxHostConfig]:
        with self._lock:
            if not host_id:
                self._active_host_id = None
                self._save_to_disk()
                return None
            if host_id not in self._hosts:
                raise KeyError(f"Host {host_id} not found")
            self._active_host_id = host_id
            self._save_to_disk()
            return self._hosts[host_id]

    def test_host(self, host: LinuxHostConfig) -> Dict[str, Any]:
        if host.connection_mode == "ops_daemon":
            try:
                url = f"http://{host.ip}:{int(host.daemon_port or 50051)}/healthz"
                resp = httpx.get(url, timeout=2.0, trust_env=False)
                ok = resp.status_code == 200
                res = {"connected": ok, "mode": "ops_daemon", "error": "" if ok else f"HTTP {resp.status_code}"}
            except Exception as e:
                res = {"connected": False, "mode": "ops_daemon", "error": str(e)}
        else:
            res = self._connector.test_connection(host)
        with self._lock:
            stored = self._hosts.get(host.host_id)
            if stored:
                if res.get("connected"):
                    stored.status = "ONLINE"
                    stored.hostname = res.get("hostname") or stored.hostname
                    stored.os_info = res.get("os_info") or stored.os_info
                    stored.kernel = res.get("kernel") or stored.kernel
                    stored.cpu_cores = res.get("cpu_cores") or stored.cpu_cores
                    stored.mem_total_mb = res.get("mem_total_mb") or stored.mem_total_mb
                    stored.last_seen = time.time()
                    stored.last_error = ""
                else:
                    stored.status = "OFFLINE"
                    stored.last_error = str(res.get("error", "Connect failed"))
                self._save_to_disk()
        return res

    def get_cached_telemetry(self, host_id: str) -> Optional[LinuxTelemetrySnapshot]:
        with self._lock:
            return self._telemetry_cache.get(host_id)

    def collect_host_telemetry(self, host_id: str, force: bool = False) -> Optional[LinuxTelemetrySnapshot]:
        host = self.get_host(host_id)
        if not host:
            return None
        if not force:
            cached = self.get_cached_telemetry(host_id)
            if cached and (time.time() - cached.collected_at) < self._telemetry_ttl and not cached.error:
                return cached
        snap = self._connector.collect_telemetry(host)
        with self._lock:
            stored = self._hosts.get(host_id)
            if snap.error:
                if stored:
                    stored.status = "ERROR"
                    stored.last_error = snap.error
            else:
                self._telemetry_cache[host_id] = snap
                if stored:
                    stored.status = "ONLINE"
                    stored.hostname = snap.hostname or stored.hostname
                    stored.os_info = snap.os_info or stored.os_info
                    stored.kernel = snap.kernel or stored.kernel
                    stored.cpu_cores = snap.cpu_cores or stored.cpu_cores
                    stored.mem_total_mb = snap.mem_total_mb or stored.mem_total_mb
                    stored.last_seen = time.time()
                    stored.last_error = ""
            self._save_to_disk()
        return snap

    def pull_logs_to_unified_service(
        self, host_id: str, unified_log_service: Any, source: str = "journalctl",
        lines: int = 50, unit: str = "", keyword: str = ""
    ) -> Dict[str, Any]:
        host = self.get_host(host_id)
        if not host:
            return {"success": False, "error": f"Host {host_id} not found", "count": 0}
        entries = self._connector.fetch_logs(host, source=source, lines=lines, unit=unit, keyword=keyword)
        ingested = 0
        for item in entries:
            unified_log_service.ingest_log(
                service=item["service"], level=item["level"], message=item["message"],
                source=item["source"], timestamp=item["timestamp"],
                metadata={"host_id": host.host_id},
            )
            ingested += 1
        return {"success": True, "host_id": host_id, "source": source, "count": ingested, "entries": entries[:20]}

    def execute_audited_command(
        self, host_id: str, command: str, is_dry_run: bool = False,
        timeout: int = 15, audit_fn: Optional[Callable[[str], Any]] = None,
    ) -> LinuxCommandResult:
        cmd = (command or "").strip()
        if not cmd:
            return LinuxCommandResult(host_id=host_id, command=cmd, exit_code=126, blocked_by_audit=True, audit_reason="Empty command")
        # 1. 强制 AST 安全审计前置检查：严禁绕过审计直连 SSH
        if audit_fn is not None:
            level_val, is_blocked, reason, _ = audit_fn(cmd)
            level_str = getattr(level_val, "value", str(level_val))
        else:
            from agent.terminal import terminal_manager
            level_val, is_blocked, reason, _ = terminal_manager.classify_and_audit_command(cmd)
            level_str = level_val.value
        if is_blocked or "LEVEL_4" in level_str.upper() or "DESTRUCTIVE" in level_str.upper() or "DISALLOWED" in level_str.upper():
            return LinuxCommandResult(
                execution_id=f"exec-{uuid.uuid4().hex[:8]}", host_id=host_id, command=cmd,
                exit_code=126, stderr=f"[AST_BLOCKED] {reason or '高危破坏性命令被静态安全审计拦截'}",
                blocked_by_audit=True, audit_reason=reason or "高危破坏性命令被静态安全审计拦截",
                command_level=level_str, mode="audit_blocked",
            )
        host = self.get_host(host_id)
        if not host:
            return LinuxCommandResult(host_id=host_id, command=cmd, exit_code=1, stderr=f"Linux host {host_id} not found", command_level=level_str)
        if is_dry_run:
            return LinuxCommandResult(
                execution_id=f"dry-{uuid.uuid4().hex[:8]}", host_id=host_id, command=cmd,
                exit_code=0, stdout=f"[Dry-Run OK] Command passed AST audit ({level_str})",
                command_level=level_str, mode=host.connection_mode,
            )
        try:
            if host.connection_mode == "ops_daemon":
                resp = httpx.post(f"http://{host.ip}:{int(host.daemon_port or 50051)}/api/v1/execute",
                                  json={"execution_id": f"rem-{uuid.uuid4().hex[:8]}", "command": cmd, "timeout_seconds": timeout, "is_dry_run": False},
                                  timeout=float(timeout) + 5.0, trust_env=False)
                resp.raise_for_status()
                d = resp.json()
                return LinuxCommandResult(
                    host_id=host_id, command=cmd, mode="ops_daemon",
                    execution_id=str(d.get("execution_id") or ""), stdout=str(d.get("stdout") or ""),
                    stderr=str(d.get("stderr") or ""), audit_reason=str(d.get("audit_reason") or ""),
                    command_level=str(d.get("command_level") or ""),
                    exit_code=int(d.get("exit_code") or 0), duration_ms=int(d.get("duration_ms") or 0),
                    blocked_by_audit=bool(d.get("blocked_by_audit", False)),
                )
            ssh_res = self._connector.exec_command(host, cmd, timeout=timeout)
            return LinuxCommandResult(
                execution_id=f"ssh-{uuid.uuid4().hex[:8]}", host_id=host_id, command=cmd,
                exit_code=ssh_res["exit_code"], stdout=ssh_res["stdout"], stderr=ssh_res["stderr"],
                duration_ms=ssh_res["duration_ms"], command_level=level_str, mode="ssh",
            )
        except Exception as e:
            return LinuxCommandResult(
                execution_id=f"err-{uuid.uuid4().hex[:8]}", host_id=host_id, command=cmd,
                exit_code=255, stderr=f"[LINUX_EXEC_ERROR] {e}", command_level=level_str, mode=host.connection_mode,
            )


linux_host_manager = LinuxHostManager.get_instance()
