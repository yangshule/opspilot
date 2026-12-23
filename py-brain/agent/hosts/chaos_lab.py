"""
Linux 虚拟机参数化混沌实验室 (Linux Chaos Engineering Lab)
支持 CPU 压测、安全内存水位演练、/tmp 临时磁盘占位与非核心服务受控停止。
所有指令均强制 TTL 自动恢复、核心系统服务保护以及 Go/AST 前置安全审计。
"""
import json
import os
import re
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

PROTECTED_SERVICES = frozenset({
    "ssh", "sshd", "systemd-journald", "systemd-udevd", "systemd-logind",
    "systemd-networkd", "networkmanager", "networking", "dbus", "docker",
    "containerd", "ops-daemon", "init", "rsyslog", "cron",
})

CHAOS_TEMPLATES_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "chaos_templates.json"
)
_UNIT_RE = re.compile(r"^[a-zA-Z0-9_.\-@]+$")


def build_chaos_commands(fault_type: str, exp_id: str, params: Dict[str, Any], host: Any) -> Tuple[str, str, Dict[str, Any]]:
    """构建带 TTL 自动恢复与一键止损命令的参数化混沌实验原语"""
    ftype = (fault_type or "cpu_stress").strip().lower()
    ttl = max(10, min(300, int(params.get("duration_sec") or 45)))
    safe_id = re.sub(r"[^a-zA-Z0-9_\-]", "", exp_id)[:20] or "exp01"
    tag = f"opspilot_chaos_{safe_id}"

    if ftype == "cpu_stress":
        workers = max(1, min(16, int(params.get("workers") or 4)))
        inject_cmd = (
            f"sh -c 'i=0; while [ $i -lt {workers} ]; do "
            f"nohup python3 -c \"# {tag}\nimport time\nt=time.time()+{ttl};x=1\nwhile time.time()<t: x=(x*3+7)&0xffff\" "
            f">/dev/null 2>&1 & i=$((i+1)); done' && echo STARTED:{tag}"
        )
        recover_cmd = f"pkill -TERM -f {tag} 2>/dev/null || true"
        return inject_cmd, recover_cmd, {"workers": workers, "duration_sec": ttl}

    if ftype == "mem_pressure":
        mem_cap = 8192
        host_mem = float(getattr(host, "mem_total_mb", 0) or 0)
        if host_mem > 0:
            mem_cap = max(128, min(8192, int(host_mem * 0.75)))
        size_mb = max(64, min(mem_cap, int(params.get("size_mb") or 1536)))
        inject_cmd = (
            f"nohup python3 -c '# {tag}\nimport time\nchunks=[bytearray(b\"\\x5a\"*1048576) for _ in range({size_mb})]\ntime.sleep({ttl})' "
            f">/dev/null 2>&1 & echo STARTED:{tag}"
        )
        recover_cmd = f"pkill -TERM -f {tag} 2>/dev/null || true"
        return inject_cmd, recover_cmd, {"size_mb": size_mb, "duration_sec": ttl}

    if ftype == "combo_stress":
        workers = max(1, min(16, int(params.get("workers") or 4)))
        mem_cap = 8192
        host_mem = float(getattr(host, "mem_total_mb", 0) or 0)
        if host_mem > 0:
            mem_cap = max(128, min(8192, int(host_mem * 0.75)))
        size_mb = max(64, min(mem_cap, int(params.get("size_mb") or 1536)))
        inject_cmd = (
            f"sh -c 'i=0; while [ $i -lt {workers} ]; do "
            f"nohup python3 -c \"# {tag}\nimport time\nt=time.time()+{ttl};x=1\nwhile time.time()<t: x=(x*3+7)&0xffff\" >/dev/null 2>&1 & "
            f"i=$((i+1)); done' && "
            f"nohup python3 -c '# {tag}\nimport time\nchunks=[bytearray(b\"\\x5a\"*1048576) for _ in range({size_mb})]\ntime.sleep({ttl})' "
            f">/dev/null 2>&1 & echo STARTED:{tag}"
        )
        recover_cmd = f"pkill -TERM -f {tag} 2>/dev/null || true"
        return inject_cmd, recover_cmd, {"workers": workers, "size_mb": size_mb, "duration_sec": ttl}

    if ftype == "disk_fill":
        size_mb = max(10, min(10240, int(params.get("size_mb") or 1024)))
        tmp_file = f"/tmp/{tag}.tmp"
        inject_cmd = (
            f"fallocate -l {size_mb}M {tmp_file} 2>/dev/null || python3 -c 'with open(\"{tmp_file}\",\"wb\") as f: f.truncate({size_mb}*1024*1024)' && "
            f"nohup sh -c 'sleep {ttl}; unlink {tmp_file} 2>/dev/null || true' >/dev/null 2>&1 & echo STARTED:{tag}"
        )
        recover_cmd = f"unlink {tmp_file} 2>/dev/null || true"
        return inject_cmd, recover_cmd, {"size_mb": size_mb, "duration_sec": ttl, "tmp_file": tmp_file}

    if ftype == "service_stop":
        unit = str(params.get("target_unit") or "").strip()
        if not unit or not _UNIT_RE.match(unit):
            raise ValueError("请输入合法的 Systemd 服务名（如 nginx.service）")
        norm = unit.lower().removesuffix(".service")
        if norm in PROTECTED_SERVICES:
            raise ValueError(f"安全策略禁止停止核心保命服务: {unit}")
        inject_cmd = (
            f"systemctl stop {unit} && nohup sh -c 'sleep {ttl}; systemctl start {unit}' >/dev/null 2>&1 & echo STARTED:{tag}"
        )
        recover_cmd = f"systemctl start {unit}"
        return inject_cmd, recover_cmd, {"target_unit": unit, "duration_sec": ttl}

    raise ValueError(f"不支持的混沌故障类型: {fault_type}")


class LinuxChaosLab:
    """线程安全的 Linux 参数化混沌实验与剧本管理器"""

    _instance: Optional["LinuxChaosLab"] = None
    _init_lock = threading.Lock()

    def __init__(self, templates_path: str = CHAOS_TEMPLATES_FILE):
        self._lock = threading.RLock()
        self._templates_path = templates_path
        self._experiments: Dict[str, Dict[str, Any]] = {}
        self._templates: List[Dict[str, Any]] = []
        self._load_templates()

    @classmethod
    def get_instance(cls) -> "LinuxChaosLab":
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def _load_templates(self) -> None:
        if os.path.exists(self._templates_path):
            try:
                with open(self._templates_path, "r", encoding="utf-8") as f:
                    self._templates = json.load(f) or []
                    return
            except Exception:
                pass
        self._templates = [
            {"id": "tpl-cpu-heavy", "name": "高压 4核 CPU 压测 (45s)", "fault_type": "cpu_stress", "params": {"workers": 4, "duration_sec": 45}},
            {"id": "tpl-mem-heavy", "name": "重压 2GB 内存占用 (45s)", "fault_type": "mem_pressure", "params": {"size_mb": 2048, "duration_sec": 45}},
            {"id": "tpl-combo-extreme", "name": "CPU+内存双核组合重压 (60s)", "fault_type": "combo_stress", "params": {"workers": 4, "size_mb": 2048, "duration_sec": 60}},
            {"id": "tpl-disk-1g", "name": "/tmp 1GB 临时磁盘占位 (45s)", "fault_type": "disk_fill", "params": {"size_mb": 1024, "duration_sec": 45}},
        ]

    def _save_templates(self) -> None:
        try:
            os.makedirs(os.path.dirname(self._templates_path), exist_ok=True)
            with open(self._templates_path, "w", encoding="utf-8") as f:
                json.dump(self._templates, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _refresh_expiry(self) -> None:
        now = time.time()
        for exp in self._experiments.values():
            if exp.get("status") == "RUNNING" and now >= float(exp.get("expires_at") or 0):
                exp["status"] = "RECOVERED"
                exp["ended_at"] = exp["expires_at"]
                exp["note"] = "TTL 到期自动恢复"

    def list_experiments(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._refresh_expiry()
            now = time.time()
            out = []
            for exp in sorted(self._experiments.values(), key=lambda x: x["started_at"], reverse=True):
                item = dict(exp)
                item["remaining_sec"] = max(0, int(round(item["expires_at"] - now))) if item["status"] == "RUNNING" else 0
                out.append(item)
            return out[:20]

    def inject(self, host_manager: Any, host_id: str, fault_type: str, params: Dict[str, Any]) -> Dict[str, Any]:
        host = host_manager.get_host(host_id) if host_id else host_manager.get_active_host()
        if host is None:
            return {"success": False, "error": "未找到目标 Linux 主机，请先接入并激活虚拟机"}
        exp_id = f"ce-{uuid.uuid4().hex[:6]}"
        inject_cmd, recover_cmd, norm_params = build_chaos_commands(fault_type, exp_id, params or {}, host)
        res = host_manager.execute_audited_command(host.host_id, inject_cmd, is_dry_run=False, timeout=15)
        if res.blocked_by_audit or res.exit_code != 0:
            return {"success": False, "error": res.audit_reason or res.stderr or f"注入失败 (exit={res.exit_code})"}
        now = time.time()
        ttl = norm_params["duration_sec"]
        exp = {
            "exp_id": exp_id, "host_id": host.host_id, "host_name": host.name, "host_ip": host.ip,
            "fault_type": fault_type, "params": norm_params, "inject_cmd": inject_cmd,
            "recover_cmd": recover_cmd, "started_at": now, "expires_at": now + ttl,
            "status": "RUNNING", "note": f"已注入，{ttl}s 后自动恢复",
        }
        with self._lock:
            self._experiments[exp_id] = exp
        return {"success": True, "experiment": dict(exp, remaining_sec=ttl)}

    def stop_experiment(self, host_manager: Any, exp_id: str) -> Dict[str, Any]:
        with self._lock:
            exp = self._experiments.get(exp_id)
        if not exp:
            return {"success": False, "error": f"实验不存在: {exp_id}"}
        res = host_manager.execute_audited_command(exp["host_id"], exp["recover_cmd"], is_dry_run=False, timeout=15)
        with self._lock:
            exp["status"] = "STOPPED" if not res.blocked_by_audit and res.exit_code == 0 else "ERROR"
            exp["ended_at"] = time.time()
            exp["note"] = "已紧急止损恢复" if exp["status"] == "STOPPED" else (res.stderr or res.audit_reason)
        return {"success": exp["status"] == "STOPPED", "experiment": dict(exp, remaining_sec=0), "error": "" if exp["status"] == "STOPPED" else exp["note"]}

    def stop_all(self, host_manager: Any) -> Dict[str, Any]:
        with self._lock:
            self._refresh_expiry()
            running_ids = [eid for eid, e in self._experiments.items() if e.get("status") == "RUNNING"]
        stopped = []
        for eid in running_ids:
            r = self.stop_experiment(host_manager, eid)
            stopped.append({"exp_id": eid, "success": r.get("success", False)})
        return {"success": True, "stopped_count": len(stopped), "details": stopped}

    def list_templates(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._templates)

    def save_template(self, data: Dict[str, Any]) -> Dict[str, Any]:
        tpl = {
            "id": str(data.get("id") or f"tpl-{uuid.uuid4().hex[:6]}"),
            "name": str(data.get("name") or "自定义混沌剧本").strip(),
            "fault_type": str(data.get("fault_type") or "cpu_stress").strip(),
            "params": dict(data.get("params") or {}),
        }
        with self._lock:
            self._templates = [t for t in self._templates if t["id"] != tpl["id"]]
            self._templates.insert(0, tpl)
            self._save_templates()
        return tpl

    def delete_template(self, tpl_id: str) -> bool:
        with self._lock:
            before = len(self._templates)
            self._templates = [t for t in self._templates if t["id"] != tpl_id]
            if len(self._templates) < before:
                self._save_templates()
                return True
            return False


linux_chaos_lab = LinuxChaosLab.get_instance()
