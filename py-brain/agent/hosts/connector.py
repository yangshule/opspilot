"""
Linux 主机 SSH 连接与只读遥测/日志采集器 (Linux SSH Connector)
使用 paramiko 通过单次打包 POSIX Shell 脚本高效采集主机状态，严格校验日志查询参数防止注入。
"""
import re
import time
import logging
from typing import Dict, Any, List, Tuple, Optional

try:
    import paramiko
except ImportError:
    paramiko = None  # 允许在无 paramiko 时加载纯解析函数

from agent.hosts.models import (
    LinuxHostConfig,
    LinuxTelemetrySnapshot,
    LinuxProcessInfo,
    LinuxSystemdUnit,
    LinuxDockerContainer,
    LinuxListeningPort,
)

logger = logging.getLogger("ops_linux_connector")
_UNIT_PATTERN = re.compile(r"^[a-zA-Z0-9_.\-@]+$")
_SECTION_TAGS = (
    "HOSTNAME", "OS_INFO", "KERNEL", "UPTIME", "CORES",
    "CPU_STAT", "MEMINFO", "DISK_ROOT", "LOADAVG", "TCP_ESTAB",
    "PROCS", "SYSTEMD", "DOCKER", "PORTS",
)

TELEMETRY_SCRIPT = r"""
echo "===HOSTNAME==="; hostname 2>/dev/null || echo unknown
echo "===OS_INFO==="; grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || uname -s
echo "===KERNEL==="; uname -r
echo "===UPTIME==="; cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0
echo "===CORES==="; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1
echo "===CPU_STAT==="; head -n 1 /proc/stat; sleep 0.2; head -n 1 /proc/stat
echo "===MEMINFO==="; grep -E "^(MemTotal|MemAvailable|MemFree|Buffers|Cached):" /proc/meminfo 2>/dev/null
echo "===DISK_ROOT==="; df -B1 / 2>/dev/null | tail -n 1
echo "===LOADAVG==="; cat /proc/loadavg 2>/dev/null
echo "===TCP_ESTAB==="; ss -ant state established 2>/dev/null | tail -n +2 | wc -l || echo 0
echo "===PROCS==="; ps -eo pid,user,%cpu,%mem,rss,comm --sort=-%cpu 2>/dev/null | sed -n '2,9p'
echo "===SYSTEMD==="; systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | head -n 40
echo "===DOCKER==="; docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null | head -n 30
echo "===PORTS==="; ss -tlnp 2>/dev/null | tail -n +2 | head -n 40
"""


def _split_sections(raw: str) -> Dict[str, str]:
    sections: Dict[str, List[str]] = {}
    cur = ""
    for line in (raw or "").splitlines():
        m = re.match(r"^===([A-Z0-9_]+)===$", line.strip())
        if m and m.group(1) in _SECTION_TAGS:
            cur = m.group(1)
            sections.setdefault(cur, [])
        elif cur:
            sections[cur].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def _parse_cpu_pct(raw_stat: str) -> float:
    lines = [ln for ln in raw_stat.splitlines() if ln.startswith("cpu ")]
    if len(lines) < 2:
        return 0.0
    try:
        v1 = [int(x) for x in lines[0].split()[1:]]
        v2 = [int(x) for x in lines[1].split()[1:]]
        t1, t2 = sum(v1), sum(v2)
        idle1 = v1[3] + (v1[4] if len(v1) > 4 else 0)
        idle2 = v2[3] + (v2[4] if len(v2) > 4 else 0)
        dt = max(1, t2 - t1)
        return round(max(0.0, min(100.0, (dt - (idle2 - idle1)) * 100.0 / dt)), 1)
    except Exception:
        return 0.0


def _parse_meminfo(raw_mem: str) -> Tuple[float, float, float]:
    vals: Dict[str, int] = {}
    for ln in raw_mem.splitlines():
        parts = ln.split(":")
        if len(parts) == 2:
            num_m = re.search(r"(\d+)", parts[1])
            if num_m:
                vals[parts[0].strip()] = int(num_m.group(1))
    total_kb = vals.get("MemTotal", 0)
    avail_kb = vals.get("MemAvailable", vals.get("MemFree", 0) + vals.get("Buffers", 0) + vals.get("Cached", 0))
    if total_kb <= 0:
        return 0.0, 0.0, 0.0
    used_kb = max(0, total_kb - avail_kb)
    return round(total_kb / 1024.0, 1), round(used_kb / 1024.0, 1), round(used_kb * 100.0 / total_kb, 1)


def _parse_listening_ports(raw_ports: str) -> List[LinuxListeningPort]:
    ports: List[LinuxListeningPort] = []
    seen = set()
    for ln in raw_ports.splitlines():
        cols = ln.split()
        if len(cols) < 4:
            continue
        local_ep = cols[3]
        port_m = re.search(r":(\d+)$", local_ep)
        if not port_m:
            continue
        port_num = int(port_m.group(1))
        proc_name, pid = "", 0
        proc_m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', ln)
        if proc_m:
            proc_name = proc_m.group(1)
            pid = int(proc_m.group(2))
        key = (port_num, proc_name)
        if key not in seen:
            seen.add(key)
            ports.append(LinuxListeningPort(
                protocol="tcp", local_addr=local_ep, port=port_num, process=proc_name, pid=pid
            ))
    return ports


def _parse_procs_and_services(sec: Dict[str, str]):
    procs: List[LinuxProcessInfo] = []
    for ln in sec.get("PROCS", "").splitlines():
        cols = ln.split(None, 5)
        if len(cols) >= 6:
            try:
                procs.append(LinuxProcessInfo(
                    pid=int(cols[0]), user=cols[1], cpu_pct=float(cols[2]),
                    mem_pct=float(cols[3]), rss_mb=round(float(cols[4]) / 1024.0, 1), command=cols[5]
                ))
            except ValueError:
                pass
    units: List[LinuxSystemdUnit] = []
    for ln in sec.get("SYSTEMD", "").splitlines():
        clean = ln.lstrip("*● ").strip()
        cols = clean.split(None, 4)
        if len(cols) >= 4 and cols[0].endswith(".service"):
            units.append(LinuxSystemdUnit(
                unit=cols[0], load=cols[1], active=cols[2], sub=cols[3],
                description=cols[4] if len(cols) > 4 else ""
            ))
    containers: List[LinuxDockerContainer] = []
    for ln in sec.get("DOCKER", "").splitlines():
        parts = ln.split("|")
        if len(parts) >= 4 and parts[1]:
            containers.append(LinuxDockerContainer(
                container_id=parts[0], name=parts[1], image=parts[2],
                status=parts[3], ports=parts[4] if len(parts) > 4 else ""
            ))
    return procs, units, containers


def parse_telemetry_output(raw_text: str, host_id: str) -> LinuxTelemetrySnapshot:
    sec = _split_sections(raw_text)
    mem_total, mem_used, mem_pct = _parse_meminfo(sec.get("MEMINFO", ""))
    disk_total, disk_used, disk_pct = 0.0, 0.0, 0.0
    disk_cols = sec.get("DISK_ROOT", "").split()
    if len(disk_cols) >= 5:
        try:
            dt_b, du_b = float(disk_cols[1]), float(disk_cols[2])
            disk_total = round(dt_b / (1024 ** 3), 2)
            disk_used = round(du_b / (1024 ** 3), 2)
            disk_pct = round(du_b * 100.0 / max(1.0, dt_b), 1)
        except ValueError:
            pass
    load_vals = sec.get("LOADAVG", "").split()
    l1 = float(load_vals[0]) if len(load_vals) >= 1 else 0.0
    l5 = float(load_vals[1]) if len(load_vals) >= 2 else 0.0
    l15 = float(load_vals[2]) if len(load_vals) >= 3 else 0.0
    try:
        uptime_s = int(float(sec.get("UPTIME", "0").split()[0]))
    except Exception:
        uptime_s = 0
    try:
        cores = max(1, int(sec.get("CORES", "1").strip()))
    except Exception:
        cores = 1
    try:
        tcp_estab = int(sec.get("TCP_ESTAB", "0").strip())
    except Exception:
        tcp_estab = 0
    procs, units, containers = _parse_procs_and_services(sec)
    ports = _parse_listening_ports(sec.get("PORTS", ""))
    return LinuxTelemetrySnapshot(
        host_id=host_id, hostname=sec.get("HOSTNAME", ""), os_info=sec.get("OS_INFO", ""),
        kernel=sec.get("KERNEL", ""), uptime_seconds=uptime_s, cpu_cores=cores,
        cpu_pct=_parse_cpu_pct(sec.get("CPU_STAT", "")), mem_total_mb=mem_total,
        mem_used_mb=mem_used, mem_pct=mem_pct, disk_total_gb=disk_total,
        disk_used_gb=disk_used, disk_pct=disk_pct, load_1m=l1, load_5m=l5, load_15m=l15,
        tcp_established=tcp_estab, processes=procs, systemd_units=units,
        docker_containers=containers, listening_ports=ports,
    )


def parse_log_lines(raw_text: str, source: str = "journalctl", host_label: str = "linux-vm") -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    for ln in (raw_text or "").splitlines():
        line = ln.strip()
        if not line:
            continue
        level = "INFO"
        low = line.lower()
        if any(k in low for k in ("error", "fail", "critical", "fatal", "panic", "oom")):
            level = "ERROR"
        elif any(k in low for k in ("warn", "timeout", "retry", "refused")):
            level = "WARN"
        svc_m = re.search(r"\s([a-zA-Z0-9_.\-]+)(?:\[\d+\])?:\s", line)
        service = svc_m.group(1) if svc_m else source
        ts_m = re.match(r"^(\w+\s+\d+\s+\d+:\d+:\d+|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2})", line)
        ts = ts_m.group(1) if ts_m else time.strftime("%Y-%m-%d %H:%M:%S")
        entries.append({"timestamp": ts, "service": f"{service}@{host_label}", "level": level, "message": line, "source": source})
    return entries


class LinuxSSHConnector:
    """基于 paramiko 的 Linux SSH 连接与只读采集器"""

    def _connect(self, host: LinuxHostConfig, timeout: float = 8.0):
        if paramiko is None:
            raise RuntimeError("paramiko 未安装，请执行 pip install paramiko>=3.4.0")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs: Dict[str, Any] = {
            "hostname": host.ip, "port": int(host.port or 22), "username": host.username or "root",
            "timeout": timeout, "banner_timeout": timeout, "auth_timeout": timeout,
            "allow_agent": False, "look_for_keys": bool(not host.password and not host.key_path),
        }
        if host.key_path:
            kwargs["key_filename"] = host.key_path
        elif host.password:
            kwargs["password"] = host.password
        client.connect(**kwargs)
        return client

    def exec_command(self, host: LinuxHostConfig, command: str, timeout: int = 15) -> Dict[str, Any]:
        t0 = time.perf_counter()
        client = None
        try:
            client = self._connect(host, timeout=min(10.0, float(timeout)))
            stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            out_str = stdout.read().decode("utf-8", errors="replace")
            err_str = stderr.read().decode("utf-8", errors="replace")
            exit_code = stdout.channel.recv_exit_status()
            return {"exit_code": exit_code, "stdout": out_str, "stderr": err_str, "duration_ms": int((time.perf_counter() - t0) * 1000)}
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    def test_connection(self, host: LinuxHostConfig) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            res = self.exec_command(
                host,
                'echo "H=$(hostname)"; echo "OS=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d \'"\')"; '
                'echo "K=$(uname -r)"; echo "C=$(nproc 2>/dev/null || echo 1)"; '
                'echo "M=$(awk \'/MemTotal/{printf "%.0f", $2/1024}\' /proc/meminfo 2>/dev/null)"',
                timeout=8,
            )
            if res["exit_code"] != 0 and not res["stdout"].strip():
                return {"connected": False, "error": res["stderr"] or f"SSH exit code {res['exit_code']}"}
            kv = dict(ln.split("=", 1) for ln in res["stdout"].splitlines() if "=" in ln)
            return {
                "connected": True, "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "hostname": kv.get("H", "").strip(), "os_info": kv.get("OS", "").strip() or "Linux",
                "kernel": kv.get("K", "").strip(), "cpu_cores": int(kv.get("C", "1") or 1),
                "mem_total_mb": float(kv.get("M", "0") or 0), "error": "",
            }
        except Exception as e:
            return {"connected": False, "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "error": str(e)}

    def collect_telemetry(self, host: LinuxHostConfig) -> LinuxTelemetrySnapshot:
        try:
            res = self.exec_command(host, TELEMETRY_SCRIPT, timeout=12)
            if res["exit_code"] != 0 and not res["stdout"].strip():
                return LinuxTelemetrySnapshot(host_id=host.host_id, error=res["stderr"] or "Telemetry script failed")
            return parse_telemetry_output(res["stdout"], host.host_id)
        except Exception as e:
            return LinuxTelemetrySnapshot(host_id=host.host_id, error=str(e))

    def build_log_command(self, source: str = "journalctl", lines: int = 50, unit: str = "") -> str:
        safe_lines = max(1, min(500, int(lines or 50)))
        safe_source = (source or "journalctl").strip().lower()
        safe_unit = (unit or "").strip()
        if safe_unit and not _UNIT_PATTERN.match(safe_unit):
            raise ValueError(f"非法 systemd unit 名称: {safe_unit}")
        if safe_source == "syslog":
            return f"tail -n {safe_lines} /var/log/syslog 2>/dev/null || tail -n {safe_lines} /var/log/messages 2>/dev/null"
        if safe_source == "dmesg":
            return f"dmesg -T 2>/dev/null | tail -n {safe_lines} || dmesg | tail -n {safe_lines}"
        if safe_source == "auth":
            return f"tail -n {safe_lines} /var/log/auth.log 2>/dev/null || tail -n {safe_lines} /var/log/secure 2>/dev/null"
        if safe_unit:
            return f"journalctl -u {safe_unit} -n {safe_lines} --no-pager -o short-iso 2>/dev/null"
        return f"journalctl -n {safe_lines} --no-pager -o short-iso 2>/dev/null"

    def fetch_logs(self, host: LinuxHostConfig, source: str = "journalctl", lines: int = 50, unit: str = "", keyword: str = "") -> List[Dict[str, str]]:
        cmd = self.build_log_command(source=source, lines=lines, unit=unit)
        res = self.exec_command(host, cmd, timeout=12)
        if res["exit_code"] != 0 and not res["stdout"].strip():
            raise RuntimeError(res["stderr"] or f"日志采集失败 (exit_code={res['exit_code']})")
        entries = parse_log_lines(res["stdout"], source=source, host_label=host.hostname or host.name)
        kw = (keyword or "").strip().lower()
        if kw:
            entries = [e for e in entries if kw in e["message"].lower() or kw in e["service"].lower()]
        return entries
