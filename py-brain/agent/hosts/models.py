"""
Linux 主机接入核心数据模型 (Linux Host Models)
包含连接配置、密码脱敏序列化、系统遥测快照、进程/Systemd/Docker/监听端口与命令执行结果模型。
"""
import time
import uuid
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class LinuxProcessInfo(BaseModel):
    pid: int = 0
    user: str = ""
    cpu_pct: float = 0.0
    mem_pct: float = 0.0
    rss_mb: float = 0.0
    command: str = ""


class LinuxSystemdUnit(BaseModel):
    unit: str = ""
    load: str = "loaded"
    active: str = "active"
    sub: str = "running"
    description: str = ""


class LinuxDockerContainer(BaseModel):
    container_id: str = ""
    name: str = ""
    image: str = ""
    status: str = ""
    ports: str = ""


class LinuxListeningPort(BaseModel):
    protocol: str = "tcp"
    local_addr: str = ""
    port: int = 0
    process: str = ""
    pid: int = 0


class LinuxTelemetrySnapshot(BaseModel):
    host_id: str
    collected_at: float = Field(default_factory=time.time)
    hostname: str = ""
    os_info: str = ""
    kernel: str = ""
    uptime_seconds: int = 0
    cpu_cores: int = 1
    cpu_pct: float = 0.0
    mem_total_mb: float = 0.0
    mem_used_mb: float = 0.0
    mem_pct: float = 0.0
    disk_total_gb: float = 0.0
    disk_used_gb: float = 0.0
    disk_pct: float = 0.0
    load_1m: float = 0.0
    load_5m: float = 0.0
    load_15m: float = 0.0
    tcp_established: int = 0
    processes: List[LinuxProcessInfo] = Field(default_factory=list)
    systemd_units: List[LinuxSystemdUnit] = Field(default_factory=list)
    docker_containers: List[LinuxDockerContainer] = Field(default_factory=list)
    listening_ports: List[LinuxListeningPort] = Field(default_factory=list)
    error: str = ""


class LinuxHostConfig(BaseModel):
    host_id: str = Field(default_factory=lambda: f"linux-{uuid.uuid4().hex[:8]}")
    name: str = "Linux-VM"
    ip: str
    port: int = 22
    username: str = "root"
    password: str = ""
    key_path: str = ""
    connection_mode: str = "ssh"  # "ssh" | "ops_daemon"
    daemon_port: int = 50051
    tags: List[str] = Field(default_factory=list)
    status: str = "UNKNOWN"  # "ONLINE" | "OFFLINE" | "ERROR" | "UNKNOWN"
    hostname: str = ""
    os_info: str = ""
    kernel: str = ""
    cpu_cores: int = 0
    mem_total_mb: float = 0.0
    last_seen: float = 0.0
    last_error: str = ""

    def to_safe_dict(self) -> Dict[str, Any]:
        """返回前端安全视图：严禁暴露明文密码与私钥内容。"""
        data = self.model_dump()
        pwd = data.pop("password", "")
        data["has_password"] = bool(pwd)
        data["has_key"] = bool(self.key_path)
        return data


class LinuxCommandResult(BaseModel):
    execution_id: str = ""
    host_id: str = ""
    command: str = ""
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    blocked_by_audit: bool = False
    audit_reason: str = ""
    command_level: str = ""
    mode: str = "ssh"
