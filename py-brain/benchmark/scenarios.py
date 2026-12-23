from typing import List
from benchmark.evaluator import BenchmarkScenario
from agent.models import TelemetryEvent, IncidentSeverity

def get_standard_scenarios() -> List[BenchmarkScenario]:
    """获取标准生产故障场景基准测试集 (5 大全方位评测场景)"""
    return [
        BenchmarkScenario(
            scenario_id="scenario-01-oom",
            name="应用内存突增与 OOM 崩溃故障",
            description="模拟高并发导致容器内存打满并被系统 OOM-Killer 杀死",
            ground_truth_root_cause="内存泄漏",
            ground_truth_component="app-payment:Memory",
            telemetry_event=TelemetryEvent(
                incident_id="inc-20261014-001",
                service_name="app-payment",
                alert_name="ContainerMemoryUsageCritical",
                severity=IncidentSeverity.P1,
                timestamp="2026-10-14T10:00:00Z",
                raw_logs="kernel: Out of memory: Kill process 14201 (app-payment) score 952\nkilled process 14201 total-vm:2048MB",
                metrics={
                    "memory_usage_percent": 98.5,
                    "error_rate": 0.15,
                }
            )
        ),
        BenchmarkScenario(
            scenario_id="scenario-02-bad-config",
            name="Nginx 代理配置文件语法错误",
            description="模拟发布变更中 Nginx 配置文件错误指令导致重载失败",
            ground_truth_root_cause="语法错误",
            ground_truth_component="nginx-gateway:Config",
            telemetry_event=TelemetryEvent(
                incident_id="inc-20261014-002",
                service_name="nginx-gateway",
                alert_name="ServiceReloadFailure",
                severity=IncidentSeverity.P1,
                timestamp="2026-10-14T10:05:00Z",
                raw_logs="nginx: [emerg] unknown directive 'proxy_pas' in /etc/nginx/nginx.conf:42\nnginx: configuration file /etc/nginx/nginx.conf test failed (syntax error)",
                metrics={
                    "error_rate": 0.45,
                }
            )
        ),
        BenchmarkScenario(
            scenario_id="scenario-03-jitter-noise",
            name="偶发网络轻微毛刺（过滤误报测试）",
            description="模拟低等级瞬时抖动告警，测试 Agent 分流防抖能力",
            ground_truth_root_cause="FALSE_ALARM",
            ground_truth_component="N/A",
            telemetry_event=TelemetryEvent(
                incident_id="inc-20261014-003",
                service_name="user-service",
                alert_name="NetworkLatencySpikeP3",
                severity=IncidentSeverity.P3,
                timestamp="2026-10-14T10:10:00Z",
                raw_logs="",
                metrics={
                    "error_rate": 0.0,
                    "latency_p99_ms": 120.0,
                }
            )
        ),
        BenchmarkScenario(
            scenario_id="scenario-04-disk-full",
            name="存储磁盘分区打满导致服务写入中断",
            description="模拟日志未轮转导致 /var/log 挂载点 98% 满，触发写拒绝",
            ground_truth_root_cause="磁盘分区空间耗尽",
            ground_truth_component="app-storage:Disk",
            telemetry_event=TelemetryEvent(
                incident_id="inc-20261014-004",
                service_name="app-storage",
                alert_name="DiskUsageCritical",
                severity=IncidentSeverity.P1,
                timestamp="2026-10-14T10:15:00Z",
                raw_logs="2026-10-14 10:15:01 ERROR No space left on device: /var/log/app.log ENOSPC",
                metrics={
                    "disk_usage_percent": 98.2,
                    "error_rate": 0.20,
                }
            )
        ),
    ]
