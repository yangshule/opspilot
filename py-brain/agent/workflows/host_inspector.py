"""
真实 Linux 主机体检与多智能体自主诊断流水线 (Host Inspector Workflow)
直连 linux_host_manager 采集实时遥测与日志，完成脱敏、分诊、证据聚合、RCA 规划、AST 审计执行/审批与真实前后对比复测。
"""
import asyncio
import time
from typing import Any, Callable, Dict, List, Optional

from agent.approval.models import ApprovalStatus, ApprovalTicket, DiagnosticAttribution


def _assess_host_health(snap: Any, logs: List[Dict[str, str]]) -> Dict[str, Any]:
    score = 100
    issues: List[str] = []
    failed_units = [u.unit for u in (snap.systemd_units or []) if u.active == "failed"]
    err_logs = [e for e in logs if e.get("level") in ("ERROR", "CRITICAL")]

    if snap.cpu_pct >= 85.0:
        score -= 25
        issues.append(f"CPU 负载偏高 ({snap.cpu_pct:.1f}%)")
    elif snap.cpu_pct >= 70.0:
        score -= 10
        issues.append(f"CPU 处于中高水位 ({snap.cpu_pct:.1f}%)")

    if snap.mem_pct >= 90.0:
        score -= 30
        issues.append(f"内存接近耗尽 ({snap.mem_pct:.1f}%)")
    elif snap.mem_pct >= 80.0:
        score -= 12
        issues.append(f"内存水位偏高 ({snap.mem_pct:.1f}%)")

    if snap.disk_pct >= 90.0:
        score -= 30
        issues.append(f"根分区磁盘即将写满 ({snap.disk_pct:.1f}%)")
    elif snap.disk_pct >= 80.0:
        score -= 12
        issues.append(f"磁盘水位偏高 ({snap.disk_pct:.1f}%)")

    if snap.load_1m > max(1.0, float(snap.cpu_cores or 1) * 1.5):
        score -= 15
        issues.append(f"1m 系统负载 ({snap.load_1m:.2f}) 超过核心数 ({snap.cpu_cores}) 1.5 倍")

    if failed_units:
        score -= min(30, 15 * len(failed_units))
        issues.append(f"存在失败 Systemd 服务: {', '.join(failed_units[:3])}")

    if err_logs:
        score -= min(20, 4 * len(err_logs))
        issues.append(f"日志中检测到 {len(err_logs)} 条 ERROR/CRITICAL 记录")

    score = max(0, score)
    severity = "P0" if score < 45 else ("P1" if score < 70 else ("P2" if score < 90 else "HEALTHY"))
    return {
        "score": score,
        "severity": severity,
        "issues": issues,
        "failed_units": failed_units,
        "error_logs": err_logs,
    }


def _plan_linux_remediation(snap: Any, assess: Dict[str, Any], unit: str, retriever: Any) -> Dict[str, Any]:
    failed_units = assess["failed_units"]
    top_proc = (snap.processes or [None])[0]
    if failed_units:
        target_u = failed_units[0]
        cmd = f"systemctl restart {target_u}"
        rb = f"systemctl status {target_u} --no-pager"
        desc = f"受控重启处于 failed 状态的 Systemd 服务 {target_u}"
        risk = "MEDIUM"
        needs_appr = True
    elif snap.disk_pct >= 85.0:
        cmd = "journalctl --vacuum-time=3d"
        rb = "df -h /"
        desc = "安全清理 3 天前系统归档日志以释放根分区磁盘空间"
        risk = "MEDIUM"
        needs_appr = True
    elif unit:
        cmd = f"systemctl status {unit} --no-pager"
        rb = "uptime"
        desc = f"只读巡检目标单元 {unit} 当前运行时状态"
        risk = "LOW"
        needs_appr = False
    elif snap.mem_pct >= 85.0 and top_proc and top_proc.command:
        cmd = "ps -eo pid,user,%cpu,%mem,rss,comm --sort=-%mem | head -n 10"
        rb = "free -h"
        desc = f"抓取内存占用最高进程快照 (Top: {top_proc.command})"
        risk = "LOW"
        needs_appr = False
    else:
        cmd = "uptime && free -h && df -h /"
        rb = "hostname"
        desc = "系统健康水位正常，执行只读基线复查"
        risk = "LOW"
        needs_appr = False
    return {"command": cmd, "rollback_command": rb, "description": desc, "risk_level": risk, "requires_approval": needs_appr}


def _build_rca_text(snap: Any, assess: Dict[str, Any], masked_logs: str, llm_client: Any) -> str:
    issues = assess["issues"]
    top_proc = (snap.processes or [None])[0]
    proc_info = f"{top_proc.command}(PID={top_proc.pid}, CPU={top_proc.cpu_pct}%, MEM={top_proc.mem_pct}%)" if top_proc else "无明显高负载进程"
    default_rca = (
        f"主机 {snap.hostname or 'linux-vm'} 健康评分 {assess['score']}/100 ({assess['severity']})。"
        f"{'主要异常: ' + '; '.join(issues) + '。' if issues else '当前各项核心资源与服务状态均处于健康基线内。'}"
        f" 最高占用进程为 {proc_info}。"
    )
    if llm_client and hasattr(llm_client, "is_configured") and llm_client.is_configured():
        try:
            prompt = [
                {"role": "system", "content": "你是资深 Linux SRE 根因分析专家。请严格依据提供的指标和脱敏日志给出简洁、有据可查的根因结论（120字以内）。"},
                {"role": "user", "content": (
                    f"主机={snap.hostname}, OS={snap.os_info}, CPU={snap.cpu_pct}%, Mem={snap.mem_pct}%, "
                    f"Disk={snap.disk_pct}%, Load1m={snap.load_1m}/{snap.cpu_cores}核, 失败服务={assess['failed_units']}, "
                    f"Top进程={proc_info}\n脱敏日志样本:\n{masked_logs[:900]}"
                )},
            ]
            loop = asyncio.new_event_loop()
            try:
                ans = loop.run_until_complete(llm_client.chat_completion(prompt, temperature=0.1))
            finally:
                loop.close()
            if ans and ans.strip():
                return ans.strip()
        except Exception:
            pass
    return default_rca


def _build_postmortem_md(
    incident_id: str, host: Any, unit: str, snap_before: Any, snap_after: Any,
    assess: Dict[str, Any], rca_text: str, plan_info: Dict[str, Any], exec_summary: str, final_status: str
) -> str:
    after_cpu = f"{snap_after.cpu_pct:.1f}%" if snap_after else f"{snap_before.cpu_pct:.1f}%"
    after_mem = f"{snap_after.mem_pct:.1f}%" if snap_after else f"{snap_before.mem_pct:.1f}%"
    issues_md = "\n".join(f"- {x}" for x in assess["issues"]) if assess["issues"] else "- 未发现显著异常指标"
    return (
        f"# OpsPilot Linux 主机自主诊断复盘报告 ({incident_id})\n\n"
        f"- **目标主机**: `{host.name}` (`{snap_before.hostname or host.ip}`)\n"
        f"- **聚焦服务**: `{unit or '全机巡检'}`\n"
        f"- **健康评分 / 等级**: `{assess['score']}/100` (`{assess['severity']}`)\n"
        f"- **最终状态**: `{final_status}`\n\n"
        f"## 1. 检测到的异常项\n{issues_md}\n\n"
        f"## 2. 根因研判 (RCA)\n{rca_text}\n\n"
        f"## 3. 规划方案与安全审计\n"
        f"- **建议动作**: {plan_info['description']}\n"
        f"- **正向指令**: `{plan_info['command']}`\n"
        f"- **配对回滚**: `{plan_info['rollback_command']}`\n"
        f"- **执行结果**: {exec_summary}\n\n"
        f"## 4. 前后指标对比\n"
        f"| 指标 | 诊断前 | 复测后 |\n|---|---|---|\n"
        f"| CPU | {snap_before.cpu_pct:.1f}% | {after_cpu} |\n"
        f"| 内存 | {snap_before.mem_pct:.1f}% | {after_mem} |\n"
        f"| 根分区 | {snap_before.disk_pct:.1f}% | {(snap_after.disk_pct if snap_after else snap_before.disk_pct):.1f}% |\n"
    )


def _step_emit(emit: Callable[[str, Any], None], step: int, node: str, name: str, data: Dict[str, Any]) -> None:
    emit("step_start", {"step": step, "node": node, "name": name})
    emit("step_data", {"step": step, "node": node, "name": name, **data})
    emit("step_done", {"step": step, "node": node, "status": "COMPLETED"})


def run_linux_diagnostic_stream(
    host_id: str,
    unit: str,
    exec_policy: str,
    emit: Callable[[str, Any], None],
    linux_host_manager: Any,
    approval_manager: Any,
    retriever: Any,
    llm_client: Any,
    sanitize_fn: Callable[[str], str],
) -> Dict[str, Any]:
    host = linux_host_manager.get_host(host_id) if host_id else linux_host_manager.get_active_host()
    if host is None:
        emit("error", {"message": "未找到可用 Linux 主机，请先在「Linux 主机接入」连接并激活虚拟机"})
        return {"success": False}

    policy = (exec_policy or "dry_run").strip().lower()
    incident_id = f"host-diag-{int(time.time())}"
    service_label = unit or (host.hostname or host.name)
    emit("pipeline_start", {
        "incident_id": incident_id, "service_name": service_label,
        "alert_name": f"LinuxHostDiagnostic ({host.ip})", "severity": "LIVE",
    })

    # Step 1: 实时遥测 + 日志拉取 + 脱敏
    snap = linux_host_manager.collect_host_telemetry(host.host_id, force=True)
    if snap is None or snap.error:
        err_msg = (snap.error if snap else "") or "遥测采集失败，请检查虚拟机 SSH 认证与连通性"
        emit("error", {"message": f"Linux 主机采集失败: {err_msg}"})
        return {"success": False, "error": err_msg}

    logs: List[Dict[str, str]] = []
    try:
        logs = linux_host_manager._connector.fetch_logs(host, source="journalctl", lines=35, unit=unit)
    except Exception:
        logs = []
    raw_sample = "\n".join(e.get("message", "") for e in logs[:8]) or f"host={snap.hostname} cpu={snap.cpu_pct}% mem={snap.mem_pct}%"
    masked_logs = sanitize_fn(raw_sample)
    _step_emit(emit, 1, "sanitizer", "实时遥测采集与敏感脱敏 (Sanitizer)", {
        "summary": f"已采集主机 {snap.hostname or host.ip} 实时快照与 {len(logs)} 条日志，完成敏感 IP/密钥脱敏。",
        "masked_sample": masked_logs[:320],
    })

    # Step 2: 健康分诊
    assess = _assess_host_health(snap, logs)
    _step_emit(emit, 2, "triage", "主机健康分诊与风险评级 (Triage)", {
        "summary": f"健康评分 {assess['score']}/100 ({assess['severity']})，发现 {len(assess['issues'])} 项关注点。",
    })

    # Step 3: 证据汇总
    top3 = [f"{p.command}({p.cpu_pct}%)" for p in (snap.processes or [])[:3]]
    evidences = [
        {"source": "linux_proc", "summary": f"CPU={snap.cpu_pct}%, Mem={snap.mem_pct}%, Disk={snap.disk_pct}%, Load1m={snap.load_1m}"},
        {"source": "top_processes", "summary": ", ".join(top3) or "无高占用进程"},
        {"source": "systemd_failed", "summary": ", ".join(assess["failed_units"]) or "无失败服务"},
    ]
    _step_emit(emit, 3, "evidence_collection", "多维主机证据采集 (Metric & Log Workers)", {
        "summary": f"已汇聚 CPU/内存/磁盘、Top3 进程、{len(snap.systemd_units or [])} 个服务及 {len(assess['error_logs'])} 条错误日志。",
        "evidences": evidences,
    })

    # Step 4: 根因分析
    rca_text = _build_rca_text(snap, assess, masked_logs, llm_client)
    _step_emit(emit, 4, "supervisor", "证据驱动根因归因 (Supervisor RCA)", {
        "summary": f"主机评分 {assess['score']}/100 ({assess['severity']})",
        "explanation": rca_text,
    })

    # Step 5: 成对自愈规划 & SOP 检索
    plan_info = _plan_linux_remediation(snap, assess, unit, retriever)
    _step_emit(emit, 5, "planner", "Linux 成对自愈与回滚规划 (Planner)", {
        "summary": f"{plan_info['description']} (风险: {plan_info['risk_level']})",
        "command": plan_info["command"],
        "rollback_command": plan_info["rollback_command"],
    })

    # Step 6: AST 审计与受控执行/审批/Dry-Run
    cmd = plan_info["command"]
    final_status = "HEALED"
    exec_summary = ""
    if policy == "approval":
        ticket_id = f"TICKET-{incident_id.upper()}"
        new_ticket = ApprovalTicket(
            ticket_id=ticket_id, incident_id=incident_id, service_name=service_label,
            alert_name=f"HostDiag:{assess['severity']}", proposed_command=cmd,
            rollback_command=plan_info["rollback_command"], target_host=host.host_id,
            risk_level=plan_info["risk_level"], status=ApprovalStatus.PENDING,
            source_type="linux_inspector", source_ref=f"host:{host.host_id}", environment="production",
            rationale=rca_text, attribution=DiagnosticAttribution(component=service_label, root_cause=rca_text),
        )
        approval_manager.create_or_dedup_ticket(new_ticket)
        final_status = "REQUIRES_APPROVAL"
        exec_summary = f"已生成审批工单 #{ticket_id}，等待人机协同审批中心核准放行。"
    elif policy == "dry_run":
        dry_res = linux_host_manager.execute_audited_command(host.host_id, cmd, is_dry_run=True)
        final_status = "BLOCKED" if dry_res.blocked_by_audit else "DRY_RUN_VERIFIED"
        exec_summary = f"Dry-Run 完成 (Level={dry_res.command_level}): {dry_res.stdout or dry_res.audit_reason}"
    else:
        exec_res = linux_host_manager.execute_audited_command(host.host_id, cmd, is_dry_run=False, timeout=20)
        if exec_res.blocked_by_audit:
            final_status = "BLOCKED"
            exec_summary = f"AST 安全阻断: {exec_res.audit_reason}"
        elif exec_res.exit_code != 0:
            final_status = "EXEC_FAILED"
            exec_summary = f"远程执行返回异常 (Exit={exec_res.exit_code}): {exec_res.stderr[:180]}"
        else:
            exec_summary = f"主机 {host.ip} 执行成功 (Exit=0, 耗时={exec_res.duration_ms}ms)。{(exec_res.stdout or '')[:160]}"

    _step_emit(emit, 6, "guardrail_and_sandbox", "AST 安全审计与策略执行 (Guardrail)", {"summary": exec_summary})

    # Step 7: 真实前后对比复测
    snap_after = linux_host_manager.collect_host_telemetry(host.host_id, force=True)
    if snap_after and not snap_after.error:
        verify_summary = (
            f"复测完成: CPU {snap.cpu_pct:.1f}%->{snap_after.cpu_pct:.1f}%, "
            f"Mem {snap.mem_pct:.1f}%->{snap_after.mem_pct:.1f}%, "
            f"失败服务 {len(assess['failed_units'])}->{sum(1 for u in (snap_after.systemd_units or []) if u.active == 'failed')}。"
        )
    else:
        verify_summary = "复测跳过（未能重新拉取主机快照），请检查主机状态。"
    _step_emit(emit, 7, "verifier", "真实前后指标复测校验 (Verifier)", {"summary": verify_summary})

    postmortem_md = _build_postmortem_md(incident_id, host, unit, snap, snap_after, assess, rca_text, plan_info, exec_summary, final_status)
    emit("pipeline_finished", {
        "incident_id": incident_id, "success": final_status not in ("BLOCKED", "EXEC_FAILED"),
        "status": final_status, "root_cause": rca_text, "remediation_cmd": cmd,
        "rollback_cmd": plan_info["rollback_command"], "postmortem_markdown": postmortem_md,
    })
    return {"success": True, "status": final_status, "incident_id": incident_id}
