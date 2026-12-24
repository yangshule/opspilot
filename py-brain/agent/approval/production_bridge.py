"""
生产级人机协同审批桥接器 (Production Approval Bridge)
1. 入站 Webhook HMAC-SHA256 验签 (OPSPILOT_WEBHOOK_SECRET)。
2. Prometheus Alertmanager v4 firing/resolved 告警解析、去重建单与自动关单。
3. ITSM / CI-CD 变更单接入 (强制配对回滚原语与 AST 安全校验)。
4. 出站通知/回调格式化与投递 (飞书 / 钉钉 / Slack / Generic JSON)。
5. 可选 JSON 持久化快照 (OPSPILOT_APPROVAL_PERSIST=1)。
"""

import json
import os
import threading
import time
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from agent.approval.blast_radius import BlastRadiusCalculator
from agent.approval.manager import approval_manager, generate_webhook_signature, verify_webhook_signature
from agent.approval.models import ApprovalStatus, ApprovalTicket, DiagnosticAttribution, MatchedRunbookInfo
from agent.security.http_policy import sanitize_diagnostic_text

DEFAULT_PERSIST_PATH = os.path.join(os.path.dirname(__file__), "data", "tickets.json")
_persist_lock = threading.Lock()


def verify_incoming_webhook(raw_body: bytes, headers: Dict[str, str]) -> Tuple[bool, str]:
    """若配置 OPSPILOT_WEBHOOK_SECRET，则强制校验 HMAC-SHA256 签名与时间戳窗口。"""
    secret = os.getenv("OPSPILOT_WEBHOOK_SECRET", "").strip()
    if not secret:
        return True, "unsigned_allowed"
    lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    sig = lower_headers.get("x-opspilot-signature", "").strip()
    ts = lower_headers.get("x-opspilot-timestamp", "").strip()
    if not sig or not ts:
        return False, "缺少签名头 X-OpsPilot-Signature 或 X-OpsPilot-Timestamp"
    if not verify_webhook_signature(raw_body, sig, ts, secret=secret):
        return False, "Webhook HMAC 签名无效或时间戳超出允许窗口"
    return True, "verified"


def _persist_if_enabled() -> None:
    if os.getenv("OPSPILOT_APPROVAL_PERSIST", "").strip() in ("1", "true", "yes"):
        save_tickets_snapshot(os.getenv("OPSPILOT_APPROVAL_DATA_PATH", DEFAULT_PERSIST_PATH))


def _map_severity(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if s in ("critical", "fatal", "page", "p0", "p1"):
        return "P1"
    if s in ("warning", "warn", "p2"):
        return "P2"
    return "P3"


def ingest_alertmanager_v4(
    payload: Dict[str, Any],
    retriever: Any = None,
    active_alerts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """解析 Alertmanager v4 Webhook 载荷：firing 建单/去重，resolved 自动关单。"""
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        alerts = [payload] if payload.get("status") or payload.get("labels") else []

    created_ids: List[str] = []
    deduped_ids: List[str] = []
    resolved_ids: List[str] = []
    group_key = str(payload.get("groupKey") or "")
    callback_url = str(payload.get("callback_url") or "").strip() or None

    for alert in alerts:
        status = str(alert.get("status") or payload.get("status") or "firing").lower()
        labels = alert.get("labels") or {}
        annotations = alert.get("annotations") or {}
        fingerprint = str(alert.get("fingerprint") or group_key or uuid.uuid4().hex[:12])
        alert_name = str(labels.get("alertname") or labels.get("alert_name") or "PrometheusAlert")
        service = str(labels.get("service") or labels.get("app") or labels.get("job") or "unknown-service")
        env = str(labels.get("env") or labels.get("environment") or "production")
        severity = _map_severity(labels.get("severity") or "critical")
        source_ref = str(alert.get("generatorURL") or payload.get("externalURL") or "")
        incident_id = f"inc-am-{fingerprint[:12]}"
        if status == "resolved":
            with approval_manager.lock:
                for t in approval_manager.tickets.values():
                    if t.external_id == fingerprint and t.status in (
                        ApprovalStatus.PENDING,
                        ApprovalStatus.PENDING_REVIEW_1,
                    ):
                        t.status = ApprovalStatus.SKIPPED
                        t.completed_at = time.time()
                        t.timeline.append({"event": "alertmanager_resolved", "ts": time.time()})
                        resolved_ids.append(t.ticket_id)
            if active_alerts is not None:
                for a in active_alerts:
                    if a.get("id") == incident_id and a.get("status") in ("PENDING", "REQUIRES_APPROVAL"):
                        a["status"] = "HEALED"
            continue

        matched_rb = None
        proposed_cmd = str(annotations.get("remediation_command") or "").strip()
        rollback_cmd = str(annotations.get("rollback_command") or "").strip()
        if retriever is not None:
            hits = retriever.search_runbook(f"{alert_name} {service} {annotations.get('summary', '')}", top_k=1)
            if hits:
                top_rb = hits[0].runbook if hasattr(hits[0], "runbook") else hits[0]
                matched_rb = MatchedRunbookInfo(
                    runbook_id=top_rb.id,
                    title=top_rb.title,
                    similarity_score=round(float(getattr(hits[0], "score", 0.9)), 3),
                )
                sr = top_rb.standard_remediation or {}
                proposed_cmd = proposed_cmd or str(sr.get("command") or "")
                rollback_cmd = rollback_cmd or str(sr.get("rollback_command") or "")

        ns = str(labels.get("namespace") or "production")
        if not proposed_cmd:
            proposed_cmd = f"kubectl rollout restart deployment/{service} -n {ns}"
        if not rollback_cmd:
            rollback_cmd = f"kubectl rollout undo deployment/{service} -n {ns}"

        summary = sanitize_diagnostic_text(str(annotations.get("summary") or annotations.get("description") or alert_name))
        target_host = str(labels.get("instance") or f"{ns}/{service}")
        blast = BlastRadiusCalculator.calculate(service, proposed_cmd).model_dump()
        ticket = ApprovalTicket(
            ticket_id=f"TKT-AM-{fingerprint[:8]}",
            incident_id=incident_id,
            interrupt_id=f"am:{fingerprint}",
            service_name=service,
            alert_name=alert_name,
            severity=severity,
            target_host=sanitize_diagnostic_text(target_host),
            target_host_real=target_host,
            proposed_command=proposed_cmd,
            rollback_command=rollback_cmd,
            action_description=summary,
            root_cause_summary=f"Alertmanager v4 告警触发: {summary}",
            attribution=DiagnosticAttribution(component=service, root_cause=summary),
            matched_runbook=matched_rb,
            blast_radius=blast,
            risk_level="CRITICAL" if severity == "P1" else "HIGH",
            source_type="alertmanager",
            source_ref=source_ref,
            external_id=fingerprint,
            environment=env,
            callback_url=callback_url,
        )
        res_ticket, is_new = approval_manager.create_or_dedup_ticket(ticket)
        if is_new:
            created_ids.append(res_ticket.ticket_id)
            if active_alerts is not None and not any(a.get("id") == incident_id for a in active_alerts):
                active_alerts.insert(0, {
                    "id": incident_id,
                    "service_name": service,
                    "alert_name": alert_name,
                    "severity": severity,
                    "status": "REQUIRES_APPROVAL",
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "source": "alertmanager",
                    "raw_logs": summary,
                    "remediation_cmd": proposed_cmd,
                })
        else:
            deduped_ids.append(res_ticket.ticket_id)

    _persist_if_enabled()
    return {
        "success": True,
        "created": created_ids,
        "deduped": deduped_ids,
        "resolved": resolved_ids,
    }


def ingest_change_request(
    body: Dict[str, Any],
    validate_fn: Callable[[str], Dict[str, Any]],
) -> Tuple[int, Dict[str, Any]]:
    """接入 ITSM / CI-CD 生产变更单，强制配对回滚原语与 AST 安全校验。"""
    service_name = str(body.get("service_name") or "").strip()
    proposed_command = str(body.get("proposed_command") or "").strip()
    rollback_command = str(body.get("rollback_command") or "").strip()
    if not service_name or not proposed_command:
        return 400, {"success": False, "error": "service_name 与 proposed_command 不能为空"}
    if not rollback_command:
        return 400, {"success": False, "error": "安全红线拦截: 生产变更单必须提供配对回滚原语 (rollback_command)"}

    safety = validate_fn(proposed_command)
    if not safety.get("valid", False):
        return 400, {"success": False, "error": f"拟执行指令被 AST 审计拦截: {safety.get('message', '')}"}

    change_id = str(body.get("change_id") or f"CR-{uuid.uuid4().hex[:8].upper()}").strip()
    title = str(body.get("title") or f"变更申请: {service_name}").strip()
    env = str(body.get("environment") or "production").strip()
    requester = str(body.get("requester") or "ci-cd-bot").strip()
    rationale = sanitize_diagnostic_text(str(body.get("rationale") or title))
    target_host = str(body.get("target_host") or f"{env}/{service_name}").strip()
    callback_url = str(body.get("callback_url") or "").strip() or None
    risk_level = str(body.get("risk_level") or "HIGH").upper()

    blast = BlastRadiusCalculator.calculate(service_name, proposed_command).model_dump()
    ticket = ApprovalTicket(
        ticket_id=f"TKT-{change_id}",
        incident_id=change_id,
        interrupt_id=f"cr:{change_id}",
        service_name=service_name,
        alert_name=title,
        severity="P1" if risk_level == "CRITICAL" else "P2",
        target_host=sanitize_diagnostic_text(target_host),
        target_host_real=target_host,
        proposed_command=proposed_command,
        rollback_command=rollback_command,
        action_description=f"由 {requester} 提交的生产变更申请 ({env})",
        root_cause_summary=rationale,
        attribution=DiagnosticAttribution(component=service_name, root_cause=rationale),
        blast_radius=blast,
        risk_level=risk_level,
        source_type=str(body.get("source_type") or "itsm_change"),
        source_ref=str(body.get("source_ref") or change_id),
        external_id=change_id,
        environment=env,
        callback_url=callback_url,
    )
    res_ticket, is_new = approval_manager.create_or_dedup_ticket(ticket)
    _persist_if_enabled()
    return 200 if not is_new else 201, {
        "success": True,
        "created": is_new,
        "ticket": res_ticket.to_dict(),
    }


def format_outbound_notification(event_type: str, ticket: ApprovalTicket, target_url: str) -> Dict[str, Any]:
    """按目标 Webhook URL 自动适配飞书、钉钉、Slack 或通用 JSON 载荷。"""
    url_lower = target_url.lower()
    summary = (
        f"[OpsPilot 审批通知] {event_type}\n"
        f"工单: {ticket.ticket_id} | 服务: {ticket.service_name} ({ticket.environment})\n"
        f"来源: {ticket.source_type} | 状态: {ticket.status.value}\n"
        f"指令: {ticket.proposed_command}\n"
        f"回滚: {ticket.rollback_command or '无'}"
    )
    if "feishu" in url_lower or "larksuite" in url_lower:
        return {"msg_type": "text", "content": {"text": summary}}
    if "dingtalk" in url_lower:
        return {"msgtype": "text", "text": {"content": summary}}
    if "slack" in url_lower:
        return {"text": summary}
    return {
        "event_type": event_type,
        "ticket_id": ticket.ticket_id,
        "incident_id": ticket.incident_id,
        "external_id": ticket.external_id,
        "source_type": ticket.source_type,
        "environment": ticket.environment,
        "service_name": ticket.service_name,
        "status": ticket.status.value,
        "proposed_command": ticket.proposed_command,
        "rollback_command": ticket.rollback_command,
        "timestamp": time.time(),
    }


def _send_callback_sync(event_type: str, ticket: ApprovalTicket, target_url: str) -> Dict[str, Any]:
    payload_bytes = json.dumps(
        format_outbound_notification(event_type, ticket, target_url), ensure_ascii=False
    ).encode("utf-8")
    req_headers = {"Content-Type": "application/json; charset=utf-8"}
    secret = os.getenv("OPSPILOT_WEBHOOK_SECRET", "").strip()
    if secret:
        ts = str(int(time.time()))
        req_headers["X-OpsPilot-Timestamp"] = ts
        req_headers["X-OpsPilot-Signature"] = generate_webhook_signature(payload_bytes, ts, secret=secret)
    record: Dict[str, Any] = {
        "event_type": event_type,
        "target": target_url.split("?")[0],
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    try:
        req = urllib.request.Request(target_url, data=payload_bytes, headers=req_headers, method="POST")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            record["status_code"] = resp.status
            record["ok"] = 200 <= resp.status < 300
    except Exception as e:
        record["ok"] = False
        record["error"] = sanitize_diagnostic_text(str(e))[:160]
    with approval_manager.lock:
        ticket.notification_deliveries.append(record)
        ticket.notification_deliveries = ticket.notification_deliveries[-10:]
    _persist_if_enabled()
    return record


def dispatch_approval_callback(event_type: str, ticket: ApprovalTicket, async_send: bool = True) -> None:
    """将审批决策同步回 callback_url 或全局 OPSPILOT_NOTIFY_WEBHOOK_URL。"""
    _persist_if_enabled()
    target_url = (ticket.callback_url or os.getenv("OPSPILOT_NOTIFY_WEBHOOK_URL", "")).strip()
    if not target_url:
        return
    if async_send:
        threading.Thread(target=_send_callback_sync, args=(event_type, ticket, target_url), daemon=True).start()
    else:
        _send_callback_sync(event_type, ticket, target_url)


def save_tickets_snapshot(path: str = DEFAULT_PERSIST_PATH) -> None:
    with _persist_lock:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with approval_manager.lock:
            payload = [t.model_dump() for t in approval_manager.tickets.values()]
        tmp_path = f"{path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)


def load_tickets_snapshot(path: str = DEFAULT_PERSIST_PATH) -> int:
    if not os.path.exists(path):
        return 0
    with _persist_lock:
        with open(path, "r", encoding="utf-8") as f:
            raw_list = json.load(f)
        loaded = 0
        with approval_manager.lock:
            for item in raw_list:
                ticket = ApprovalTicket(**item)
                if ticket.ticket_id not in approval_manager.tickets:
                    approval_manager.tickets[ticket.ticket_id] = ticket
                    loaded += 1
        return loaded
