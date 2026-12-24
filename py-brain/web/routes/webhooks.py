"""生产级外部 Webhook 接入路由：Prometheus Alertmanager v4 与 ITSM/CI-CD 变更单。"""

from typing import Any, Dict

from agent.approval.production_bridge import (
    ingest_alertmanager_v4,
    ingest_change_request,
    verify_incoming_webhook,
)
from web.sandbox_ops import validate_command_safety
from web.state import ACTIVE_ALERTS, retriever


def handle_get(handler, path: str, parsed) -> bool:
    return False


def handle_delete(handler, path: str) -> bool:
    return False


def handle_post(handler, path: str, body: Dict[str, Any]) -> bool:
    if path not in ("/api/webhooks/alertmanager", "/api/webhooks/change_request"):
        return False

    raw_body = getattr(handler, "_last_raw_body", b"")
    headers = dict(handler.headers.items()) if getattr(handler, "headers", None) else {}
    ok, reason = verify_incoming_webhook(raw_body, headers)
    if not ok:
        handler._send_json(401, {"success": False, "error": reason})
        return True

    if path == "/api/webhooks/alertmanager":
        result = ingest_alertmanager_v4(body, retriever=retriever, active_alerts=ACTIVE_ALERTS)
        handler._send_json(200, result)
        return True

    status_code, result = ingest_change_request(body, validate_fn=validate_command_safety)
    handler._send_json(status_code, result)
    return True
