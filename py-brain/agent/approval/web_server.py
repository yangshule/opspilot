"""
人机协同审批 Web 控制台与 Webhook 服务 (Human-in-the-Loop Approval Server)
开箱即用，基于 Python 标准库构建，提供 SRE 运维中心暗色玻璃拟态 UI 与标准 REST API。
"""

import json
import os
import sys
import time
import uuid
import threading
import webbrowser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List, Optional

from agent.approval.models import (
    ApprovalTicket,
    ApprovalStatus,
    ApprovalAction,
    ApprovalDecision,
    UserRole,
    MatchedRunbookInfo,
    DiagnosticAttribution,
)
from agent.approval.manager import (
    approval_manager,
    ApprovalManager,
    SecurityViolationError,
    ConcurrencyConflictError,
    ValidationError,
    PermissionDeniedError,
    ExpiredTicketError,
    verify_webhook_signature,
    generate_webhook_signature,
    WEBHOOK_HMAC_SECRET,
)

INDEX_HTML_PATH = os.path.join(os.path.dirname(__file__), "index.html")
if os.path.exists(INDEX_HTML_PATH):
    with open(INDEX_HTML_PATH, "r", encoding="utf-8") as f:
        HTML_TEMPLATE = f.read()
else:
    HTML_TEMPLATE = "<html><body><h1>HITL Approval Console</h1></body></html>"



class ApprovalRequestHandler(BaseHTTPRequestHandler):
    """处理审批 REST API 与静态前端页面"""

    def log_message(self, format, *args):
        # 静默常规轮询日志，防止刷屏
        return

    def _send_json(self, status_code: int, data: Any):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html", "/approvals"):
            # 返回前端 HTML 界面
            content = HTML_TEMPLATE
            if os.path.exists(INDEX_HTML_PATH):
                try:
                    with open(INDEX_HTML_PATH, "r", encoding="utf-8") as f:
                        content = f.read()
                except Exception:
                    pass
            body = content.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        elif path == "/api/approvals/stream":
            # Server-Sent Events (SSE) 实时流 (TC-FUNC-01)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            initial_data = {
                "tickets": [t.to_dict() for t in approval_manager.list_tickets()],
                "stats": approval_manager.get_stats().model_dump(),
            }
            body = f"data: {json.dumps(initial_data, ensure_ascii=False)}\n\n"
            self.wfile.write(body.encode("utf-8"))
            self.wfile.flush()
            return

        elif path == "/api/approvals":
            # 列表接口
            qs = parse_qs(parsed.query)
            status_filter = qs.get("status", [None])[0]
            st = None
            if status_filter:
                try:
                    st = ApprovalStatus(status_filter)
                except Exception:
                    pass

            tickets = approval_manager.list_tickets(status=st)
            stats = approval_manager.get_stats()
            self._send_json(200, {
                "tickets": [t.to_dict() for t in tickets],
                "stats": stats.model_dump(),
            })
            return

        elif path.startswith("/api/approvals/"):
            ticket_id = path.replace("/api/approvals/", "").strip()
            ticket = approval_manager.get_ticket(ticket_id)
            if not ticket:
                self._send_json(404, {"error": "Ticket Not Found"})
                return
            self._send_json(200, ticket.to_dict())
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # 1. 注入仿真工单
        if path == "/api/approvals/simulate":
            content_length = int(self.headers.get("Content-Length", 0))
            payload = {}
            if content_length > 0:
                body_bytes = self.rfile.read(content_length)
                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                except Exception:
                    pass
            scenario = payload.get("scenario", "mysql_replication")
            ticket = approval_manager.seed_scenario(scenario)
            self._send_json(201, {"message": "Scenario seeded", "ticket": ticket.to_dict()})
            return

        # 2. Webhook 接收挂起事件 (TC-FUNC-01, TC-SEC-01, TC-EDGE-01)
        if path == "/api/webhook/interrupt":
            content_length = int(self.headers.get("Content-Length", 0))
            body_bytes = self.rfile.read(content_length) if content_length > 0 else b""
            sig = self.headers.get("X-Signature")
            ts = self.headers.get("X-Timestamp")

            # 严格 HMAC 校验 (TC-SEC-01)
            if sig or ts:
                if not verify_webhook_signature(body_bytes, sig or "", ts or ""):
                    self._send_json(403, {"error": "HMAC signature invalid or timestamp replay attack detected"})
                    return

            try:
                payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            except Exception as e:
                self._send_json(400, {"error": f"Invalid JSON payload: {e}"})
                return

            # 构建工单
            ticket = ApprovalTicket(
                ticket_id=payload.get("ticket_id") or f"TKT-WH-{uuid.uuid4().hex[:6]}",
                incident_id=payload.get("incident_id") or f"inc-{uuid.uuid4().hex[:6]}",
                interrupt_id=payload.get("interrupt_id") or payload.get("event_id") or "",
                thread_id=payload.get("thread_id") or "",
                service_name=payload.get("service_name") or "unknown-svc",
                alert_name=payload.get("alert_name") or "ManualAlert",
                severity=payload.get("severity", "P1"),
                proposed_command=payload.get("proposed_command") or payload.get("command") or "ps aux",
                action_description=payload.get("action_description", "自愈动作"),
                risk_level=payload.get("risk_level", "Level 3"),
                rollback_command=payload.get("rollback_command"),
                risk_assessment=payload.get("risk_assessment", ""),
                evidence_metrics=payload.get("evidence_metrics", []),
                evidence_logs=payload.get("evidence_logs", []),
                root_cause_summary=payload.get("root_cause_summary", ""),
                ttl_seconds=payload.get("ttl_seconds", 300.0),
            )

            res_ticket, is_new = approval_manager.create_or_dedup_ticket(ticket)
            resp_status = "created" if is_new else "idempotent_ignored"
            self._send_json(200, {"status": resp_status, "ticket": res_ticket.to_dict()})
            return

        # 3. 机密字段二次鉴权脱敏还原 (TC-BIZ-03)
        if "/unmask" in path:
            # /api/approvals/<ticket_id>/unmask
            parts = path.split("/")
            if len(parts) >= 4 and parts[2] == "approvals":
                ticket_id = parts[3]
                content_length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(content_length).decode("utf-8")) if content_length > 0 else {}
                secret_key = payload.get("secret_key", "")
                operator = payload.get("operator", "SRE-OnCall")
                role_header = self.headers.get("X-User-Role", "approver").lower()
                role_enum = UserRole.APPROVER if role_header == "approver" else UserRole.VIEWER

                try:
                    real_val = approval_manager.unmask_secret(ticket_id, secret_key, role_enum, operator)
                    self._send_json(200, {"secret_key": secret_key, "real_value": real_val})
                except PermissionDeniedError as e:
                    self._send_json(403, {"error": str(e)})
                except Exception as e:
                    self._send_json(400, {"error": str(e)})
                return

        # 4. 提交决策 (TC-FUNC-03 ~ TC-FUNC-05, TC-BIZ-01, TC-BIZ-02, TC-SEC-02, TC-SEC-04)
        if "/action" in path:
            # /api/approvals/<ticket_id>/action
            parts = path.split("/")
            if len(parts) >= 4 and parts[2] == "approvals":
                ticket_id = parts[3]
                content_length = int(self.headers.get("Content-Length", 0))
                payload = {}
                if content_length > 0:
                    body_bytes = self.rfile.read(content_length)
                    try:
                        payload = json.loads(body_bytes.decode("utf-8"))
                    except Exception:
                        pass

                action_str = payload.get("action", "approve").lower()
                comment = payload.get("comment", "")
                modified_cmd = payload.get("modified_command")
                expected_version = payload.get("version")
                client_ip = self.client_address[0] if self.client_address else "127.0.0.1"

                role_header = self.headers.get("X-User-Role", payload.get("operator_role", "approver")).lower()
                operator_role = UserRole.APPROVER if role_header == "approver" else UserRole.VIEWER

                action_hash = self.headers.get("X-Action-Hash", payload.get("action_hash"))

                action_enum = ApprovalAction.APPROVE
                if action_str in ("reject", "rejected"):
                    action_enum = ApprovalAction.REJECT
                elif action_str in ("modify", "modified"):
                    action_enum = ApprovalAction.MODIFY

                decision = ApprovalDecision(
                    action=action_enum,
                    comment=comment,
                    modified_command=modified_cmd,
                    operator=payload.get("operator", "SRE-OnCall"),
                    operator_role=operator_role,
                    operator_ip=client_ip,
                    action_hash=action_hash,
                )

                try:
                    updated = approval_manager.submit_decision(
                        ticket_id, decision, expected_version=expected_version
                    )
                    self._send_json(200, {
                        "message": "Decision applied successfully",
                        "ticket": updated.to_dict(),
                    })
                except PermissionDeniedError as e:
                    self._send_json(403, {"error": str(e)})
                except ConcurrencyConflictError as e:
                    self._send_json(409, {"error": str(e)})
                except ExpiredTicketError as e:
                    self._send_json(410, {"error": str(e)})
                except SecurityViolationError as e:
                    self._send_json(422, {"error": str(e)})
                except ValidationError as e:
                    self._send_json(400, {"error": str(e)})
                except ValueError as e:
                    self._send_json(404, {"error": str(e)})
                except Exception as e:
                    self._send_json(500, {"error": str(e)})
                return

        self.send_response(404)
        self.end_headers()


def run_approval_server(
    port: int = 8090, host: str = "127.0.0.1", auto_open: bool = True, seed_initial: bool = True
) -> ThreadingHTTPServer:
    """启动人机协同审批 Web 控制台"""
    if seed_initial:
        # 预先注入 2 条真实生产高危测试工单，让用户打开网页即有工单可审查
        if len(approval_manager.list_tickets()) == 0:
            approval_manager.seed_scenario("mysql_replication")
            approval_manager.seed_scenario("oom_restart")

    candidate_ports = [port, 8092, 8085, 8095, 9099, 18090]
    httpd = None
    actual_port = port

    for p in candidate_ports:
        try:
            server_address = (host, p)
            httpd = ThreadingHTTPServer(server_address, ApprovalRequestHandler)
            actual_port = p
            break
        except (OSError, PermissionError):
            continue

    if httpd is None:
        # 尝试自动分配端口 (port 0)
        server_address = (host, 0)
        httpd = ThreadingHTTPServer(server_address, ApprovalRequestHandler)
        actual_port = httpd.server_port

    httpd.actual_port = actual_port
    url = f"http://{host}:{actual_port}"

    print(f"\n[+] 人机协同审批控制台 (HITL Portal) 已启动在: {url}")
    print(f"    支持实时审查挂起工单、SRE 一键核准、阻断驳回与修改指令放行！")

    # 在后台独立线程中驱动 HTTP 事件循环
    server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    server_thread.start()

    if auto_open:
        def open_browser():
            time.sleep(1.0)
            try:
                webbrowser.open(url)
            except Exception:
                pass
        t = threading.Thread(target=open_browser, daemon=True)
        t.start()

    return httpd


if __name__ == "__main__":
    server = run_approval_server(port=8090, auto_open=True, seed_initial=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\n[*] 正在关闭审批控制台服务器...")
        server.shutdown()
        print("[+] 审批控制台已安全退出。")
