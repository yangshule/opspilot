"""
OpsPilot AIOps 综合运维管理平台后端 HTTP 服务 (Thin Orchestrator)
职责已按领域拆分至 web/state.py、web/sandbox_ops.py 与 web/routes/{observability,diagnosis,security_ops}.py。
"""

import os
import sys
import json
import mimetypes
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Any, Optional

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PY_BRAIN_DIR = os.path.dirname(CURRENT_DIR)
PROJECT_ROOT = os.path.dirname(PY_BRAIN_DIR)
FRONTEND_DIST_DIR = os.path.join(PROJECT_ROOT, "frontend", "dist")

if PY_BRAIN_DIR not in sys.path:
    sys.path.insert(0, PY_BRAIN_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from agent.security.http_policy import apply_cors_headers, sanitize_diagnostic_text
from web.state import (  # noqa: F401  (向后兼容导出)
    ACTIVE_ALERTS,
    METRIC_HISTORY,
    CHAOS_PROBE_STATE,
    OPS_DAEMON_URL,
    chaos_ctrl,
    linux_chaos_lab,
    approval_manager,
    auth_service,
    terminal_manager,
    security_analytics_engine,
    unified_log_service,
    service_governance_engine,
    linux_host_manager,
    retriever,
    daemon_client,
    copilot_engine,
    get_chaos_probe_info,
    get_system_status,
    get_service_metrics,
    update_metric_history,
    UserProfile,
)
from web.sandbox_ops import validate_command_safety  # noqa: F401
from web.routes import observability, diagnosis, security_ops, webhooks

ROUTE_MODULES = (observability, diagnosis, security_ops, webhooks)


class OpsWorkbenchRequestHandler(BaseHTTPRequestHandler):
    """OpsPilot HTTP 请求路由器：托管 SPA 静态产物、CORS 白名单并将 /api/* 分发至领域模块。"""

    def log_message(self, format, *args):
        if "GET /api/metrics" in format % args or "GET /api/status" in format % args:
            return
        super().log_message(format, *args)

    def _send_json(self, status_code: int, data: Any):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        apply_cors_headers(self, methods="GET, POST, DELETE, OPTIONS", headers="Content-Type, Authorization")
        self.end_headers()
        self.wfile.write(body)

    def _get_authenticated_user(self) -> Optional[UserProfile]:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            try:
                return auth_service.get_current_user(token)
            except Exception:
                return None
        return None

    def _serve_file(self, filepath: str, content_type: str):
        if not os.path.exists(filepath):
            self.send_error(404, f"File not found: {os.path.basename(filepath)}")
            return
        with open(filepath, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(content)

    def _serve_spa(self, req_path: str):
        dist_root = os.path.realpath(FRONTEND_DIST_DIR)
        index_file = os.path.join(dist_root, "index.html")
        if not os.path.isfile(index_file):
            hint = (
                "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
                "<title>OpsPilot Frontend Not Built</title></head>"
                "<body style='font-family:sans-serif;padding:32px;line-height:1.6;'>"
                "<h2>OpsPilot 前端静态产物未构建</h2>"
                "<p>请在项目根目录执行: <code>cd frontend &amp;&amp; npm install &amp;&amp; npm run build</code>，"
                "或运行 Vite 开发服务器 (<code>npm run dev</code>)。</p>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(hint)))
            self.end_headers()
            self.wfile.write(hint)
            return

        rel_path = urllib.parse.unquote(req_path).lstrip("/")
        if rel_path:
            candidate = os.path.realpath(os.path.join(dist_root, rel_path))
            try:
                within_dist = os.path.commonpath([dist_root, candidate]) == dist_root
            except ValueError:
                within_dist = False
            if within_dist and os.path.isfile(candidate):
                guessed_type, _ = mimetypes.guess_type(candidate)
                content_type = guessed_type or "application/octet-stream"
                if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
                    content_type = f"{content_type}; charset=utf-8"
                return self._serve_file(candidate, content_type)
        return self._serve_file(index_file, "text/html; charset=utf-8")

    def do_OPTIONS(self):
        self.send_response(204)
        apply_cors_headers(self, methods="GET, POST, DELETE, OPTIONS", headers="Content-Type, Authorization")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            return self._serve_spa(path)
        for mod in ROUTE_MODULES:
            if mod.handle_get(self, path, parsed) is not False:
                return
        self._send_json(404, {"error": "Not Found", "path": path})

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        for mod in ROUTE_MODULES:
            if mod.handle_delete(self, path) is not False:
                return
        self._send_json(404, {"error": "Not Found", "path": path})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length) if content_length > 0 else b"{}"
        self._last_raw_body = post_data
        try:
            body = json.loads(post_data.decode("utf-8")) if post_data else {}
        except Exception:
            body = {}
        for mod in ROUTE_MODULES:
            if mod.handle_post(self, path, body) is not False:
                return
        self._send_json(404, {"error": "Not Found", "path": path})


def run_web_server(port: int = 8888, host: str = "0.0.0.0") -> ThreadingHTTPServer:
    """启动多线程 Web 服务器"""
    if os.getenv("OPSPILOT_APPROVAL_PERSIST", "").strip() in ("1", "true", "yes"):
        from agent.approval.production_bridge import load_tickets_snapshot, DEFAULT_PERSIST_PATH
        load_tickets_snapshot(os.getenv("OPSPILOT_APPROVAL_DATA_PATH", DEFAULT_PERSIST_PATH))
    server = ThreadingHTTPServer((host, port), OpsWorkbenchRequestHandler)
    actual_port = server.server_address[1]
    server.actual_port = actual_port
    print(f"\n==========================================================================")
    print(f"[+] OpsPilot AIOps 智能运维工作台 Web 控制中心已启动！")
    print(f"[+] 本地访问地址: http://127.0.0.1:{actual_port}")
    print(f"[+] 外部网络地址: http://{host}:{actual_port}")
    print(f"[*] 控制台特色: 综合监控态势大盘、多智能体协同流水线画布、人机协同审批中心、")
    print(f"               Docker 混沌故障演练靶场、DeepSeek 驱动的 AI SRE Copilot 终端")
    print(f"==========================================================================\n")
    return server


if __name__ == "__main__":
    srv = run_web_server(port=8888)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Web 服务器已平滑退出。")
        srv.server_close()
