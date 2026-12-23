"""
Scenario 01: Nginx Gateway Ingress 靶场应用
监听 8088 端口，实时根据 nginx.conf 配置健康度响应 /health 探针
"""
import http.server
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PORT", 8088))

def check_config_healthy() -> bool:
    target_conf = os.path.join(BASE_DIR, "nginx.conf")
    if not os.path.exists(target_conf):
        return False
    try:
        with open(target_conf, "r", encoding="utf-8") as f:
            content = f.read()
        if "proxy_pas " in content or "unknown directive" in content:
            return False
        return "worker_connections" in content and "server" in content
    except Exception:
        return False

class NginxGatewayHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/health":
            is_healthy = check_config_healthy()
            self.send_response(200 if is_healthy else 500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {
                "status": "UP" if is_healthy else "CONFIG_SYNTAX_ERROR",
                "service": "nginx-gateway",
                "port": PORT,
                "config_valid": is_healthy
            }
            self.wfile.write(json.dumps(resp).encode("utf-8"))
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OpsPilot Nginx Gateway Ingress Normal")

if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), NginxGatewayHandler)
    server.serve_forever()
