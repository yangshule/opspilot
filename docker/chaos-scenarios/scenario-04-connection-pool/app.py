"""
Scenario 04: 连接池耗尽靶场应用 (Trade Service)
模拟微服务连接池泄露与级联 504 Gateway Timeout
"""

import http.server
import json
import os
import sys
import time

MAX_POOL_SIZE = int(os.environ.get("MAX_POOL_SIZE", 3))
ACTIVE_CONNECTIONS = 0
PORT = int(os.environ.get("PORT", 8083))

class TradeServiceHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global ACTIVE_CONNECTIONS
        if self.path == "/health":
            # 尝试从池中获取连接
            if ACTIVE_CONNECTIONS >= MAX_POOL_SIZE:
                self.send_response(504) # Gateway Timeout / Connection Unavailable
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "DOWN",
                    "error": "Cannot get connection from pool: HikariPool connection is not available, request timed out after 3000ms",
                    "active_connections": ACTIVE_CONNECTIONS,
                    "max_connections": MAX_POOL_SIZE,
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "UP",
                    "active_connections": ACTIVE_CONNECTIONS,
                    "max_connections": MAX_POOL_SIZE,
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))

        elif self.path == "/metrics":
            exhausted = 1 if ACTIVE_CONNECTIONS >= MAX_POOL_SIZE else 0
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            metrics_text = (
                f"# HELP connection_pool_active_connections Active connections\n"
                f"# TYPE connection_pool_active_connections gauge\n"
                f'connection_pool_active_connections{{pool="trade-db"}} {ACTIVE_CONNECTIONS}\n'
                f"# HELP connection_pool_exhausted Is connection pool exhausted\n"
                f"# TYPE connection_pool_exhausted gauge\n"
                f'connection_pool_exhausted{{pool="trade-db"}} {exhausted}\n'
            )
            self.wfile.write(metrics_text.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global ACTIVE_CONNECTIONS
        if self.path == "/leak_conn":
            ACTIVE_CONNECTIONS += 1
            print(f"[!] 连接泄露: 当前占用连接 {ACTIVE_CONNECTIONS} / {MAX_POOL_SIZE}")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"active_connections": ACTIVE_CONNECTIONS}).encode("utf-8"))
        elif self.path == "/reset":
            ACTIVE_CONNECTIONS = 0
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "RESET"}')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass

def run():
    server = http.server.HTTPServer(("0.0.0.0", PORT), TradeServiceHandler)
    print(f"[*] Trade Service listening on port {PORT} (Max Pool Size: {MAX_POOL_SIZE})...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    run()
