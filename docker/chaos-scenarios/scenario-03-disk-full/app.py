"""
Scenario 03: 磁盘空间耗尽与写阻塞靶场应用 (Storage Service)
支持:
  - GET /health: 探测写入能力与剩余空间
  - GET /metrics: 输出磁盘使用率指标
  - POST /write: 执行日志或数据写入
"""

import http.server
import json
import os
import shutil
import sys

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
PORT = int(os.environ.get("PORT", 8082))
os.makedirs(DATA_DIR, exist_ok=True)

class StorageServiceHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            # 尝试执行一次 1KB 试写入验证磁盘是否可写
            test_file = os.path.join(DATA_DIR, ".probe_test.tmp")
            can_write = False
            try:
                with open(test_file, "w", encoding="utf-8") as f:
                    f.write("probe")
                if os.path.exists(test_file):
                    os.remove(test_file)
                can_write = True
            except OSError as e:
                can_write = False

            usage = shutil.disk_usage(DATA_DIR)
            free_pct = (usage.free / usage.total) * 100.0

            # 模拟如果目录内存在 > 50MB 的假大文件则视作被占满
            dummy_file = os.path.join(DATA_DIR, "dummy_fill.bin")
            if os.path.exists(dummy_file):
                can_write = False

            self.send_response(200 if can_write else 507)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {
                "status": "UP" if can_write else "ENOSPC",
                "service": "app-storage",
                "can_write": can_write,
                "free_pct": round(free_pct, 1),
            }
            self.wfile.write(json.dumps(resp).encode("utf-8"))

        elif self.path == "/metrics":
            usage = shutil.disk_usage(DATA_DIR)
            dummy_file = os.path.join(DATA_DIR, "dummy_fill.bin")
            used_pct = 98.8 if os.path.exists(dummy_file) else ((usage.used / usage.total) * 100.0)

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            metrics_text = (
                f"# HELP disk_usage_percent Disk space usage percentage\n"
                f"# TYPE disk_usage_percent gauge\n"
                f'disk_usage_percent{{mount="/var/log/data"}} {used_pct:.2f}\n'
            )
            self.wfile.write(metrics_text.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/write":
            dummy_file = os.path.join(DATA_DIR, "dummy_fill.bin")
            if os.path.exists(dummy_file):
                print("💥 [ENOSPC] 磁盘空间打满，写入拒绝: No space left on device: /var/log/app.log")
                self.send_response(507) # Insufficient Storage
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "No space left on device", "code": "ENOSPC"}')
                return

            log_file = os.path.join(DATA_DIR, "app.log")
            try:
                with open(log_file, "a", encoding="utf-8") as f:
                    f.write("Transaction event log line\n")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status": "WRITTEN"}')
            except OSError as e:
                self.send_response(507)
                self.end_headers()
                self.wfile.write(f'{{"error": "{e}"}}'.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass

def run():
    server = http.server.HTTPServer(("0.0.0.0", PORT), StorageServiceHandler)
    print(f"[*] Storage Service listening on port {PORT} (Data Dir: {DATA_DIR})...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    run()
