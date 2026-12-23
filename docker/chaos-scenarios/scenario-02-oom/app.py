"""
Scenario 02: 内存泄漏与 OOM 靶场微服务应用 (Payment Service)
支持:
  - GET /health: 健康探针
  - GET /metrics: Prometheus 指标
  - POST /leak: 模拟大对象内存泄漏
"""

import http.server
import json
import os
import sys
import time

MEMORY_LEAK_HOLDER = []
PORT = int(os.environ.get("PORT", 8081))
MAX_HEAP_MB = int(os.environ.get("MAX_HEAP_MB", 64))

class PaymentServiceHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global MEMORY_LEAK_HOLDER
        if self.path == "/health":
            current_mb = len(MEMORY_LEAK_HOLDER) * 5
            is_healthy = current_mb < (MAX_HEAP_MB * 0.85)
            self.send_response(200 if is_healthy else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {
                "status": "UP" if is_healthy else "CRITICAL",
                "service": "app-payment",
                "allocated_mb": current_mb,
                "max_heap_mb": MAX_HEAP_MB,
            }
            self.wfile.write(json.dumps(resp).encode("utf-8"))
        elif self.path == "/metrics":
            current_bytes = len(MEMORY_LEAK_HOLDER) * 5 * 1024 * 1024
            mem_pct = min(100.0, (current_bytes / (MAX_HEAP_MB * 1024 * 1024)) * 100.0)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            metrics_text = (
                f"# HELP container_memory_usage_percent Memory usage percentage\n"
                f"# TYPE container_memory_usage_percent gauge\n"
                f'container_memory_usage_percent{{service="app-payment"}} {mem_pct:.2f}\n'
                f"# HELP process_resident_memory_bytes Resident memory bytes\n"
                f"# TYPE process_resident_memory_bytes gauge\n"
                f'process_resident_memory_bytes{{service="app-payment"}} {current_bytes}\n'
            )
            self.wfile.write(metrics_text.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global MEMORY_LEAK_HOLDER
        if self.path == "/leak":
            try:
                # 每次泄露 30MB 连续内存块
                block = b"X" * (30 * 1024 * 1024)
                MEMORY_LEAK_HOLDER.append(block)
                total_mb = len(MEMORY_LEAK_HOLDER) * 30
                print(f"[!] 内存持续泄露: 已占用 {total_mb} MB / 限额 {MAX_HEAP_MB} MB")

                if total_mb >= MAX_HEAP_MB:
                    print("💥 [CRITICAL] 内存超限，触发系统 OOM-Killer 崩溃退出 (Exit Code: 137)")
                    sys.stdout.flush()
                    # 模拟 OOM 崩溃退出
                    os._exit(137)

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "LEAKING", "allocated_mb": total_mb}).encode("utf-8"))
            except MemoryError:
                print("💥 [MemoryError] 操作系统物理分配拒绝，容器崩溃")
                os._exit(137)
        elif self.path == "/reset":
            MEMORY_LEAK_HOLDER.clear()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "RESET"}')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # 静默常规探测日志
        pass

def run():
    server = http.server.HTTPServer(("0.0.0.0", PORT), PaymentServiceHandler)
    print(f"[*] Payment Service (OOM Target) listening on port {PORT} (Max Heap: {MAX_HEAP_MB}MB)...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    run()
