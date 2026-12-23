"""
Scenario 05: 微服务网络分区与级联雪崩靶场应用 (Gateway & Order Downstream)
模拟跨可用区网络分区、丢包与级联超时 503/504，支持熔断降级自愈
"""

import http.server
import json
import os
import sys
import time

PORT = int(os.environ.get("PORT", 8084))
NETWORK_PARTITION = False
CIRCUIT_BREAKER_ENABLED = False


class GatewayServiceHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # 静默常规探测日志
        return

    def do_GET(self):
        global NETWORK_PARTITION, CIRCUIT_BREAKER_ENABLED

        if self.path == "/health":
            if NETWORK_PARTITION and not CIRCUIT_BREAKER_ENABLED:
                self.send_response(503)  # Service Unavailable
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "DOWN",
                    "error": "NetworkPartitionException: Connection timed out to order-service:8085 after 3000ms",
                    "downstream": "UNREACHABLE",
                    "circuit_breaker": "OPEN",
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))
            elif CIRCUIT_BREAKER_ENABLED:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "UP",
                    "mode": "FALLBACK_DEGRADED",
                    "circuit_breaker": "ENABLED",
                    "note": "Gateway recovered via circuit breaker fallback cache",
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "UP",
                    "downstream": "HEALTHY",
                    "circuit_breaker": "CLOSED",
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))

        elif self.path == "/api/orders":
            if NETWORK_PARTITION and not CIRCUIT_BREAKER_ENABLED:
                self.send_response(504)  # Gateway Timeout
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "FAILED",
                    "error": "Upstream order-service network unreachable (packet loss 100%)",
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))
            elif CIRCUIT_BREAKER_ENABLED:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "DEGRADED_SUCCESS",
                    "order_id": "ORD-FALLBACK-1001",
                    "data": "Cached order profile",
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "status": "SUCCESS",
                    "order_id": f"ORD-{int(time.time())}",
                    "latency_ms": 12,
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))

        elif self.path == "/metrics":
            partition_val = 1 if (NETWORK_PARTITION and not CIRCUIT_BREAKER_ENABLED) else 0
            latency_val = 3.0 if (NETWORK_PARTITION and not CIRCUIT_BREAKER_ENABLED) else 0.015
            cb_val = 1 if CIRCUIT_BREAKER_ENABLED else 0

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            metrics_text = (
                f"# HELP network_partition_active Is network partition active\n"
                f"# TYPE network_partition_active gauge\n"
                f'network_partition_active{{service="gateway-service"}} {partition_val}\n'
                f"# HELP gateway_upstream_latency_seconds Upstream latency\n"
                f"# TYPE gateway_upstream_latency_seconds gauge\n"
                f'gateway_upstream_latency_seconds{{target="order-service"}} {latency_val}\n'
                f"# HELP circuit_breaker_enabled Circuit breaker state\n"
                f"# TYPE circuit_breaker_enabled gauge\n"
                f'circuit_breaker_enabled{{service="gateway-service"}} {cb_val}\n'
            )
            self.wfile.write(metrics_text.encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global NETWORK_PARTITION, CIRCUIT_BREAKER_ENABLED

        if self.path == "/inject_partition":
            NETWORK_PARTITION = True
            CIRCUIT_BREAKER_ENABLED = False
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"message": "Network partition injected", "packet_loss": "100%"}).encode("utf-8"))

        elif self.path in ("/circuit_breaker/enable", "/remediate"):
            CIRCUIT_BREAKER_ENABLED = True
            NETWORK_PARTITION = False
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"message": "Circuit breaker fallback activated", "status": "UP"}).encode("utf-8"))

        elif self.path == "/reset":
            NETWORK_PARTITION = False
            CIRCUIT_BREAKER_ENABLED = False
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"message": "Network and circuit breaker reset to baseline"}).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()


def run_server():
    server_address = ("127.0.0.1", PORT)
    httpd = http.server.ThreadingHTTPServer(server_address, GatewayServiceHandler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    run_server()
