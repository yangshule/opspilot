"""
Phase 1 Web Server 核心接口及 SSE 流式诊断集成验证
"""
import sys
import os
import json
import time
import threading
import urllib.request
import urllib.error

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "py-brain"))

from web.server import run_web_server

def test_phase1_endpoints():
    test_port = 8991
    server = run_web_server(port=test_port)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1)

    base_url = f"http://127.0.0.1:{test_port}"

    try:
        # 1. 验证首页与静态资源加载
        req = urllib.request.Request(f"{base_url}/")
        with urllib.request.urlopen(req) as resp:
            content = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "OpsPilot" in content
            assert "chart.js" in content.lower()
            assert "qpsLatencyChart" in content
            print("[+] 1. HTML 首页与 Chart.js 静态注入验证通过")

        # 2. 验证 /app.js 包含新增的 Chart 初始化和 SSE 逻辑
        req = urllib.request.Request(f"{base_url}/app.js")
        with urllib.request.urlopen(req) as resp:
            content = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "qpsLatencyChart" in content
            assert "EventSource" in content
            assert "ALERT_PRESETS" in content
            assert "runbook-table-body" in content
            print("[+] 2. app.js 前端脚本功能组件与 SOP 知识库表格映射验证通过")

        # 2.1 验证 /api/runbooks 预案列表加载
        req = urllib.request.Request(f"{base_url}/api/runbooks")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert "runbooks" in data
            assert len(data["runbooks"]) > 0
            rb = data["runbooks"][0]
            assert "id" in rb and "title" in rb and "symptoms" in rb and "standard_remediation" in rb
            print(f"[+] 2.1 SOP 预案知识库接口正常, 载入预案数: {len(data['runbooks'])}")

        # 3. 验证 /api/metrics 包含动态滑动窗口时序数据 (history)
        req = urllib.request.Request(f"{base_url}/api/metrics")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert "services" in data
            assert "history" in data
            assert len(data["history"]) > 0
            latest = data["history"][-1]
            assert "qps" in latest and "latency" in latest and "error_rate" in latest
            print(f"[+] 3. /api/metrics 时序数据正常, 样本数: {len(data['history'])}, 最新 QPS: {latest['qps']}")

        # 4. 验证 /api/alerts/trigger 故障模拟注入
        alert_payload = {
            "service_name": "payment-gateway",
            "alert_name": "HighHttp5xxRateAndLatencySpike",
            "severity": "P1",
            "raw_logs": "Connection refused to upstream trade-svc on 10.200.4.15:8080",
            "metrics": {"error_rate": 0.45, "p99_latency_ms": 1500.0, "qps": 2200}
        }
        req = urllib.request.Request(
            f"{base_url}/api/alerts/trigger",
            data=json.dumps(alert_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 201
            assert data["success"] is True
            new_id = data["alert"]["id"]
            print(f"[+] 4. /api/alerts/trigger 成功注入新告警: {new_id}")

        # 5. 验证 SSE 流式诊断 /api/workflow/diagnose/stream
        req = urllib.request.Request(f"{base_url}/api/workflow/diagnose/stream?alert_id={new_id}")
        with urllib.request.urlopen(req, timeout=60) as resp:
            assert resp.status == 200
            content_type = resp.headers.get("Content-Type", "")
            assert "text/event-stream" in content_type

            events_received = []
            start_time = time.time()
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if line.startswith("event: "):
                    evt = line.replace("event: ", "").strip()
                    events_received.append(evt)
                    print(f"    -> 捕获 SSE 事件: {evt}")
                if "pipeline_finished" in events_received:
                    break
                if time.time() - start_time > 50:
                    break

            print(f"[+] 5. SSE 流式通道成功接收到事件序列: {events_received}")
            assert "pipeline_start" in events_received
            assert "step_start" in events_received
            assert "step_done" in events_received
            assert "pipeline_finished" in events_received

        print("\n========================================================")
        print("🎉 [Phase 1 全量集成测试验证通过！所有接口与前端组件均正常]")
        print("========================================================\n")

    finally:
        server.shutdown()
        server.server_close()

if __name__ == "__main__":
    test_phase1_endpoints()
