"""
AIOps 混沌工程与动态探针大盘 (Phase 4) 单元与端到端自动化测试套件
验证:
  1. GET /api/chaos/scenarios 场景列表与健康探针时序数据回显
  2. GET /api/chaos/probe 实时单点与全量探针巡检
  3. POST /api/chaos/inject 真实故障注入、探针状态迁移动态 (200 OK -> 503 CRITICAL) 与大盘告警级联触发
  4. POST /api/chaos/heal SOP 自愈下发、受控沙箱执行、探针闭环复测 (503 -> 200 OK) 与大盘告警自愈
  5. 全量前端与后端文件 0 Emoji 规范校验
"""

import sys
import os
import json
import time
import urllib.request
import urllib.error
import threading
import re
from pathlib import Path

# 添加搜索路径
CURRENT_DIR = Path(__file__).resolve().parent
PY_BRAIN_DIR = CURRENT_DIR.parent
if str(PY_BRAIN_DIR) not in sys.path:
    sys.path.insert(0, str(PY_BRAIN_DIR))

from web.server import run_web_server, ACTIVE_ALERTS, chaos_ctrl


def test_phase4_chaos_endpoints():
    """启动测试 HTTP 服务并全量验证 Phase 4 混沌工程端到端能力"""
    server = run_web_server(port=18898, host="127.0.0.1")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)

    base_url = "http://127.0.0.1:18898"

    try:
        # 1. 验证 GET /api/chaos/scenarios
        print("\n[*] 1. 测试 /api/chaos/scenarios 靶场全景查询接口...")
        req = urllib.request.Request(f"{base_url}/api/chaos/scenarios")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert "scenarios" in data
            scs = data["scenarios"]
            assert len(scs) == 5
            assert "scenario-01-bad-config" in scs
            assert "scenario-02-oom" in scs
            assert "scenario-03-disk-full" in scs
            assert "scenario-04-connection-pool" in scs
            assert "scenario-05-network-partition" in scs

            # 验证附带的探针结构
            sample_sc = scs["scenario-01-bad-config"]
            assert "probe" in sample_sc
            assert sample_sc["probe"]["http_code"] in [200, 503]
            print(f"    [+] 成功查找到 5 大生产场景，附带探针时序: {sample_sc['probe']['status']}")

        # 2. 验证 GET /api/chaos/probe (单场景探测与全场景巡检)
        print("\n[*] 2. 测试 /api/chaos/probe 实时健康探针巡检接口...")
        # 单点探测
        req = urllib.request.Request(f"{base_url}/api/chaos/probe?scenario_id=scenario-01-bad-config")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert "probe" in data
            assert data["probe"]["status"] in ["HEALTHY", "CRITICAL"]
            print(f"    [+] 单点探针巡检成功: {data['probe']['http_code']} (耗时: {data['probe']['latency_ms']}ms)")

        # 全量探测
        req = urllib.request.Request(f"{base_url}/api/chaos/probe")
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert "probes" in data
            assert len(data["probes"]) == 5
            print(f"    [+] 全量探针巡检成功，完成 5 大靶场全节点探测")

        # 3. 验证 POST /api/chaos/inject (故障注入与探针状态转红)
        print("\n[*] 3. 测试 /api/chaos/inject 真实故障注入与探针双向波形状态迁移...")
        target_sc = "scenario-01-bad-config"
        req = urllib.request.Request(
            f"{base_url}/api/chaos/inject",
            data=json.dumps({"scenario_id": target_sc}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["success"] is True
            assert data["probe"]["status"] == "CRITICAL"
            assert data["probe"]["http_code"] == 503
            print(f"    [+] 故障注入成功！探针状态已转为: {data['probe']['http_code']} {data['probe']['status']}")

        # 验证大盘告警列表中已即刻注入对应的异常告警
        active_chaos_alerts = [a for a in ACTIVE_ALERTS if "chaos" in a.get("id", "") and a.get("status") == "PENDING"]
        assert len(active_chaos_alerts) > 0
        print(f"    [+] 综合态势大盘已级联捕获到该混沌告警: #{active_chaos_alerts[0]['id']} ({active_chaos_alerts[0]['alert_name']})")

        # 4. 验证 POST /api/chaos/heal (SOP自愈下发、沙箱回显与探针复测恢复绿灯)
        print("\n[*] 4. 测试 /api/chaos/heal 预案下发与探针复测闭环...")
        req = urllib.request.Request(
            f"{base_url}/api/chaos/heal",
            data=json.dumps({"scenario_id": target_sc}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["success"] is True
            assert data["probe"]["status"] == "HEALTHY"
            assert data["probe"]["http_code"] == 200
            assert "execution" in data
            print(f"    [+] 自愈修复成功！探针已成功复测恢复为: {data['probe']['http_code']} {data['probe']['status']}")
            print(f"    [+] 沙箱受控执行耗时: {data['execution']['duration_ms']}ms, 退出码: {data['execution']['exit_code']}")

        # 验证大盘告警状态已同步自愈为 HEALED
        healed_alert = next((a for a in ACTIVE_ALERTS if a.get("id") == f"inc-chaos-{target_sc}"), None)
        assert healed_alert is not None
        assert healed_alert["status"] == "HEALED"
        print(f"    [+] 综合态势大盘对应告警状态已级联自愈为: {healed_alert['status']}")

    finally:
        server.shutdown()
        server.server_close()
        if chaos_ctrl:
            chaos_ctrl.stop_all()


def test_zero_emojis_compliance_phase4():
    """全量文件 0 Emoji 合规性扫描"""
    files_to_check = [
        PY_BRAIN_DIR / "web" / "server.py",
        PY_BRAIN_DIR / "web" / "static" / "index.html",
        PY_BRAIN_DIR / "web" / "static" / "app.js",
        PY_BRAIN_DIR / "web" / "static" / "style.css",
    ]
    emoji_pattern = re.compile(r"[\U00010000-\U0010ffff]", flags=re.UNICODE)
    for p in files_to_check:
        content = p.read_text(encoding="utf-8", errors="ignore")
        matches = emoji_pattern.findall(content)
        assert len(matches) == 0, f"文件 {p.name} 包含非法 emoji: {matches}"
    print("[+] 全量核心前端与后端文件 0 Emoji 合规性校验全部通过！")


if __name__ == "__main__":
    test_phase4_chaos_endpoints()
    test_zero_emojis_compliance_phase4()
    print("\n[SUCCESS] 混沌工程与动态探针大盘 (阶段 4) 全部测试 100% 验证通过！")
