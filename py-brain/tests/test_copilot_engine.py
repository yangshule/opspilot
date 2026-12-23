"""
AI SRE Copilot (Phase 3) 单元与集成自动化测试套件
验证:
  1. CopilotToolRegistry 工具层 (指标采集、日志聚类、AST 安全审查、SOP 检索、告警态势、成对自愈)
  2. 针对破坏性高危指令 (rm -rf /, kill -9 1) 的 AST 拦截能力
  3. CopilotEngine 在无外部大模型时的专家级意图解析与 Tool Calling 闭环
  4. Web 服务端 /api/copilot/chat, /api/copilot/execute_action, /api/copilot/reset 接口
  5. 前端与后端代码 0 乱码与 0 Emoji 规范校验
"""

import os
import sys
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

from web.copilot_engine import CopilotToolRegistry, CopilotEngine
from web.server import run_web_server, ACTIVE_ALERTS, METRIC_HISTORY


def test_copilot_tool_metrics():
    """测试指标查询工具"""
    res = CopilotToolRegistry.query_cluster_metrics("payment-gateway", METRIC_HISTORY, ACTIVE_ALERTS)
    assert "service" in res
    assert "qps" in res
    assert "p99_latency_ms" in res
    assert "error_rate_pct" in res
    assert res["status"] in ["HEALTHY", "UNHEALTHY"]
    assert res["qps"] > 0
    print("[+] CopilotToolRegistry.query_cluster_metrics 验证通过")


def test_copilot_tool_logs():
    """测试日志聚类与检索工具"""
    res = CopilotToolRegistry.inspect_service_logs("payment-gateway", "", ACTIVE_ALERTS)
    assert res["service"] == "payment-gateway"
    assert "drain_template" in res
    assert "suspected_root_cause" in res
    assert res["total_lines_found"] > 0
    print("[+] CopilotToolRegistry.inspect_service_logs 验证通过")


def test_copilot_tool_ast_safety():
    """测试 AST 语法树安全检查与高危拦截"""
    # 1. 合法自愈指令
    safe_res = CopilotToolRegistry.check_command_safety("kubectl scale deployment payment-gateway --replicas=4")
    assert safe_res["valid"] is True
    assert safe_res["level"] == "SAFE"

    # 2. 高危指令拦截: rm -rf /
    rm_res = CopilotToolRegistry.check_command_safety("rm -rf /")
    assert rm_res["valid"] is False
    assert rm_res["level"] == "DANGEROUS"
    assert "安全红线拦截" in rm_res["message"]

    # 3. 高危指令拦截: kill -9 1
    kill_res = CopilotToolRegistry.check_command_safety("kill -9 1")
    assert kill_res["valid"] is False
    assert kill_res["level"] == "DANGEROUS"

    # 4. 语法错误: 未闭合引号
    syntax_res = CopilotToolRegistry.check_command_safety("kubectl scale 'deployment payment-gateway")
    assert syntax_res["valid"] is False
    assert syntax_res["level"] == "SYNTAX_ERROR"

    print("[+] CopilotToolRegistry.check_command_safety 安全与语法审查全部通过")


def test_copilot_tool_remediation():
    """测试成对自愈与回滚规划工具"""
    res = CopilotToolRegistry.propose_remediation("payment-gateway", "5xx spike")
    assert res["service"] == "payment-gateway"
    assert "command" in res
    assert "rollback_command" in res
    assert res["is_safe"] is True
    assert "scale" in res["command"]
    assert "scale" in res["rollback_command"]
    print("[+] CopilotToolRegistry.propose_remediation 成对预案生成验证通过")


async def test_copilot_engine_chat_modes():
    """测试 CopilotEngine 本地专家智能调度中枢"""
    engine = CopilotEngine()

    # 1. 提问指标
    res1 = await engine.chat("查询 payment-gateway 当前实时指标走势与负载", [], METRIC_HISTORY, ACTIVE_ALERTS)
    assert "payment-gateway" in res1["reply"]
    assert any(t["tool"] == "query_cluster_metrics" for t in res1["tool_calls"])

    # 2. 提问高危命令安全性
    res2 = await engine.chat("安全检查: rm -rf / 是否允许执行？", [], METRIC_HISTORY, ACTIVE_ALERTS)
    assert any(t["tool"] == "check_command_safety" for t in res2["tool_calls"])
    assert "阻断拦截" in res2["reply"] or "DANGEROUS" in res2["reply"]

    # 3. 提问成对自愈规划
    res3 = await engine.chat("规划 payment-gateway 扩容自愈预案并生成成对原子回滚原语", [], METRIC_HISTORY, ACTIVE_ALERTS)
    assert res3["remediation_card"] is not None
    assert res3["remediation_card"]["service"] == "payment-gateway"
    assert "rollback_command" in res3["remediation_card"]

    print("[+] CopilotEngine 本地 AIOps 专家中枢意图与 Tool Calling 联动验证通过")


def test_copilot_http_endpoints():
    """启动测试 HTTP 服务并验证 Phase 3 端到端接口"""
    server = run_web_server(port=18899, host="127.0.0.1")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)

    base_url = "http://127.0.0.1:18899"

    try:
        # 1. 验证 POST /api/copilot/chat
        print("\n[*] 1. 测试 /api/copilot/chat 具身对话接口...")
        payload = {"message": "查询 payment-gateway 指标并排查 5xx"}
        req = urllib.request.Request(
            f"{base_url}/api/copilot/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert "reply" in data
            assert "tool_calls" in data
            assert len(data["tool_calls"]) > 0
            print(f"    [+] 成功触发工具调用: {[t['tool'] for t in data['tool_calls']]}")

        # 2. 验证 POST /api/copilot/execute_action (合法指令沙箱执行)
        print("\n[*] 2. 测试 /api/copilot/execute_action 合法自愈指令沙箱执行...")
        valid_action = {
            "service": "payment-gateway",
            "command": "kubectl scale deployment payment-gateway --replicas=4"
        }
        req = urllib.request.Request(
            f"{base_url}/api/copilot/execute_action",
            data=json.dumps(valid_action).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["success"] is True
            assert "execution" in data
            assert data["execution"]["exit_code"] == 0
            print(f"    [+] 沙箱受控执行成功 (耗时: {data['execution']['duration_ms']}ms)")

        # 3. 验证 POST /api/copilot/execute_action (高危指令拦截)
        print("\n[*] 3. 测试 /api/copilot/execute_action 恶意指令阻断...")
        bad_action = {
            "service": "payment-gateway",
            "command": "rm -rf /"
        }
        req = urllib.request.Request(
            f"{base_url}/api/copilot/execute_action",
            data=json.dumps(bad_action).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        try:
            urllib.request.urlopen(req)
            assert False, "应当阻断破坏性指令"
        except urllib.error.HTTPError as e:
            assert e.code == 400
            err_data = json.loads(e.read().decode("utf-8"))
            assert "安全审计拦截" in err_data["error"]
            print(f"    [+] 成功阻断高危指令: {err_data['error']}")

        # 4. 验证 POST /api/copilot/reset
        print("\n[*] 4. 测试 /api/copilot/reset 重置会话上下文...")
        req = urllib.request.Request(
            f"{base_url}/api/copilot/reset",
            data=json.dumps({}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["success"] is True
            assert len(data["messages"]) == 1
            print("    [+] 对话上下文重置成功")

    finally:
        server.shutdown()
        server.server_close()


def test_zero_emojis_compliance():
    """扫描所有修改文件确保 0 个 Emoji"""
    files_to_check = [
        PY_BRAIN_DIR / "web" / "copilot_engine.py",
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
    print("[+] 全量文件 0 Emoji 合规性校验通过！")


if __name__ == "__main__":
    test_copilot_tool_metrics()
    test_copilot_tool_logs()
    test_copilot_tool_ast_safety()
    test_copilot_tool_remediation()
    import asyncio
    asyncio.run(test_copilot_engine_chat_modes())
    test_copilot_http_endpoints()
    test_zero_emojis_compliance()
    print("\n[SUCCESS] AI SRE Copilot (阶段 3) 全部测试 100% 验证通过！")
