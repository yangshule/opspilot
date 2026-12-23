"""
Phase A Web Server 接口集成测试 (TestWebServerPhaseA)
覆盖 Module 16 (REST 鉴权与 JWT 令牌交互) 与 Module 17 (受控终端 API 管道)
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
from agent.auth.service import auth_service


def test_phase_a_endpoints():
    test_port = 8993
    auth_service.reset_state_for_testing()
    server = run_web_server(port=test_port)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1)

    base_url = f"http://127.0.0.1:{test_port}"

    try:
        # 1. 登录测试 (POST /api/auth/login)
        login_payload = {"username": "senior_sre", "password": "Senior@2026!"}
        req = urllib.request.Request(
            f"{base_url}/api/auth/login",
            data=json.dumps(login_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            access_token = data["data"]["access_token"]
            refresh_token = data["data"]["refresh_token"]
            assert access_token is not None
            assert data["data"]["user"]["role"] == "ROLE_SENIOR_SRE"
            print("[+] 1. 用户登录成功，正确返回 JWT 双令牌与用户画像")

        # 2. 当前用户信息查询 (GET /api/auth/me)
        req = urllib.request.Request(
            f"{base_url}/api/auth/me",
            headers={"Authorization": f"Bearer {access_token}"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["user"]["username"] == "senior_sre"
            print("[+] 2. Bearer 令牌鉴权验证通过，成功获取当前用户画像")

        # 3. 登录失败锁定测试 (输错 5 次触发 423)
        for i in range(4):
            bad_req = urllib.request.Request(
                f"{base_url}/api/auth/login",
                data=json.dumps({"username": "junior_sre", "password": "BadPassword"}).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            try:
                urllib.request.urlopen(bad_req)
                assert False, "Should fail"
            except urllib.error.HTTPError as he:
                assert he.code == 401

        # 第 5 次输错触发锁定
        bad_req = urllib.request.Request(
            f"{base_url}/api/auth/login",
            data=json.dumps({"username": "junior_sre", "password": "BadPassword"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        try:
            urllib.request.urlopen(bad_req)
            assert False, "Should be locked"
        except urllib.error.HTTPError as he:
            assert he.code == 423
            print("[+] 3. 连续输错 5 次成功触发 HTTP 423 账号安全锁定")

        # 4. 令牌刷新测试 (POST /api/auth/refresh)
        ref_req = urllib.request.Request(
            f"{base_url}/api/auth/refresh",
            data=json.dumps({"refresh_token": refresh_token}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(ref_req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            new_access_token = data["data"]["access_token"]
            assert new_access_token != access_token
            print("[+] 4. Refresh Token 成功换发新 Access Token")

        # 5. 受控终端只读命令执行 (POST /api/terminal/execute - Level 1)
        term_req = urllib.request.Request(
            f"{base_url}/api/terminal/execute",
            data=json.dumps({"command": "ps -ef", "session_id": "web-sess-01"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {new_access_token}"}
        )
        with urllib.request.urlopen(term_req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            t_data = data["data"]
            assert t_data["exit_code"] == 0
            assert t_data["blocked_by_guardrail"] is False
            assert "Execution Succeeded" in t_data["stdout"] or "Isolated Container" in t_data["stdout"] or "nginx" in t_data["stdout"]
            print("[+] 5. 受控终端 Level 1 只读命令安全放行并回显成功")

        # 6. 受控终端高危指令物理阻断 (POST /api/terminal/execute - Level 4)
        term_req2 = urllib.request.Request(
            f"{base_url}/api/terminal/execute",
            data=json.dumps({"command": "rm -rf /", "session_id": "web-sess-01"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {new_access_token}"}
        )
        with urllib.request.urlopen(term_req2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            t_data = data["data"]
            assert t_data["blocked_by_guardrail"] is True
            assert t_data["exit_code"] == 126
            assert "Command Denied by AST Guardrail" in t_data["stderr"]
            assert t_data["credit_score"] == 75.0
            print("[+] 6. 受控终端 Level 4 高危破坏指令被 Go AST 100% 物理阻断并扣分")

        # 7. 违规审计流水接口验证 (GET /api/security/violations)
        req = urllib.request.Request(f"{base_url}/api/security/violations")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["total"] >= 1
            viol = data["violations"][0]
            assert viol["raw_command"] == "rm -rf /"
            assert viol["operator"] == "senior_sre"
            print(f"[+] 7. 违规审计流水成功捕获高危拦截事件: {viol['rule_desc']}")

        # 8. 终端历史命令查询 (GET /api/terminal/history)
        req = urllib.request.Request(f"{base_url}/api/terminal/history?session_id=web-sess-01")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            hist = data["history"]
            assert len(hist) == 2
            assert hist[0]["command"] == "ps -ef"
            assert hist[1]["command"] == "rm -rf /"
            assert hist[1]["blocked"] is True
            print("[+] 8. 终端历史会话与执行审计轨迹记录完整")

        # 9. 登出注销测试 (POST /api/auth/logout)
        logout_req = urllib.request.Request(
            f"{base_url}/api/auth/logout",
            data=json.dumps({}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {new_access_token}"}
        )
        with urllib.request.urlopen(logout_req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            print("[+] 9. 用户成功登出并主动吊销令牌")

        # 10. 验证已注销令牌无法继续访问 (GET /api/auth/me -> 401)
        req = urllib.request.Request(
            f"{base_url}/api/auth/me",
            headers={"Authorization": f"Bearer {new_access_token}"}
        )
        try:
            urllib.request.urlopen(req)
            assert False, "Should be rejected"
        except urllib.error.HTTPError as he:
            assert he.code == 401
            print("[+] 10. 已吊销令牌访问受保护接口成功被 401 拦截")

        print("\n========================================================")
        print("[SUCCESS] [Phase A 全量 Web API 集成测试验证通过！鉴权与受控终端完美闭环]")
        print("========================================================\n")

    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    test_phase_a_endpoints()
