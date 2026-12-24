"""
Phase 2 Web Server 集成测试:
验证真机沙箱执行与 HITL 实时安全审查能力
- Shell AST 语法预检与破坏性红线拦截 (/api/security/ast_validate)
- 修改指令安全校验与受控放行 (/api/approvals/decision)
- 沙箱受控执行回显 (execution echo & duration)
- 配对原子逆向回滚演练调度 (rollback dispatch)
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

from web.server import run_web_server, approval_manager
from agent.approval.models import ApprovalTicket, ApprovalStatus, DiagnosticAttribution


def seed_test_ticket(ticket_id="TKT-TEST-PHASE2"):
    ticket = ApprovalTicket(
        ticket_id=ticket_id,
        incident_id="inc-test-phase2",
        service_name="payment-gateway",
        alert_name="HighHttp5xxRateAndLatencySpike",
        proposed_command="kubectl rollout restart deployment/trade-svc -n production && kubectl scale deployment/trade-svc --replicas=3",
        rollback_command="kubectl rollout undo deployment/trade-svc -n production && kubectl scale deployment/trade-svc --replicas=1",
        risk_level="CRITICAL",
        status=ApprovalStatus.PENDING,
        attribution=DiagnosticAttribution(
            component="trade-svc:Memory",
            error_stack="OutOfMemoryError: Java heap space",
            root_cause="JVM 堆内存溢出引发 5xx 级联雪崩",
        ),
    )
    approval_manager.create_or_dedup_ticket(ticket)
    return ticket


def test_phase2_endpoints():
    test_port = 8992
    server = run_web_server(port=test_port)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1)

    base_url = f"http://127.0.0.1:{test_port}"
    ticket_id = "TKT-TEST-PHASE2"
    seed_test_ticket(ticket_id)

    try:
        # 1. 验证 AST 语法与破坏性命令预检 (/api/security/ast_validate)
        print("\n[*] 1. 开始验证 Shell AST 实时安全审查接口...")

        # 1.1 空指令
        req = urllib.request.Request(
            f"{base_url}/api/security/ast_validate",
            data=json.dumps({"command": ""}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["valid"] is False
            assert data["level"] == "EMPTY"
            print("    [+] 空指令拦截校验通过")

        # 1.2 语法错误 (未闭合单双引号)
        req = urllib.request.Request(
            f"{base_url}/api/security/ast_validate",
            data=json.dumps({"command": "kubectl get pods 'syntax_error"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["valid"] is False
            assert data["level"] == "SYNTAX_ERROR"
            assert "单引号" in data["message"]
            print("    [+] Shell 未闭合单引号语法错误拦截校验通过")

        # 1.3 破坏性命令: rm -rf /
        req = urllib.request.Request(
            f"{base_url}/api/security/ast_validate",
            data=json.dumps({"command": "rm -rf / --no-preserve-root"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["valid"] is False
            assert data["level"] == "BLOCKED_HIGH_RISK"
            assert "安全红线" in data["message"] or "高危破坏性规则" in data["message"]
            print("    [+] 根路径强制递归删除 rm -rf / 阻断校验通过")

        # 1.4 破坏性命令: kill -9 1
        req = urllib.request.Request(
            f"{base_url}/api/security/ast_validate",
            data=json.dumps({"command": "kill -9 1"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["valid"] is False
            assert data["level"] == "BLOCKED_HIGH_RISK"
            print("    [+] 杀死 1 号根进程 kill -9 1 阻断校验通过")

        # 1.5 安全白名单命令
        safe_cmd = "kubectl rollout restart deployment/trade-svc -n production && kubectl scale deployment/trade-svc --replicas=4"
        req = urllib.request.Request(
            f"{base_url}/api/security/ast_validate",
            data=json.dumps({"command": safe_cmd}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["valid"] is True
            assert data["level"] == "SAFE"
            print("    [+] 白名单合法自愈指令审查通过")

        # 2. 验证工单列表初态 (/api/approvals)
        print("\n[*] 2. 验证工单列表查询接口...")
        req = urllib.request.Request(f"{base_url}/api/approvals")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert "tickets" in data
            target_t = next((t for t in data["tickets"] if t["ticket_id"] == ticket_id), None)
            assert target_t is not None
            assert target_t["status"].lower() == "pending"
            print(f"    [+] 成功查找到待审核工单 #{ticket_id}")

        # 3. 验证提交恶意修改指令时被拒绝
        print("\n[*] 3. 验证修改指令提交时的服务端安全兜底拦截...")
        dangerous_payload = {
            "ticket_id": ticket_id,
            "action": "MODIFY_COMMAND",
            "modified_command": "kubectl get pods; rm -rf /",
            "reason": "恶意指令尝试",
        }
        req = urllib.request.Request(
            f"{base_url}/api/approvals/decision",
            data=json.dumps(dangerous_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        try:
            urllib.request.urlopen(req)
            assert False, "应当抛出 400 异常拦截恶意修改指令"
        except urllib.error.HTTPError as e:
            assert e.code == 400
            err_data = json.loads(e.read().decode("utf-8"))
            assert "安全红线" in err_data["error"] or "高危破坏性规则" in err_data["error"]
            print(f"    [+] 成功阻断恶意修改提交: {err_data['error']}")

        # 4. 验证合法修改指令受控放行并执行沙箱
        print("\n[*] 4. 验证合法修改指令受控放行并在沙箱中调度执行...")
        valid_modify_payload = {
            "ticket_id": ticket_id,
            "action": "MODIFY_COMMAND",
            "modified_command": safe_cmd,
            "reason": "SRE 调整扩容副本至 4 副本并放行",
        }
        req = urllib.request.Request(
            f"{base_url}/api/approvals/decision",
            data=json.dumps(valid_modify_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            assert "execution" in data
            exec_res = data["execution"]
            assert exec_res["exit_code"] == 0
            assert exec_res["duration_ms"] > 0
            assert "Sandbox Engine" in exec_res["stdout"]
            print(f"    [+] 沙箱受控执行回显正常 (耗时: {exec_res['duration_ms']}ms, 退出码: {exec_res['exit_code']})")

        # 5. 验证配对原子逆向回滚演练 (/api/approvals/decision -> ROLLBACK)
        print("\n[*] 5. 验证配对逆向回滚原语沙箱调度...")
        rollback_payload = {
            "ticket_id": ticket_id,
            "action": "ROLLBACK",
            "reason": "SRE 团队生产回滚演练",
        }
        req = urllib.request.Request(
            f"{base_url}/api/approvals/decision",
            data=json.dumps(rollback_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            assert "execution" in data
            rb_exec = data["execution"]
            assert rb_exec["exit_code"] == 0
            assert rb_exec["is_rollback"] is True
            assert "Rollback Complete" in rb_exec["stdout"]
            print(f"    [+] 逆向回滚执行成功 (耗时: {rb_exec['duration_ms']}ms)")

        # 6. 再次查询工单列表，验证回显数据持久呈现
        print("\n[*] 6. 验证工单列表完整回显持久呈现...")
        req = urllib.request.Request(f"{base_url}/api/approvals")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            t_after = next((t for t in data["tickets"] if t["ticket_id"] == ticket_id), None)
            assert t_after is not None
            assert t_after["execution"] is not None
            assert t_after["rollback_execution"] is not None
            print("    [+] 工单列表包含完整的 execution 和 rollback_execution 数据结构")

        print("\n========================================================")
        print("[OK] [Phase 2 全量集成测试验证通过！沙箱执行与 HITL 审查完美闭环]")
        print("========================================================\n")

    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    test_phase2_endpoints()
