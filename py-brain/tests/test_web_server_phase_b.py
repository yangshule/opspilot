"""
Phase B Web Server 接口集成测试 (TestWebServerPhaseB)
覆盖 Module 18 (安全大盘统计、SOC 报告) 与 Module 19 (双人复核审批、破窗协议、爆炸半径)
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
from agent.approval import approval_manager, ApprovalTicket, ApprovalStatus
from agent.security import security_analytics_engine


def test_phase_b_endpoints():
    test_port = 8994
    auth_service.reset_state_for_testing()
    security_analytics_engine.reset_state_for_testing()
    approval_manager.reset()

    server = run_web_server(port=test_port)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1)

    base_url = f"http://127.0.0.1:{test_port}"

    try:
        # 1. 登录管理员获取 Token
        login_res = auth_service.authenticate("admin", "Admin@2026!")
        admin_token = login_res.access_token

        # 模拟生成一个高危违规事件以测试大盘
        security_analytics_engine.record_violation(
            operator="junior_sre",
            operator_role="ROLE_JUNIOR_SRE",
            client_ip="192.168.1.15",
            raw_command="rm -rf /",
            rule_desc="检测到根路径递归删除",
            violation_code="SEC-DESTRUCTIVE-ROOT-DELETE",
            deducted_score=25.0,
        )

        # 2. 安全态势大盘接口测试 (GET /api/security/analytics)
        req = urllib.request.Request(
            f"{base_url}/api/security/analytics",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            sum_data = data["data"]
            assert sum_data["today_blocks"] >= 1
            assert "SEC-DESTRUCTIVE-ROOT-DELETE" in sum_data["violation_types_distribution"]
            assert len(sum_data["top_violators"]) >= 1
            assert sum_data["summary"]["avg_credit_score"] == sum_data["average_credit_score"]
            assert sum_data["top_violators"][0]["score"] == 75.0
            print("[+] 1. /api/security/analytics 成功返回全局安全态势与高危统计大盘 (含前端兼容画像与信用分)")

        # 2.1 信用分显式更新接口测试 (POST /api/security/credit/update)
        update_req = urllib.request.Request(
            f"{base_url}/api/security/credit/update",
            data=json.dumps({"username": "junior_sre", "credit_score": 50.0}).encode("utf-8"),
            headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}
        )
        with urllib.request.urlopen(update_req) as resp:
            up_data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert up_data["success"] is True
            assert up_data["credit_score"] == 50.0

        # 重新拉取大盘，验证信用分更新后大盘与画像发生联动变化
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            sum_data = data["data"]
            assert sum_data["summary"]["circuit_breaker_count"] >= 1
            assert sum_data["top_violators"][0]["score"] == 50.0
            assert sum_data["top_violators"][0]["status"] == "CIRCUIT_BROKEN"
            print("[+] 1.1 信用分更新后安全画像与大盘实时联动生效 (熔断人数加1, 分数同步至50.0)")

        # 3. SOC 审计合规报告导出 (GET /api/security/report)
        req = urllib.request.Request(
            f"{base_url}/api/security/report",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            report = data["report"]
            assert report["report_id"].startswith("SOC-AUDIT-")
            assert "compliance_status" in report
            print(f"[+] 2. /api/security/report 成功导出合规报告: {report['report_id']}")

        # 4. 爆炸半径在线评估接口测试 (POST /api/approvals/blast_radius)
        blast_req = urllib.request.Request(
            f"{base_url}/api/approvals/blast_radius",
            data=json.dumps({"service_name": "payment-gateway", "command": "docker restart payment-gateway"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(blast_req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            ass = data["assessment"]
            assert ass["score"] >= 50.0
            assert ass["requires_two_person"] is True
            print(f"[+] 3. /api/approvals/blast_radius 成功量化评估爆炸半径得分: {ass['score']} ({ass['level']})")

        # 5. 创建待审批工单，测试双人复核流程 (Two-Person Sign-Off)
        ticket = ApprovalTicket(
            ticket_id="TKT-PHASEB-01",
            incident_id="inc-phaseb-01",
            service_name="payment-gateway",
            alert_name="HighLatencySpike",
            proposed_command="docker restart payment-gateway",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket)

        # 阶段 1: senior_sre 提交首位签名
        sign1_req = urllib.request.Request(
            f"{base_url}/api/approvals/two_person_sign",
            data=json.dumps({
                "ticket_id": "TKT-PHASEB-01",
                "operator": "senior_sre",
                "role": "ROLE_SENIOR_SRE",
                "comment": "一级审批人评估影响面受控并签字放行",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(sign1_req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            assert data["fully_approved"] is False
            assert data["ticket"]["status"] == "pending_review_2"
            print("[+] 4. 双人复核阶段 1: 首位 Senior SRE 签名成功，工单转入待二级复核状态")

        # 阶段 2 违规测试: 同一人 senior_sre 试图自审自批 -> 必须被 400 阻断
        sign_self_req = urllib.request.Request(
            f"{base_url}/api/approvals/two_person_sign",
            data=json.dumps({
                "ticket_id": "TKT-PHASEB-01",
                "operator": "senior_sre",
                "role": "ROLE_SENIOR_SRE",
                "comment": "自审自批",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        try:
            urllib.request.urlopen(sign_self_req)
            assert False, "Should be rejected"
        except urllib.error.HTTPError as he:
            assert he.code == 400
            err_data = json.loads(he.read().decode("utf-8"))
            assert "禁止首位审批人自审自批" in err_data["error"]
            print("[+] 5. 双人复核原则生效: 成功阻断同一人自审自批")

        # 阶段 2 正向测试: 独立第二人 admin 签字通过 -> 终审生效并自动在沙箱执行
        sign2_req = urllib.request.Request(
            f"{base_url}/api/approvals/two_person_sign",
            data=json.dumps({
                "ticket_id": "TKT-PHASEB-01",
                "operator": "admin",
                "role": "ROLE_ADMIN",
                "comment": "二级独立复核人签字确认终审",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(sign2_req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            assert data["fully_approved"] is True
            assert data["ticket"]["status"] == "completed"
            assert data["execution"] is not None
            print("[+] 6. 双人复核阶段 2: 独立第二人签字完成，终审放行并在沙箱中成功执行")

        # 阶段 2 同级资深 SRE (sre_lead) 独立复核测试
        ticket_peer = ApprovalTicket(
            ticket_id="TKT-PHASEB-PEER",
            incident_id="inc-phaseb-peer",
            service_name="payment-gateway",
            alert_name="HighLatencySpike",
            proposed_command="docker restart payment-gateway",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket_peer)

        # 阶段 1: senior_sre
        req_p1 = urllib.request.Request(
            f"{base_url}/api/approvals/two_person_sign",
            data=json.dumps({"ticket_id": "TKT-PHASEB-PEER", "operator": "senior_sre", "role": "ROLE_SENIOR_SRE", "comment": "初审放行"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req_p1) as resp:
            assert resp.status == 200

        # 阶段 2: sre_lead (同级资深SRE，非admin)
        req_p2 = urllib.request.Request(
            f"{base_url}/api/approvals/two_person_sign",
            data=json.dumps({"ticket_id": "TKT-PHASEB-PEER", "operator": "sre_lead", "role": "ROLE_SENIOR_SRE", "comment": "二审复核放行"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req_p2) as resp:
            data_p2 = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data_p2["fully_approved"] is True
            assert data_p2["ticket"]["signatures"][1]["operator"] == "sre_lead"
            print("[+] 6.1 同级资深 SRE (sre_lead) 会签成功，二审不再强依赖 admin")

        # 6. P0 紧急破窗协议测试 (POST /api/approvals/break_glass)
        ticket_p0 = ApprovalTicket(
            ticket_id="TKT-PHASEB-P0",
            incident_id="inc-phaseb-p0",
            service_name="nginx-gateway",
            alert_name="CascadeCrash503",
            proposed_command="systemctl reload nginx",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket_p0)

        # 错误破窗密钥测试
        bg_bad = urllib.request.Request(
            f"{base_url}/api/approvals/break_glass",
            data=json.dumps({
                "ticket_id": "TKT-PHASEB-P0",
                "break_glass_key": "INVALID_KEY",
                "justification": "Emergency",
                "operator": "admin",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        try:
            urllib.request.urlopen(bg_bad)
            assert False, "Should fail"
        except urllib.error.HTTPError as he:
            assert he.code == 400
            print("[+] 7. 伪造破窗密钥成功被 400 阻断")

        # 正确密钥破窗自愈
        bg_ok = urllib.request.Request(
            f"{base_url}/api/approvals/break_glass",
            data=json.dumps({
                "ticket_id": "TKT-PHASEB-P0",
                "break_glass_key": "BREAK_GLASS_PROD_EMERGENCY_2026",
                "justification": "P0 全局网关级联中断雪崩，常规审批超时，执行紧急破窗",
                "operator": "admin",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(bg_ok) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert data["success"] is True
            t_data = data["ticket"]
            assert t_data["status"] == "completed"
            assert t_data["break_glass_info"]["emergency_code"] == "P0-EMERGENCY-OVERRIDE"
            print("[+] 8. P0 紧急破窗成功核准，应急自愈完成并在沙箱隔离验证")

        # 8.1 前端字段兼容性测试: 使用 emergency_reason 字段触发破窗
        ticket_p0_fe = ApprovalTicket(
            ticket_id="TKT-PHASEB-P0-FE",
            incident_id="inc-phaseb-p0-fe",
            service_name="payment-gateway",
            alert_name="OOMCrash500",
            proposed_command="docker restart app-payment",
            status=ApprovalStatus.PENDING,
        )
        approval_manager.create_ticket(ticket_p0_fe)
        bg_fe = urllib.request.Request(
            f"{base_url}/api/approvals/break_glass",
            data=json.dumps({
                "ticket_id": "TKT-PHASEB-P0-FE",
                "break_glass_key": "BREAK_GLASS_PROD_EMERGENCY_2026",
                "emergency_reason": "核心支付网关 OOM 宕机，前端使用 emergency_reason 字段发起紧急破窗",
                "operator": "admin",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(bg_fe) as resp_fe:
            data_fe = json.loads(resp_fe.read().decode("utf-8"))
            assert resp_fe.status == 200
            assert data_fe["success"] is True
            assert data_fe["ticket"]["status"] == "completed"
            assert data_fe["ticket"]["break_glass_info"]["justification"] == "核心支付网关 OOM 宕机，前端使用 emergency_reason 字段发起紧急破窗"
            print("[+] 8.1 前端 emergency_reason 兼容性破窗验证通过！")

        print("\n========================================================")
        print("[SUCCESS] [Phase B 全量 Web API 集成测试验证通过！画像大盘与双人破窗闭环]")
        print("========================================================\n")

    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    test_phase_b_endpoints()
