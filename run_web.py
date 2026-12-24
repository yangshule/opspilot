"""
OpsPilot AIOps 智能运维管理平台 Web 控制台快速启动脚本
用法:
    python run_web.py [--port 8888] [--host 0.0.0.0] [--no-browser]
"""

import os
import sys
import argparse
import webbrowser
import threading
import time

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# 注入 py-brain 路径
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
PY_BRAIN_DIR = os.path.join(ROOT_DIR, "py-brain")
sys.path.insert(0, PY_BRAIN_DIR)
sys.path.insert(0, ROOT_DIR)

from web.server import run_web_server
from agent.approval.models import ApprovalTicket, ApprovalStatus, ApprovalAction, DiagnosticAttribution
from agent.approval.manager import approval_manager
from agent.llm_client import ops_llm_client


def seed_demo_ticket():
    """预置一个待审批的高危自愈工单供前端即时演练"""
    ticket_id = "TICKET-DEMO-001"
    existing = approval_manager.get_ticket(ticket_id)
    if not existing:
        ticket = ApprovalTicket(
            ticket_id=ticket_id,
            incident_id="inc-live-001",
            service_name="payment-gateway",
            alert_name="HighHttp5xxRateAndLatencySpike",
            proposed_command="kubectl rollout restart deployment/trade-svc -n production && kubectl scale deployment/trade-svc --replicas=3",
            rollback_command="kubectl rollout undo deployment/trade-svc -n production && kubectl scale deployment/trade-svc --replicas=1",
            risk_level="CRITICAL",
            status=ApprovalStatus.PENDING,
            source_type="demo",
            source_ref="seed:run_web",
            environment="chaos_lab",
            rationale="大模型 (DeepSeek) 判定 trade-svc 因堆内存泄露引发级联 5xx 雪崩，提议滚动重启并临时扩容至 3 副本以分担流量，需 SRE 人工审批放行。",
            attribution=DiagnosticAttribution(
                primary_fault="trade-svc JVM 堆内存耗尽导致 5xx 错误率飙升",
                confidence=0.95,
                component="trade-svc:Memory",
                evidence_summary="5xx_rate=35%, 日志明确记录 OutOfMemoryError",
            ),
        )
        approval_manager.create_or_dedup_ticket(ticket)


def main():
    parser = argparse.ArgumentParser(description="启动 OpsPilot AIOps Web 运维大盘与智能工作台")
    parser.add_argument("--port", type=int, default=8888, help="监听端口 (默认: 8888)")
    parser.add_argument("--host", type=str, default="0.0.0.0", help="监听地址 (默认: 0.0.0.0)")
    parser.add_argument("--no-browser", action="store_true", help="不自动拉起系统浏览器")
    parser.add_argument("--demo", action="store_true", help="预置演练审批单 TICKET-DEMO-001 (生产默认关闭)")
    args = parser.parse_args()

    # 仅在显式开启演练模式 (--demo 或 OPSPILOT_DEMO_SEED=1) 时预置示例工单
    if args.demo or os.getenv("OPSPILOT_DEMO_SEED", "").strip() in ("1", "true", "yes"):
        seed_demo_ticket()

    # 检查大模型配置
    ops_llm_client.reload_config()
    cfg = ops_llm_client.config
    llm_info = f"[已连接大模型] [{cfg.provider}: {cfg.model_name}]" if ops_llm_client.is_configured() else "[未配置大模型 API Key] (内置确定性规则引擎待命)"

    print("==========================================================================")
    print("[+] OpsPilot AIOps 智能运维工作台 Web 控制中心")
    print(f"   {llm_info}")
    print(f"   [本地访问地址] http://127.0.0.1:{args.port}")
    print(f"   [网络访问地址] http://{args.host}:{args.port}")
    print("==========================================================================")

    # 自动打开浏览器
    if not args.no_browser:
        def open_browser():
            time.sleep(1.0)
            url = f"http://127.0.0.1:{args.port}"
            try:
                webbrowser.open(url)
            except Exception:
                pass
        threading.Thread(target=open_browser, daemon=True).start()

    # 启动多线程 Web 服务器
    server = run_web_server(port=args.port, host=args.host)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 正在平滑退出 Web 服务器...")
        server.server_close()


if __name__ == "__main__":
    main()
