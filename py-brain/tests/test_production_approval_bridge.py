"""生产级人机协同审批桥接器与外部 Webhook 接入单元测试。"""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

PY_BRAIN_DIR = Path(__file__).resolve().parent.parent
if str(PY_BRAIN_DIR) not in sys.path:
    sys.path.insert(0, str(PY_BRAIN_DIR))

from agent.approval.manager import approval_manager, generate_webhook_signature
from agent.approval.models import ApprovalStatus, ApprovalTicket
from agent.approval.production_bridge import (
    format_outbound_notification,
    ingest_alertmanager_v4,
    ingest_change_request,
    load_tickets_snapshot,
    save_tickets_snapshot,
    verify_incoming_webhook,
)
from web.sandbox_ops import validate_command_safety


class TestProductionApprovalBridge(unittest.TestCase):
    def setUp(self):
        with approval_manager.lock:
            approval_manager.tickets.clear()
            approval_manager.interrupt_index.clear()

    def test_alertmanager_v4_firing_dedup_and_resolved(self):
        active_alerts = []
        payload = {
            "version": "4",
            "groupKey": "grp-pay-oom",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "fingerprint": "fp1234567890",
                    "generatorURL": "http://prom.internal:9090/graph",
                    "labels": {
                        "alertname": "HighMemoryUsage",
                        "service": "payment-gateway",
                        "namespace": "production",
                        "severity": "critical",
                        "env": "production",
                    },
                    "annotations": {"summary": "Memory > 92% on 10.200.4.15"},
                }
            ],
        }
        r1 = ingest_alertmanager_v4(payload, active_alerts=active_alerts)
        self.assertEqual(len(r1["created"]), 1)
        self.assertEqual(len(active_alerts), 1)
        t = approval_manager.get_ticket(r1["created"][0])
        self.assertEqual(t.source_type, "alertmanager")
        self.assertEqual(t.external_id, "fp1234567890")
        self.assertNotIn("10.200.4.15", t.root_cause_summary)

        # Duplicate firing deduplicated
        r2 = ingest_alertmanager_v4(payload, active_alerts=active_alerts)
        self.assertEqual(len(r2["created"]), 0)
        self.assertEqual(len(r2["deduped"]), 1)

        # Resolved auto-closes pending ticket & marks alert HEALED
        payload["alerts"][0]["status"] = "resolved"
        r3 = ingest_alertmanager_v4(payload, active_alerts=active_alerts)
        self.assertEqual(r3["resolved"], [t.ticket_id])
        self.assertEqual(approval_manager.get_ticket(t.ticket_id).status, ApprovalStatus.SKIPPED)
        self.assertEqual(active_alerts[0]["status"], "HEALED")

    def test_change_request_requires_rollback_and_ast(self):
        code, res = ingest_change_request(
            {"service_name": "payment-gateway", "proposed_command": "kubectl rollout restart deploy/pay"},
            validate_fn=validate_command_safety,
        )
        self.assertEqual(code, 400)
        self.assertIn("rollback_command", res["error"])

        code_bad, _ = ingest_change_request(
            {"service_name": "payment-gateway", "proposed_command": "rm -rf /", "rollback_command": "echo noop"},
            validate_fn=validate_command_safety,
        )
        self.assertEqual(code_bad, 400)

        code_ok, res_ok = ingest_change_request(
            {
                "change_id": "CR-2026-001",
                "service_name": "payment-gateway",
                "environment": "production",
                "proposed_command": "kubectl rollout restart deployment/payment-gateway -n production",
                "rollback_command": "kubectl rollout undo deployment/payment-gateway -n production",
                "requester": "jenkins-ci",
            },
            validate_fn=validate_command_safety,
        )
        self.assertEqual(code_ok, 201)
        self.assertEqual(res_ok["ticket"]["source_type"], "itsm_change")
        self.assertEqual(res_ok["ticket"]["external_id"], "CR-2026-001")

    def test_webhook_hmac_verification(self):
        raw = b'{"hello":"world"}'
        with mock.patch.dict(os.environ, {"OPSPILOT_WEBHOOK_SECRET": "unit-secret"}):
            ok_missing, _ = verify_incoming_webhook(raw, {})
            self.assertFalse(ok_missing)
            ts = str(int(time.time()))
            sig = generate_webhook_signature(raw, ts, secret="unit-secret")
            ok_valid, _ = verify_incoming_webhook(
                raw, {"X-OpsPilot-Timestamp": ts, "X-OpsPilot-Signature": sig}
            )
            self.assertTrue(ok_valid)

    def test_outbound_formats_and_persistence(self):
        t = ApprovalTicket(
            ticket_id="TKT-CB-1",
            incident_id="inc-cb-1",
            service_name="order-service",
            alert_name="HighErrorRate",
            proposed_command="kubectl rollout restart deploy/order-service",
            rollback_command="kubectl rollout undo deploy/order-service",
            source_type="itsm_change",
            environment="production",
        )
        feishu = format_outbound_notification("APPROVED", t, "https://open.feishu.cn/open-apis/bot/v2/hook/x")
        self.assertEqual(feishu["msg_type"], "text")
        ding = format_outbound_notification("APPROVED", t, "https://oapi.dingtalk.com/robot/send")
        self.assertEqual(ding["msgtype"], "text")
        slack = format_outbound_notification("APPROVED", t, "https://hooks.slack.com/services/a/b/c")
        self.assertIn("text", slack)
        generic = format_outbound_notification("APPROVED", t, "https://itsm.internal/callback")
        self.assertEqual(generic["ticket_id"], "TKT-CB-1")

        with approval_manager.lock:
            approval_manager.tickets[t.ticket_id] = t
        with tempfile.TemporaryDirectory() as tmpdir:
            snap_path = os.path.join(tmpdir, "tickets.json")
            save_tickets_snapshot(snap_path)
            with approval_manager.lock:
                approval_manager.tickets.clear()
            loaded = load_tickets_snapshot(snap_path)
            self.assertEqual(loaded, 1)
            self.assertIsNotNone(approval_manager.get_ticket("TKT-CB-1"))


if __name__ == "__main__":
    unittest.main()
