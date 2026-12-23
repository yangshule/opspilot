"""
SOP 预案导入/新增与 Copilot 文件诊断功能自动化测试套件
验证:
  1. SOP 预案手动创建与删除 (强校验正向与配对回滚原语)
  2. SOP 预案 JSON 格式批量导入与持久化
  3. SOP 预案 Markdown 格式解析入库
  4. 诊断日志与文件上下文安全脱敏清洗
  5. Copilot 对多源诊断文件的解析与意图驱动
"""

import os
import sys
import json
import unittest
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
PY_BRAIN_DIR = CURRENT_DIR.parent
if str(PY_BRAIN_DIR) not in sys.path:
    sys.path.insert(0, str(PY_BRAIN_DIR))

from rag.runbook_retriever import RunbookRetriever, RunbookItem
from web.copilot_engine import CopilotEngine
from web.server import sanitize_diagnostic_text


class TestRunbookImportAndUpload(unittest.TestCase):
    def setUp(self):
        self.temp_db_path = str(CURRENT_DIR / "temp_runbooks_test.json")
        self.retriever = RunbookRetriever(data_path=self.temp_db_path)

    def tearDown(self):
        if os.path.exists(self.temp_db_path):
            try:
                os.remove(self.temp_db_path)
            except Exception:
                pass

    def test_manual_add_and_delete_runbook(self):
        """测试手动添加预案与删除预案"""
        item = RunbookItem(
            id="RB-TEST-001",
            title="测试微服务高并发自愈预案",
            target_component="payment-gateway",
            keywords=["高并发", "504", "gateway"],
            error_codes=["504"],
            symptoms="payment-gateway 出现 504 Gateway Timeout 激增",
            diagnostic_steps=["kubectl get pods -l app=payment-gateway", "检查 CPU 水位"],
            standard_remediation={
                "command": "kubectl scale deployment payment-gateway --replicas=6",
                "rollback_command": "kubectl scale deployment payment-gateway --replicas=2",
                "description": "扩容副本数以抗住流量高峰",
                "requires_approval": True,
            },
        )
        self.retriever.add_runbook(item, auto_save=True)
        self.assertTrue(os.path.exists(self.temp_db_path))

        # 验证能检索到
        results = self.retriever.search_runbook("504", top_k=2)
        found = any(r.runbook.id == "RB-TEST-001" for r in results)
        self.assertTrue(found)

        # 验证删除
        deleted = self.retriever.delete_runbook("RB-TEST-001", auto_save=True)
        self.assertTrue(deleted)
        # 再次检索确认已删除
        results_after = self.retriever.search_runbook("504", top_k=5)
        found_after = any(r.runbook.id == "RB-TEST-001" for r in results_after)
        self.assertFalse(found_after)

    def test_json_and_md_import(self):
        """测试 JSON 和 Markdown 格式的 SOP 批量导入"""
        # 1. JSON 导入
        json_content = json.dumps([
            {
                "id": "RB-JSON-01",
                "title": "Redis 连接池枯竭预案",
                "target_component": "Redis",
                "keywords": ["redis", "pool", "exhausted"],
                "symptoms": "JedisConnectionException: Could not get a resource",
                "diagnostic_steps": ["redis-cli info clients"],
                "standard_remediation": {
                    "command": "kubectl set env deployment payment-gateway REDIS_MAX_ACTIVE=500",
                    "rollback_command": "kubectl set env deployment payment-gateway REDIS_MAX_ACTIVE=100",
                },
            }
        ])
        imported_json = self.retriever.import_runbooks_from_content(json_content, file_format="json", auto_save=True)
        self.assertEqual(len(imported_json), 1)
        self.assertEqual(imported_json[0].id, "RB-JSON-01")

        # 2. Markdown 导入
        md_content = """# RB-MD-02: Nginx 证书过期紧急续期与重载 SOP
- 目标组件: Nginx
- 症状表现: HTTPS 握手失败，浏览器提示 SEC_ERROR_EXPIRED_CERTIFICATE
- 关键词: nginx, ssl, cert, expired

## 诊断步骤
1. 查看证书有效期: openssl x509 -enddate -noout -in /etc/ssl/cert.pem
2. 验证反向代理响应: curl -Iv https://localhost

## 自愈处置
```bash
certbot renew --quiet && systemctl reload nginx
```

## 回滚方案
```bash
cp /etc/ssl/cert.pem.bak /etc/ssl/cert.pem && systemctl reload nginx
```
"""
        imported_md = self.retriever.import_runbooks_from_content(md_content, file_format="markdown", auto_save=True)
        self.assertEqual(len(imported_md), 1)
        self.assertEqual(imported_md[0].id, "RB-MD-02")
        self.assertEqual(imported_md[0].standard_remediation["command"], "certbot renew --quiet && systemctl reload nginx")
        self.assertIn("rollback_command", imported_md[0].standard_remediation)

    def test_sanitize_diagnostic_text(self):
        """测试对上传文件敏感信息的脱敏规则"""
        raw_log = (
            "2026-11-23 ERROR Client connect failed with password=super_secret_pwd123\n"
            "Request Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI\n"
            "Host IP: 192.168.1.108 and upstream IP 10.200.4.15\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
        )
        sanitized = sanitize_diagnostic_text(raw_log)
        self.assertNotIn("super_secret_pwd123", sanitized)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI", sanitized)
        self.assertNotIn("MIIEowIBAAKCAQEA", sanitized)
        self.assertIn("[REDACTED_PRIVATE_KEY]", sanitized)
        self.assertIn("192.168.xxx.xxx", sanitized)
        self.assertIn("10.200.xxx.xxx", sanitized)

    def test_copilot_engine_with_attachments(self):
        """测试 Copilot 解析诊断附件与驱动工具链"""
        import asyncio
        engine = CopilotEngine(llm_client=None, retriever=self.retriever)
        attachments = [{
            "filename": "trade_oom_error.log",
            "content": "2026-11-23 ERROR [trade-svc] Out of memory: Kill process 12431 score 890",
            "size": 75,
        }]
        loop = asyncio.new_event_loop()
        try:
            res = loop.run_until_complete(
                engine.chat(
                    user_message="分析附件并提供修复方案",
                    history=[],
                    attachments=attachments,
                )
            )
        finally:
            loop.close()

        self.assertIn("reply", res)
        self.assertIn("trade-svc", res["reply"])
        tool_names = [t["tool"] for t in res["tool_calls"]]
        self.assertIn("parse_diagnostic_attachments", tool_names)
        self.assertIn("propose_remediation", tool_names)
        self.assertIsNotNone(res["remediation_card"])


class TestWebServerEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import threading
        import urllib.request
        from web.server import run_web_server
        cls.port = 8993
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.server = run_web_server(port=cls.port)
        cls.th = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.th.start()
        import time
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.shutdown()
        except Exception:
            pass

    def _post(self, path: str, data: dict):
        import urllib.request
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _delete(self, path: str):
        import urllib.request
        req = urllib.request.Request(f"{self.base_url}{path}", method="DELETE")
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_runbook_http_crud_and_import(self):
        # 1. 创建预案
        create_res = self._post("/api/runbooks", {
            "id": "RB-API-001",
            "title": "API网关熔断应急SOP",
            "target_component": "api-gateway",
            "command": "kubectl rollout restart deployment api-gateway",
            "rollback_command": "kubectl rollout undo deployment api-gateway",
        })
        self.assertTrue(create_res["success"])

        # 2. 导入预案
        import_res = self._post("/api/runbooks/import", {
            "format": "json",
            "content": json.dumps([{
                "id": "RB-API-002",
                "title": "缓存击穿熔断降级",
                "target_component": "Redis",
                "keywords": ["cache", "redis"],
                "symptoms": "DB连接飙升",
                "diagnostic_steps": ["check db conn"],
                "standard_remediation": {"command": "redis-cli bgsave", "rollback_command": "echo rollback"},
            }])
        })
        self.assertTrue(import_res["success"])
        self.assertEqual(import_res["count"], 1)

        # 3. 删除预案
        del_res = self._delete("/api/runbooks/RB-API-001")
        self.assertTrue(del_res["success"])
        self.assertEqual(del_res["id"], "RB-API-001")

    def test_copilot_upload_and_chat_http(self):
        # 1. 上传脱敏
        up_res = self._post("/api/copilot/upload", {
            "filename": "server.log",
            "content": "ERROR Password=my_secret_token123 on 192.168.1.55",
        })
        self.assertTrue(up_res["success"])
        self.assertTrue(up_res["masked"])
        self.assertNotIn("my_secret_token123", up_res["content"])

        # 2. 携带附件 Chat
        chat_res = self._post("/api/copilot/chat", {
            "message": "请分析排查这个日志",
            "attachments": [{
                "filename": "server.log",
                "content": up_res["content"],
                "size": len(up_res["content"]),
            }]
        })
        self.assertIn("reply", chat_res)
        has_attachment_signal = (
            "诊断附件解析完毕" in chat_res["reply"]
            or "REDACTED" in chat_res["reply"]
            or "日志" in chat_res["reply"]
        )
        self.assertTrue(has_attachment_signal)


if __name__ == "__main__":
    unittest.main()
