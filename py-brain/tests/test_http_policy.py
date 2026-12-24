"""Web 层安全策略（CORS 白名单、统一脱敏）与模块化体量门禁单元测试。"""

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

PY_BRAIN_DIR = Path(__file__).resolve().parent.parent
if str(PY_BRAIN_DIR) not in sys.path:
    sys.path.insert(0, str(PY_BRAIN_DIR))

from agent.security.http_policy import (
    apply_cors_headers,
    get_allowed_cors_origins,
    resolve_cors_origin,
    sanitize_diagnostic_text,
)


class _DummyHandler:
    def __init__(self, origin: str = ""):
        self.headers = {"Origin": origin} if origin else {}
        self.sent = []

    def send_header(self, k: str, v: str):
        self.sent.append((k, v))


class TestHttpPolicyAndModularization(unittest.TestCase):
    def test_cors_default_allowlist_and_reject(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPSPILOT_CORS_ORIGINS", None)
            allowed = get_allowed_cors_origins()
            self.assertIn("http://localhost:3000", allowed)
            self.assertEqual(resolve_cors_origin("http://localhost:3000"), "http://localhost:3000")
            self.assertIsNone(resolve_cors_origin("https://evil.example.com"))

            h_ok = _DummyHandler("http://localhost:3000")
            apply_cors_headers(h_ok)
            self.assertIn(("Access-Control-Allow-Origin", "http://localhost:3000"), h_ok.sent)
            self.assertIn(("Vary", "Origin"), h_ok.sent)

            h_bad = _DummyHandler("https://evil.example.com")
            apply_cors_headers(h_bad)
            self.assertFalse(any(k == "Access-Control-Allow-Origin" for k, _ in h_bad.sent))

    def test_cors_explicit_wildcard_env(self):
        with mock.patch.dict(os.environ, {"OPSPILOT_CORS_ORIGINS": "*"}):
            self.assertEqual(resolve_cors_origin("https://any.example.com"), "*")

    def test_sanitize_diagnostic_text_unified(self):
        raw = (
            "connect 10.200.4.15 failed auth admin:pass123 "
            "db=postgres://svc_user:s3cr3tPass@192.168.10.25:5432/app "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        cleaned = sanitize_diagnostic_text(raw)
        for leak in ("10.200.4.15", "192.168.10.25", "pass123", "s3cr3tPass", "eyJhbGciOiJIUzI1NiJ9", "MIIEowIBAAKCAQEA"):
            self.assertNotIn(leak, cleaned)
        self.assertIn("10.200.xxx.xxx", cleaned)
        self.assertIn("192.168.xxx.xxx", cleaned)
        self.assertIn("[REDACTED_PRIVATE_KEY]", cleaned)

    def test_no_hardcoded_wildcard_cors_in_py_brain(self):
        bad_hits = []
        for p in PY_BRAIN_DIR.rglob("*.py"):
            if "__pycache__" in p.parts or "tests" in p.parts:
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if 'send_header("Access-Control-Allow-Origin", "*")' in txt:
                bad_hits.append(str(p))
        self.assertEqual(bad_hits, [], f"Found hardcoded wildcard CORS: {bad_hits}")

    def test_modular_line_count_limit(self):
        targets = list((PY_BRAIN_DIR / "web").rglob("*.py")) + list((PY_BRAIN_DIR / "agent" / "workflows").glob("*.py"))
        oversized = []
        for p in targets:
            if "__pycache__" in p.parts:
                continue
            n = len(p.read_text(encoding="utf-8").splitlines())
            if n > 800:
                oversized.append(f"{p.relative_to(PY_BRAIN_DIR)}={n}")
        self.assertEqual(oversized, [], f"Modules exceeding 800 lines: {oversized}")


if __name__ == "__main__":
    unittest.main()
