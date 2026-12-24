"""
OpsPilot Web 层统一安全策略模块：
1. 基于环境变量 OPSPILOT_CORS_ORIGINS 的白名单 CORS 响应头生成（禁止硬编码 "*"）。
2. 统一诊断文本脱敏函数（覆盖私钥、KV 凭据、Bearer Token、user:pass 基础认证与私网 IP）。
"""

import os
import re
from typing import Optional, Set

DEFAULT_CORS_ORIGINS: str = (
    "http://localhost:3000,"
    "http://127.0.0.1:3000,"
    "http://localhost:8888,"
    "http://127.0.0.1:8888"
)

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----"
)
_KV_SECRET_RE = re.compile(
    r'(?i)(password|passwd|secret|token|api_?key|auth_?token)["\']?\s*[:=]\s*["\']?[^"\'\s,;]+["\']?'
)
_BEARER_RE = re.compile(r"Bearer\s+[a-zA-Z0-9_\-\.]+")
_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@")
_BASIC_PAIR_RE = re.compile(
    r"(?i)\b(admin|root|user|postgres|mysql|redis|oracle|sa|operator):(?!//)([^\s\"',;]{3,})"
)
_PRIVATE_IP_RE = re.compile(
    r"\b(10\.\d{1,3}\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d{1,3}\.\d{1,3}\b"
)


def get_allowed_cors_origins() -> Set[str]:
    """读取允许的 CORS Origin 集合，默认仅放行本地开发与控制台地址。"""
    raw = os.getenv("OPSPILOT_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    return {item.strip().rstrip("/") for item in raw.split(",") if item.strip()}


def resolve_cors_origin(origin: Optional[str]) -> Optional[str]:
    """根据白名单解析应回写的 Access-Control-Allow-Origin 值。"""
    allowed = get_allowed_cors_origins()
    if "*" in allowed:
        return "*"
    if not origin:
        return None
    normalized = origin.strip().rstrip("/")
    if normalized in allowed:
        return normalized
    return None


def apply_cors_headers(
    handler,
    methods: str = "GET, POST, OPTIONS",
    headers: str = "Content-Type, Authorization",
) -> None:
    """向 BaseHTTPRequestHandler 写入受控 CORS 响应头，避免硬编码通配符。"""
    origin = handler.headers.get("Origin") if getattr(handler, "headers", None) else None
    matched = resolve_cors_origin(origin)
    if matched:
        handler.send_header("Access-Control-Allow-Origin", matched)
        if matched != "*":
            handler.send_header("Vary", "Origin")
    handler.send_header("Access-Control-Allow-Methods", methods)
    handler.send_header("Access-Control-Allow-Headers", headers)


def sanitize_diagnostic_text(text: str) -> str:
    """脱敏诊断日志与配置文件中的敏感信息（私钥、密码、Token、基础凭据、内网 IP）。"""
    if not text:
        return ""
    s = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    s = _KV_SECRET_RE.sub(r'\1: "***REDACTED***"', s)
    s = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", s)
    s = _URL_CRED_RE.sub(r"\1__SECRET_USER__:__SECRET_PASS__@", s)
    s = _BASIC_PAIR_RE.sub(r"\1:__SECRET_1__", s)
    s = _PRIVATE_IP_RE.sub(r"\g<1>xxx.xxx", s)
    return s
