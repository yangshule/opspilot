"""
OpsPilot 用户鉴权与 RBAC 包定义
"""

from agent.auth.models import (
    UserRole,
    Permission,
    ROLE_PERMISSIONS_MAP,
    UserProfile,
    TokenPayload,
    LoginRequest,
    TokenResponse,
    RefreshTokenRequest,
)
from agent.auth.service import (
    hash_password,
    verify_password,
    create_jwt_token,
    decode_jwt_token,
    auth_service,
    AuthService,
)

__all__ = [
    "UserRole",
    "Permission",
    "ROLE_PERMISSIONS_MAP",
    "UserProfile",
    "TokenPayload",
    "LoginRequest",
    "TokenResponse",
    "RefreshTokenRequest",
    "hash_password",
    "verify_password",
    "create_jwt_token",
    "decode_jwt_token",
    "auth_service",
    "AuthService",
]
