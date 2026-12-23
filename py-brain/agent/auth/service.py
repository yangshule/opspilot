"""
OpsPilot 用户鉴权、JWT 双令牌与 RBAC 服务 (Auth & RBAC Service)
Module 16 - 核心业务实现与零外部依赖 JWT/安全密码学实现
"""

import os
import time
import json
import uuid
import hmac
import hashlib
import base64
import threading
from typing import Dict, Any, Optional, Tuple, List

from agent.auth.models import (
    UserRole,
    Permission,
    ROLE_PERMISSIONS_MAP,
    UserProfile,
    TokenPayload,
    TokenResponse,
)


# JWT 签名私钥 (生产环境可由环境变量 OPS_JWT_SECRET 覆盖)
DEFAULT_JWT_SECRET = os.getenv("OPS_JWT_SECRET", "opspilot-enterprise-jwt-token-secret-key-2026")
ACCESS_TOKEN_TTL = 900         # 15 分钟
REFRESH_TOKEN_TTL = 7 * 86400  # 7 天
MAX_LOGIN_FAILURES = 5         # 最大连续输错次数
LOCKOUT_DURATION_SEC = 900     # 锁定 15 分钟


# ---------------------------------------------------------------------------
# 1. 密码学哈希与安全比对 (PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """使用 PBKDF2-HMAC-SHA256 进行密码加盐哈希 (100,000 次迭代)"""
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
    salt_hex = salt.hex()
    dk_hex = dk.hex()
    return f"pbkdf2:sha256:100000${salt_hex}${dk_hex}"


def verify_password(plain_password: str, hashed: str) -> bool:
    """安全常量时间校验密码哈希 (防时序侧信道攻击)"""
    try:
        parts = hashed.split("$")
        if len(parts) != 3:
            return False
        algo_part, salt_hex, expected_dk_hex = parts
        salt = bytes.fromhex(salt_hex)
        actual_dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 100000)
        return hmac.compare_digest(actual_dk.hex(), expected_dk_hex)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 2. 原生标准 JWT (RFC 7519 HMAC-SHA256) 编码与解码实现
# ---------------------------------------------------------------------------

def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _base64url_decode(s: str) -> bytes:
    padding = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + padding).encode("ascii"))


def create_jwt_token(payload: Dict[str, Any], secret: str = DEFAULT_JWT_SECRET) -> str:
    """生成带有 HMAC-SHA256 签名的标准 JWT 令牌"""
    header = {"typ": "JWT", "alg": "HS256"}
    header_b64 = _base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _base64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _base64url_encode(signature)
    
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_jwt_token(token: str, secret: str = DEFAULT_JWT_SECRET, verify_exp: bool = True) -> Dict[str, Any]:
    """解码并验证 JWT 签名及过期时间戳"""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT token format: must have 3 parts")
    
    header_b64, payload_b64, sig_b64 = parts
    
    # 验证签名
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    actual_sig = _base64url_decode(sig_b64)
    
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid JWT signature: token may be tampered")
    
    # 解析负载
    payload_raw = _base64url_decode(payload_b64).decode("utf-8")
    payload = json.loads(payload_raw)
    
    # 验证过期时间
    if verify_exp:
        exp = payload.get("exp")
        if exp is not None and time.time() > exp:
            raise ValueError("JWT token has expired")
            
    return payload


# ---------------------------------------------------------------------------
# 3. 用户实体存储与 AuthService 核心管理器
# ---------------------------------------------------------------------------

class UserRecord:
    """内部用户数据库记录"""
    def __init__(
        self,
        user_id: str,
        username: str,
        password_hash: str,
        display_name: str,
        email: str,
        role: UserRole,
        credit_score: float = 100.0,
    ):
        self.user_id = user_id
        self.username = username
        self.password_hash = password_hash
        self.display_name = display_name
        self.email = email
        self.role = role
        self.credit_score = credit_score
        self.is_active = True
        self.failed_attempts = 0
        self.locked_until: Optional[float] = None
        self.created_at = time.time()
        self.last_login_at: Optional[float] = None
        self.last_login_ip: Optional[str] = None

    def to_profile(self) -> UserProfile:
        permissions = ROLE_PERMISSIONS_MAP.get(self.role, [])
        return UserProfile(
            user_id=self.user_id,
            username=self.username,
            display_name=self.display_name,
            email=self.email,
            role=self.role,
            permissions=permissions,
            is_active=self.is_active,
            credit_score=self.credit_score,
            created_at=self.created_at,
            last_login_at=self.last_login_at,
            last_login_ip=self.last_login_ip,
        )


class AuthService:
    """企业级统一认证与鉴权管理器 (线程安全单例)"""
    
    _instance: Optional["AuthService"] = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return
        self.users: Dict[str, UserRecord] = {}        # username -> UserRecord
        self.users_by_id: Dict[str, UserRecord] = {} # user_id -> UserRecord
        self.token_blacklist: set = set()            # jti blacklist for revoked tokens
        self.lock = threading.Lock()
        self._seed_default_users()
        self._initialized = True

    def _seed_default_users(self):
        """预置系统默认 4 大角色用户"""
        seed_configs = [
            ("usr-admin-01", "admin", "Admin@2026!", "系统总管理员", "admin@opspilot.local", UserRole.ADMIN),
            ("usr-sre-01", "senior_sre", "Senior@2026!", "资深 SRE 架构师", "senior_sre@opspilot.local", UserRole.SENIOR_SRE),
            ("usr-sre-03", "sre_lead", "Senior@2026!", "资深 SRE 架构师 (二审)", "sre_lead@opspilot.local", UserRole.SENIOR_SRE),
            ("usr-sre-02", "junior_sre", "Junior@2026!", "初级 SRE 运维", "junior_sre@opspilot.local", UserRole.JUNIOR_SRE),
            ("usr-audit-01", "auditor", "Auditor@2026!", "安全合规审计员", "auditor@opspilot.local", UserRole.AUDITOR),
        ]
        for uid, uname, pwd, dname, email, role in seed_configs:
            pwd_hash = hash_password(pwd)
            record = UserRecord(
                user_id=uid,
                username=uname,
                password_hash=pwd_hash,
                display_name=dname,
                email=email,
                role=role,
            )
            self.users[uname] = record
            self.users_by_id[uid] = record

    def reset_state_for_testing(self):
        """测试隔离状态重置"""
        with self.lock:
            self.users.clear()
            self.users_by_id.clear()
            self.token_blacklist.clear()
            self._seed_default_users()

    # -----------------------------------------------------------------------
    # 核心登录与令牌签发
    # -----------------------------------------------------------------------
    def authenticate(self, username: str, password: str, client_ip: str = "127.0.0.1") -> TokenResponse:
        """用户登录鉴权与双令牌签发"""
        username = username.strip().lower()
        now = time.time()
        
        with self.lock:
            user = self.users.get(username)
            if not user:
                raise ValueError("用户名或密码错误")
            
            # 检查账号是否处于锁定状态
            if user.locked_until and now < user.locked_until:
                remaining = int(user.locked_until - now)
                raise PermissionError(f"账号连续输错已触发安全锁定，请在 {remaining} 秒后重试")

            if not user.is_active:
                raise PermissionError("该账号已被管理员禁用")

            # 校验密码
            if not verify_password(password, user.password_hash):
                user.failed_attempts += 1
                if user.failed_attempts >= MAX_LOGIN_FAILURES:
                    user.locked_until = now + LOCKOUT_DURATION_SEC
                    raise PermissionError(f"密码错误次数达到上限 ({MAX_LOGIN_FAILURES} 次)，账号已被临时锁定 15 分钟")
                raise ValueError("用户名或密码错误")

            # 登录成功，重置失败计数
            user.failed_attempts = 0
            user.locked_until = None
            user.last_login_at = now
            user.last_login_ip = client_ip

            # 构造令牌负载
            permissions = ROLE_PERMISSIONS_MAP.get(user.role, [])
            access_jti = f"acc-{uuid.uuid4().hex}"
            refresh_jti = f"ref-{uuid.uuid4().hex}"

            access_payload = {
                "sub": user.user_id,
                "username": user.username,
                "role": user.role.value,
                "permissions": permissions,
                "token_type": "access",
                "jti": access_jti,
                "iat": int(now),
                "exp": int(now + ACCESS_TOKEN_TTL),
            }

            refresh_payload = {
                "sub": user.user_id,
                "username": user.username,
                "role": user.role.value,
                "token_type": "refresh",
                "jti": refresh_jti,
                "iat": int(now),
                "exp": int(now + REFRESH_TOKEN_TTL),
            }

            access_token = create_jwt_token(access_payload)
            refresh_token = create_jwt_token(refresh_payload)

            return TokenResponse(
                access_token=access_token,
                refresh_token=refresh_token,
                expires_in=ACCESS_TOKEN_TTL,
                refresh_expires_in=REFRESH_TOKEN_TTL,
                user=user.to_profile(),
            )

    # -----------------------------------------------------------------------
    # 令牌刷新与主动吊销
    # -----------------------------------------------------------------------
    def refresh_access_token(self, refresh_token: str) -> TokenResponse:
        """使用长效 Refresh Token 换取新的短效 Access Token"""
        try:
            payload = decode_jwt_token(refresh_token)
        except Exception as e:
            raise ValueError(f"Refresh Token 无效或已过期: {str(e)}")

        if payload.get("token_type") != "refresh":
            raise ValueError("提供的令牌非 Refresh Token")

        jti = payload.get("jti")
        with self.lock:
            if jti in self.token_blacklist:
                raise PermissionError("该 Refresh Token 已被吊销，请重新登录")

            user_id = payload.get("sub")
            user = self.users_by_id.get(user_id)
            if not user or not user.is_active:
                raise PermissionError("用户不存在或已被禁用")

            now = time.time()
            permissions = ROLE_PERMISSIONS_MAP.get(user.role, [])
            access_jti = f"acc-{uuid.uuid4().hex}"

            new_access_payload = {
                "sub": user.user_id,
                "username": user.username,
                "role": user.role.value,
                "permissions": permissions,
                "token_type": "access",
                "jti": access_jti,
                "iat": int(now),
                "exp": int(now + ACCESS_TOKEN_TTL),
            }

            new_access_token = create_jwt_token(new_access_payload)

            return TokenResponse(
                access_token=new_access_token,
                refresh_token=refresh_token,  # 保持原 refresh_token
                expires_in=ACCESS_TOKEN_TTL,
                refresh_expires_in=int(payload.get("exp", now) - now),
                user=user.to_profile(),
            )

    def revoke_token(self, token: str):
        """主动登出或吊销指定令牌"""
        try:
            payload = decode_jwt_token(token, verify_exp=False)
            jti = payload.get("jti")
            if jti:
                with self.lock:
                    self.token_blacklist.add(jti)
        except Exception:
            pass

    # -----------------------------------------------------------------------
    # 权限检查与当前会话获取
    # -----------------------------------------------------------------------
    def get_current_user(self, access_token: str) -> UserProfile:
        """从 Bearer Access Token 获取当前已认证用户"""
        payload = decode_jwt_token(access_token)
        if payload.get("token_type") != "access":
            raise ValueError("提供的令牌非 Access Token")

        jti = payload.get("jti")
        with self.lock:
            if jti in self.token_blacklist:
                raise PermissionError("令牌已失效，请重新登录")

            user_id = payload.get("sub")
            user = self.users_by_id.get(user_id)
            if not user or not user.is_active:
                raise PermissionError("用户不存在或账号已冻结")

            return user.to_profile()

    def check_permission(self, user: UserProfile, required_permission: str) -> bool:
        """校验用户是否具备指定权限"""
        if user.role == UserRole.ADMIN:
            return True
        return required_permission in user.permissions

    def deduct_user_credit_score(self, username: str, penalty: float) -> float:
        """扣减违规用户的安全信用分"""
        with self.lock:
            user = self.users.get(username.strip().lower())
            if user:
                user.credit_score = max(0.0, round(user.credit_score - penalty, 1))
                return user.credit_score
            return 100.0

    def update_user_credit_score(self, username: str, new_score: float) -> float:
        """更新用户的安全信用分"""
        with self.lock:
            user = self.users.get(username.strip().lower())
            if user:
                user.credit_score = max(0.0, min(100.0, round(float(new_score), 1)))
                return user.credit_score
            return 100.0

    def list_users(self) -> List[UserProfile]:
        """列出系统中所有用户画像 (管理员可用)"""
        with self.lock:
            return [u.to_profile() for u in self.users.values()]


# 全局单例
auth_service = AuthService()
