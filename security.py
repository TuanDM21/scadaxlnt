"""JWT authentication, RBAC, and brute-force protection for LOGO! 8 SCADA."""
from __future__ import annotations

import os
import secrets
import threading
import time
from pathlib import Path

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from storage import DATA_DIR, Storage

ALGO = "HS256"
ACCESS_TTL_SEC = 60 * 60          # 1 giờ
REFRESH_TTL_SEC = 7 * 24 * 3600   # 7 ngày
MAX_FAILS = 5
FAIL_WINDOW_SEC = 300             # 5 phút
LOCKOUT_SEC = 60                  # khoá tạm 60 giây khi nhập sai quá 5 lần

ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}


def _load_or_create_secret() -> str:
    env_sec = os.environ.get("JWT_SECRET", "").strip()
    if len(env_sec) >= 32:
        return env_sec
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    sec_file = DATA_DIR / ".jwt_secret"
    if sec_file.exists():
        val = sec_file.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    val = secrets.token_urlsafe(48)
    sec_file.write_text(val, encoding="utf-8")
    try:
        os.chmod(sec_file, 0o600)
    except OSError:
        pass
    return val


JWT_SECRET = _load_or_create_secret()
bearer_scheme = HTTPBearer(auto_error=False)


class LoginRateLimiter:
    """Chống dò mật khẩu (brute-force) theo IP và tài khoản."""

    def __init__(self):
        self.lock = threading.Lock()
        self.attempts: dict[str, list[float]] = {}
        self.locked_until: dict[str, float] = {}

    def check(self, ip: str, username: str) -> int:
        """Trả về số giây còn bị khoá (0 nếu được phép thử)."""
        now = time.time()
        keys = [f"ip:{ip}", f"u:{username.lower()}"]
        with self.lock:
            rem = 0
            for k in keys:
                until = self.locked_until.get(k, 0)
                if until > now:
                    rem = max(rem, int(until - now) + 1)
                elif k in self.locked_until:
                    del self.locked_until[k]
            return rem

    def record_failure(self, ip: str, username: str) -> int:
        now = time.time()
        keys = [f"ip:{ip}", f"u:{username.lower()}"]
        with self.lock:
            locked_for = 0
            for k in keys:
                arr = [t for t in self.attempts.get(k, []) if now - t < FAIL_WINDOW_SEC]
                arr.append(now)
                self.attempts[k] = arr
                if len(arr) >= MAX_FAILS:
                    self.locked_until[k] = now + LOCKOUT_SEC
                    self.attempts[k] = []
                    locked_for = LOCKOUT_SEC
            return locked_for

    def record_success(self, ip: str, username: str):
        with self.lock:
            self.attempts.pop(f"u:{username.lower()}", None)
            self.locked_until.pop(f"u:{username.lower()}", None)


rate_limiter = LoginRateLimiter()


def create_token_pair(user: dict) -> dict:
    now = time.time()
    access_jti = secrets.token_hex(12)
    refresh_jti = secrets.token_hex(12)
    base = {
        "sub": str(user["id"]),
        "usr": user["username"],
        "role": user["role"],
        "ver": int(user["token_version"]),
        "iat": int(now),
    }
    access_token = jwt.encode(
        {**base, "typ": "access", "jti": access_jti, "exp": int(now + ACCESS_TTL_SEC)},
        JWT_SECRET,
        algorithm=ALGO,
    )
    refresh_token = jwt.encode(
        {**base, "typ": "refresh", "jti": refresh_jti, "exp": int(now + REFRESH_TTL_SEC)},
        JWT_SECRET,
        algorithm=ALGO,
    )
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL_SEC,
        "user": public_user(user),
    }


def public_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
        "must_change_pw": bool(user.get("must_change_pw")),
    }


def decode_and_validate(token: str, db: Storage, expected_type: str = "access") -> tuple[dict, dict]:
    """Giải mã JWT và đối chiếu trạng thái user trong DB. Trả về (user, payload)."""
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Chưa đăng nhập")
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Phiên đăng nhập đã hết hạn")
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token không hợp lệ")

    if payload.get("typ") != expected_type:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sai loại token")
    jti = payload.get("jti", "")
    if not jti or db.is_revoked(jti):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Phiên đăng nhập đã đăng xuất")

    user = db.get_user_by_id(int(payload["sub"]))
    if not user or not user["active"]:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Tài khoản không hoạt động")
    if int(user["token_version"]) != int(payload.get("ver", -1)):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Phiên đã hết hiệu lực, vui lòng đăng nhập lại")
    return user, payload


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def make_auth_dependencies(get_db):
    async def require_user(
        request: Request,
        creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict:
        token = creds.credentials if creds else request.query_params.get("token", "")
        user, payload = decode_and_validate(token, get_db(), "access")
        request.state.jwt_payload = payload
        return user

    async def require_operator(user: dict = Depends(require_user)) -> dict:
        if ROLE_RANK.get(user["role"], 0) < ROLE_RANK["operator"]:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "Tài khoản Giám sát chỉ có quyền xem, không có quyền vận hành",
            )
        return user

    async def require_admin(user: dict = Depends(require_user)) -> dict:
        if user["role"] != "admin":
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "Chức năng này chỉ dành cho Quản trị viên (Admin)",
            )
        return user

    return require_user, require_operator, require_admin
