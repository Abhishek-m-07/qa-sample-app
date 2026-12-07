"""API key, password login, TOTP MFA, and Bearer token authentication."""

import base64
import hashlib
import hmac
import json
import struct
import threading
import time
import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request

from app.config import API_KEYS, USERS, Settings, UserAccount


@dataclass(frozen=True)
class Principal:
    org_id: str
    org_name: str
    role: str
    email: str


class AuthService:
    """Handles credential checks, TOTP MFA challenges, rate limiting, and signed tokens."""

    def __init__(self, secret_key: str) -> None:
        self._secret = secret_key.encode("utf-8")
        self._lock = threading.Lock()
        self._challenges: dict[str, tuple[UserAccount, float, int]] = {}
        self._failed_mfa: dict[str, list[float]] = {}

    def verify_password(self, email: str, password: str) -> UserAccount:
        user = USERS.get(email.strip().lower())
        if user is None or not hmac.compare_digest(user.password, password):
            raise HTTPException(status_code=401, detail="Invalid email or password")
        return user

    def create_challenge(self, user: UserAccount) -> str:
        challenge_id = f"mfa_{uuid.uuid4().hex}"
        expires_at = time.time() + 300
        with self._lock:
            self._challenges[challenge_id] = (user, expires_at, 0)
        return challenge_id

    def verify_mfa(self, challenge_token: str, code: str) -> tuple[str, UserAccount]:
        now = time.time()
        with self._lock:
            entry = self._challenges.get(challenge_token)
            if entry is None:
                raise HTTPException(status_code=401, detail="Invalid or already used MFA challenge")

            user, expires_at, _ = entry
            if now > expires_at:
                self._challenges.pop(challenge_token, None)
                raise HTTPException(status_code=401, detail="MFA challenge expired")

            recent = [ts for ts in self._failed_mfa.get(user.email, []) if now - ts < 60]
            self._failed_mfa[user.email] = recent
            if len(recent) >= 5:
                raise HTTPException(status_code=429, detail="Too many failed MFA attempts")

            if not _verify_totp(user.totp_secret, code.strip(), now):
                recent.append(now)
                self._failed_mfa[user.email] = recent
                raise HTTPException(status_code=401, detail="Invalid MFA code")

            self._challenges.pop(challenge_token, None)
            self._failed_mfa.pop(user.email, None)

        token = self._issue_bearer(user)
        return token, user

    def _issue_bearer(self, user: UserAccount) -> str:
        payload = {
            "sub": user.email,
            "org_id": user.org_id,
            "org_name": user.org_name,
            "role": user.role,
            "exp": int(time.time()) + 3600,
        }
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
        sig = hmac.new(self._secret, raw.encode(), hashlib.sha256).hexdigest()
        return f"{raw}.{sig}"

    def authenticate_bearer(self, token: str) -> Principal:
        try:
            raw, sig = token.split(".", 1)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail="Invalid bearer token") from exc

        expected = hmac.new(self._secret, raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise HTTPException(status_code=401, detail="Invalid bearer token")

        try:
            payload = json.loads(base64.urlsafe_b64decode(raw.encode()).decode())
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid bearer token") from exc

        if time.time() > payload.get("exp", 0):
            raise HTTPException(status_code=401, detail="Token expired")

        return Principal(
            org_id=payload["org_id"],
            org_name=payload["org_name"],
            role=payload["role"],
            email=payload["sub"],
        )


def _totp_for_step(secret: str, step: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def _verify_totp(secret: str, code: str, now: float) -> bool:
    if len(code) != 6 or not code.isdigit():
        return False
    current_step = int(now // 30)
    return any(
        hmac.compare_digest(_totp_for_step(secret, current_step + delta), code)
        for delta in (-1, 0, 1)
    )


def get_auth_service(request: Request) -> AuthService:
    return request.app.state.auth_service


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def require_principal(
    request: Request, auth: AuthService = Depends(get_auth_service)
) -> Principal:
    api_key = request.headers.get("X-API-Key")
    if api_key is not None:
        key_match = API_KEYS.get(api_key)
        if key_match is None:
            raise HTTPException(status_code=401, detail="Invalid API key")
        return Principal(
            org_id=key_match.org_id,
            org_name=key_match.org_name,
            role=key_match.role,
            email=key_match.email,
        )

    authz = request.headers.get("Authorization", "")
    if authz.lower().startswith("bearer "):
        return auth.authenticate_bearer(authz[7:].strip())

    raise HTTPException(status_code=401, detail="Missing authentication credentials")


def require_admin(principal: Principal = Depends(require_principal)) -> Principal:
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required for this operation")
    return principal
